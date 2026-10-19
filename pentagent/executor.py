"""
pentagent.executor - Papel EXECUTOR: escolhe ferramenta e comando da tarefa.

O Executor recebe a tarefa do Supervisor (ja validada pelo controller) e o
catalogo de ferramentas, e devolve UMA proposta de comando em JSON. O
comando SEMPRE passa pelo Guard antes de rodar - a IA nunca executa direto.
"""
from __future__ import annotations

import json
from dataclasses import dataclass

from pentagent.supervisor import _extract_json_object, load_prompt_md

EXECUTOR_SYSTEM = load_prompt_md("executor", """\
Voce e o EXECUTOR de um teste de intrusao controlado. Recebe UMA tarefa do \
Supervisor e o catalogo de ferramentas disponiveis, e deve propor UM comando \
que produza evidencia objetiva para a tarefa.

REGRAS:
- Use SOMENTE alvos listados no ESCOPO PERMITIDO.
- Um comando por vez; prefira comecar com ferramentas SAFE (http_probe, \
dirfuzz, nmap -Pn -sT) antes de qualquer coisa intrusiva.
- Nunca proponha comandos destrutivos, de persistencia ou DoS.
- O comando deve ser sintaticamente valido para a plataforma Windows host.
- Se a tarefa ja foi atendida pelo historico, proponha o proximo passo logico \
ou retorne {"tool":"none","command":""} com rationale explicando.

Duas formas de propor a acao (prefira a TIPADA):
(a) TIPADA (Fase 3): informe o nome da ferramenta tipada e os parametros; os
    argumentos sao validados contra o schema ANTES de montar o comando.
(b) LEGADA: informe a linha de comando crua em "command" (ex: nmap -Pn -sT ...).

Responda SOMENTE com JSON valido:
{"tool": "http_request|http_probe|dir_fuzz|nmap_scan|sqlmap_run|cmd|none",
 "params": {"<nome_param>": "<valor>"},
 "command": "<linha de comando exata (opcional se usar params)>",
 "rationale": "<por que este passo>",
 "expected_evidence": "<o que observar na saida>"}
""")


@dataclass
class ExecutorCall:
    tool: str
    command: str
    rationale: str = ""
    expected_evidence: str = ""
    params: dict = None  # type: ignore[assignment]  # chamada tipada (Fase 3)
    # Fase 14 / P1.3: ARGV montado do ToolSpec (execucao SEM shell). Preenchido
    # pelo orquestrador a partir dos params validados; "command" segue sendo a
    # string canonica avaliada pelo Guard e registrada na auditoria.
    argv: list = None  # type: ignore[assignment]

    def __post_init__(self):
        if self.params is None:
            self.params = {}
        if self.argv is None:
            self.argv = []


def parse_call(text: str) -> ExecutorCall:
    data = _extract_json_object(text)
    if data is None:
        # fallback tolerante: usa a primeira linha "executable" da resposta
        for line in text.splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                return ExecutorCall(tool="cmd", command=line,
                                    rationale="fallback parse")
        return ExecutorCall(tool="none", command="", rationale="resposta ilegivel")
    raw_params = data.get("params")
    params = raw_params if isinstance(raw_params, dict) else {}
    raw_command = data.get("command", "")
    # Fix 2026-10-19: o Executor (LLM) as vezes viola o contrato do prompt e
    # devolve um OBJETO JSON em "command" em vez de uma string (ex.:
    # {"command": {"url": "...", "method": "POST"}}). Antes,
    # str(dict) virava o repr Python ("{'url': ..., 'method': 'POST'}") e
    # esse texto era shell-executado literalmente pelo dispatch() - causando
    # erros como "'post' nao e reconhecido como um comando interno" (visto
    # no run run-20261016-150714-0ccf71, ~7 passos perdidos). Em vez de
    # shell-executar o repr, promove o objeto para "params" (quando o
    # Executor nao mandou params explicitos) para que o orquestrador monte
    # o comando real via ToolSpec/build_command. Uma lista e um ultimo
    # recurso tolerante: junta os elementos como texto (nao e um dict, nao ha
    # como virar params). Qualquer outro tipo volta ao comportamento antigo.
    if isinstance(raw_command, dict):
        if not params:
            params = {str(k): v for k, v in raw_command.items()}
        command = ""
    elif isinstance(raw_command, list):
        command = " ".join(str(x) for x in raw_command).strip()
    else:
        command = str(raw_command or "").strip()
    return ExecutorCall(
        tool=str(data.get("tool", "cmd")).lower().strip(),
        command=command,
        rationale=str(data.get("rationale", "")).strip(),
        expected_evidence=str(data.get("expected_evidence", "")).strip(),
        params=params,
    )


# --------------------------------------------------------------------------- #
SYNTH_SYSTEM = load_prompt_md("synth", """\
Voce e o SINTETIZADOR de achados de um pentest. Recebe o historico de \
comandos executados e suas saidas, e extrai VULNERABILIDADES REAIS com \
evidencia presente no historico.

REGRAS:
- Nao invente achados: cada achado deve citar evidencia concreta da saida.
- Severidade: Critical | High | Medium | Low | Info.
- status: use "confirmado" quando a saida prova a vulnerabilidade; \
"candidato" quando indica mas nao prova.
- remediation: correcao concreta e curta.

Responda SOMENTE com um array JSON (pode ser vazio):
[{"title": "...", "severity": "...", "target": "...", "phase": "...",
  "description": "...", "evidence": "...", "remediation": "...",
  "status": "candidato|confirmado"}]
""")


# Motivos de degradacao do parsing de achados (Fase 14 / P2.2).
# `vazio` e `sem_json`: a resposta nao continha estrutura alguma.
# `json_invalido`: havia estrutura, mas quebrada/truncada -> perda de achados.
# `tipo_inesperado`: JSON valido, porem sem o formato combinado.
# `itens_invalidos`: array valido com itens fora do schema (perda PARCIAL).
DEGRADED_REASONS = (
    "vazio", "sem_json", "json_invalido", "tipo_inesperado", "itens_invalidos",
)


@dataclass
class ParseReport:
    """Resultado do parsing de achados COM diagnostico (Fase 14 / P2.2).

    Alem dos achados, informa se a extracao foi degradada e por que. Isso
    permite ao orquestrador registrar um evento de auditoria explicito em vez
    de deixar uma falha de parsing indistinguivel de um "nenhum achado"
    legitimo (que seria um falso negativo silencioso).
    """

    findings: list
    degraded: bool = False
    reason: str = ""
    json_error: str = ""
    raw_chars: int = 0
    items_found: int = 0
    items_descartados: int = 0

    def as_event(self) -> dict:
        return {"reason": self.reason, "json_error": self.json_error,
                "raw_chars": self.raw_chars, "items_found": self.items_found,
                "items_descartados": self.items_descartados}


def _objects_error(text: str) -> str:
    """Diagnostico do primeiro objeto JSON balanceado (vazio se ilegivel)."""
    start = text.find("{")
    if start == -1:
        return ""
    depth, in_str, esc = 0, False, False
    for i in range(start, len(text)):
        c = text[i]
        if in_str:
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
            continue
        if c == '"':
            in_str = True
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                try:
                    json.loads(text[start:i + 1])
                    return ""
                except json.JSONDecodeError as e:
                    return f"{e.msg} (pos {e.pos})"
    return "objeto JSON nao fechado (resposta truncada)"


def _finalize(items: list, raw_chars: int) -> ParseReport:
    """Separa itens validos dos invalidos, sinalizando perda parcial."""
    validos = [it for it in items if isinstance(it, dict)]
    descartados = len(items) - len(validos)
    if descartados:
        return ParseReport(
            validos, degraded=True, reason="itens_invalidos",
            json_error=f"{descartados} item(ns) do array nao sao objetos JSON",
            raw_chars=raw_chars, items_found=len(items),
            items_descartados=descartados)
    return ParseReport(validos, raw_chars=raw_chars, items_found=len(items))


def parse_findings_ex(text: str) -> ParseReport:
    """Como `parse_findings`, mas reportando degradacao (P2.2).

    Um array VAZIO e valido NAO e degradacao: e a resposta legitima "nenhum
    achado". Degradacao e ausencia de estrutura, estrutura quebrada ou itens
    fora do schema.
    """
    raw_chars = len(text or "")
    text = (text or "").strip().replace("```json", "```").replace("```", "\n")
    if not text:
        return ParseReport([], degraded=True, reason="vazio", raw_chars=raw_chars)
    start = text.find("[")
    if start == -1:
        # tenta objeto com chave findings
        obj = _extract_json_object(text)
        if obj is None:
            if "{" in text:
                return ParseReport([], degraded=True, reason="json_invalido",
                                   json_error=_objects_error(text),
                                   raw_chars=raw_chars)
            return ParseReport([], degraded=True, reason="sem_json",
                               json_error="nenhum array/objeto JSON na resposta",
                               raw_chars=raw_chars)
        if isinstance(obj.get("findings"), list):
            return _finalize(list(obj["findings"]), raw_chars)
        return ParseReport([], degraded=True, reason="tipo_inesperado",
                           json_error="objeto JSON sem a chave 'findings'",
                           raw_chars=raw_chars)
    depth, in_str, esc = 0, False, False
    for i in range(start, len(text)):
        c = text[i]
        if in_str:
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
            continue
        if c == '"':
            in_str = True
        elif c == "[":
            depth += 1
        elif c == "]":
            depth -= 1
            if depth == 0:
                try:
                    data = json.loads(text[start:i + 1])
                except json.JSONDecodeError as e:
                    return ParseReport([], degraded=True, reason="json_invalido",
                                       json_error=f"{e.msg} (pos {e.pos})",
                                       raw_chars=raw_chars)
                if not isinstance(data, list):
                    return ParseReport([], degraded=True, reason="tipo_inesperado",
                                       json_error=f"array JSON decodificou como {type(data).__name__}",
                                       raw_chars=raw_chars)
                return _finalize(data, raw_chars)
    # array aberto e nunca fechado: truncamento se houver estrutura dentro dele,
    # caso contrario e apenas prosa sem JSON.
    if "{" in text[start:]:
        return ParseReport([], degraded=True, reason="json_invalido",
                           json_error="array JSON nao fechado (resposta truncada)",
                           raw_chars=raw_chars)
    return ParseReport([], degraded=True, reason="sem_json",
                       json_error="nenhum array JSON completo na resposta",
                       raw_chars=raw_chars)


def parse_findings(text: str) -> list:
    """Extrai array JSON de achados de forma tolerante (API historica).

    Mantido como fachada de `parse_findings_ex` para nao quebrar chamadas
    existentes; use a versao `_ex` quando o diagnostico de degradacao importar.
    """
    return parse_findings_ex(text).findings