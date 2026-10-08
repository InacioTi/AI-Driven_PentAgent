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
    return ExecutorCall(
        tool=str(data.get("tool", "cmd")).lower().strip(),
        command=str(data.get("command", "") or "").strip(),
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


def parse_findings(text: str) -> list:
    """Extrai array JSON de achados de forma tolerante."""
    text = text.strip().replace("```json", "```").replace("```", "\n")
    start = text.find("[")
    if start == -1:
        # tenta objeto com chave findings
        obj = _extract_json_object(text)
        if obj and isinstance(obj.get("findings"), list):
            return obj["findings"]
        return []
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
                    return data if isinstance(data, list) else []
                except json.JSONDecodeError:
                    return []
    return []