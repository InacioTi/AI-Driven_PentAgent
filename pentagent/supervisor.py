"""
pentagent.supervisor - Papel SUPERVISOR: seleciona a proxima tarefa.

O Supervisor e um LLM sem estado: a cada chamada recebe a projecao do run
e devolve UMA decisao em JSON. O orquestrador (deterministico) valida a
decisao antes de agir - o plano nunca vem so do modelo.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path


def load_prompt_md(name: str, default: str) -> str:
    """Carrega prompts/<name>.md da raiz do projeto, se existir e nao vazio.

    Permite customizar os prompts de cada papel sem tocar no codigo. Se o
    arquivo nao existir (ou estiver vazio), usa o texto default embutido,
    identico ao distribuido em prompts/.

    Fase 14 / P1.4: TODOS os prompts de sistema recebem, no fim, a regra de
    delimitacao de saida de ferramenta como dado nao confiavel
    (``safety.untrusted.system_rule``). Assim a defesa contra prompt injection
    do alvo vale para qualquer papel, inclusive prompts customizados em
    prompts/*.md.
    """
    from pentagent.safety.untrusted import system_rule

    p = Path(__file__).resolve().parent.parent / "prompts" / f"{name}.md"
    try:
        if p.exists():
            txt = p.read_text(encoding="utf-8").strip()
            if txt:
                return txt + "\n" + system_rule()
    except OSError:
        pass
    return default + system_rule()


SUPERVISOR_SYSTEM = load_prompt_md("supervisor", """\
Voce e o SUPERVISOR de um teste de intrusao controlado por um orquestrador \
deterministico. Seu trabalho e escolher a PROXIMA TAREFA a partir do estado \
do run, seguindo metodologia de pentest (PTES simplificado).

FASES (ordem metodologica):
  recon      - identificar servicos, banners, tecnologia
  enumerate  - mapear superficie: diretorios, endpoints, paramentros, versoes
  test       - testar vulnerabilidades por classe (auth fraca, injecao, info leak)
  exploit    - validar explorabilidade com POC seguro e nao destrutivo
  verify     - confirmar ou descartar achados (falso positivo/negativo)

O CATALOGO DE FERRAMENTAS acompanha o estado do run; baseie cada tarefa em
uma ferramenta concreta desse catalogo.

REGRAS:
- NUNCA proponha alvos fora do ESCOPO PERMITIDO informado.
- Avance as fases na ordem; so entre em 'exploit' com evidencia de 'test'.
- Nao repita tarefa que aparece no historico com status falho/igual.
- Se os achados cobrem o objetivo e restam poucos passos, escolha done.
- Uma tarefa deve ser concreta e observavel (uma decisao por vez).
- 'update_findings' e RARA: use-a somente se o historico traz dados novos
  ainda nao consolidados. NUNCA a use como primeira acao e NUNCA duas vezes
  seguidas; na duvida, escolha uma tarefa (action=task) ou done.

Responda SOMENTE com um objeto JSON valido, sem texto fora dele:
{"action": "task", "phase": "<fase>", "objective": "<objetivo concreto e curto>"}
ou
{"action": "done"}
ou
{"action": "update_findings"}
""")


@dataclass
class SupervisorDecision:
    action: str                 # task | done | update_findings
    phase: str = ""
    objective: str = ""
    # Skills (opcional): PEDIDO de apoio metodologico. O Supervisor pode pedir
    # ids especificos ou uma categoria inteira; o controller confere o pedido
    # contra o Registry (habilitada + compativel + teto) antes de injetar
    # qualquer material. Sem skills no run, os campos ficam vazios e nada muda.
    skills: list = field(default_factory=list)
    skill_category: str = ""


def _as_skill_list(value) -> list:
    """Normaliza o pedido de skills (lista, string com virgulas ou ausente)."""
    if value is None:
        return []
    if isinstance(value, str):
        return [x.strip() for x in value.split(",") if x.strip()]
    if isinstance(value, (list, tuple, set)):
        return [str(x).strip() for x in value if str(x).strip()]
    return []


def parse_decision(text: str) -> SupervisorDecision:
    data = _extract_json_object(text)
    if data is None:
        return SupervisorDecision(action="task", phase="recon",
                                  objective=f"continuar reconhecimento ({text[:80]})")
    action = str(data.get("action", "task")).lower().strip()
    if action not in ("task", "done", "update_findings"):
        action = "task"
    return SupervisorDecision(
        action=action,
        phase=str(data.get("phase", "recon")).lower().strip(),
        objective=str(data.get("objective", "")).strip(),
        skills=_as_skill_list(data.get("skills")),
        skill_category=str(data.get("skill_category", "") or "").strip().lower(),
    )


def _extract_json_object(text: str):
    """Extrai o primeiro objeto JSON balanceado da resposta (tolerante a fence)."""
    text = text.strip()
    text = text.replace("```json", "```").replace("```", "\n")
    start = text.find("{")
    if start == -1:
        return None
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
                    return json.loads(text[start:i + 1])
                except json.JSONDecodeError:
                    return None
    return None