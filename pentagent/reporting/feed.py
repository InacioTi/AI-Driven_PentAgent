"""
pentagent.reporting.feed - Feed de raciocinio ao vivo (Fase 37 - task).

Ate aqui, acompanhar o que o agente esta fazendo EM TEMPO REAL exigia abrir
o `audit.jsonl` do run manualmente num editor e dar F5 - o viewer so
mostrava dados ja agregados (fases, achados, tempo) depois do fato, nunca o
fluxo de eventos conforme acontecem. Este modulo traduz a trilha de
auditoria JA EXISTENTE (`pentagent/safety/audit.py`) num feed cronologico
legivel: cada evento ganha um rotulo humano e um resumo de uma linha, sem
reprocessar nem reinterpretar nada - a trilha deterministica continua
sendo a UNICA fonte de verdade (nenhum raciocinio novo e inventado aqui, so
apresentacao do que ja foi gravado; a redacao de credenciais do P1.1 ja foi
aplicada no momento da gravacao do evento, nao aqui).

"Ao vivo" aqui reaproveita o MESMO padrao de auto-refresh via meta-refresh
(sem JS/websocket) ja usado em `render_run` (Fase 22): a pagina se recarrega
sozinha enquanto o run esta em andamento - nao e um stream push.
"""
from __future__ import annotations

from typing import Dict, List, Optional

_EVENT_LABELS: Dict[str, str] = {
    "lifecycle": "Ciclo de vida",
    "llm_call": "Chamada LLM",
    "command_generated": "Comando proposto",
    "guard": "Decisao do Guard",
    "executed": "Comando executado",
    "finding": "Achado registrado",
    "verify_evidence": "Verificacao de evidencia",
    "confidence": "Score de confianca",
    "schema_tightened": "Schema ajustado",
    "box_mode": "Modo de teste",
    "scope_change": "Mudanca de escopo",
    "synth_parse_degraded": "Parsing degradado",
    "finding_target_out_of_scope": "Achado fora de escopo",
    "steering_directive_applied": "Diretiva do operador (steering)",
}


def event_label(event: str) -> str:
    return _EVENT_LABELS.get(event, event or "evento")


def _truncate(value, n: int = 160) -> str:
    s = str(value if value is not None else "")
    return s if len(s) <= n else s[: n - 1] + "…"


def summarize_event(ev: dict) -> dict:
    """Traduz UM evento cru do audit.jsonl num resumo de uma linha pronto
    pra exibicao. Nunca inventa nada que nao esteja no evento original -
    so escolhe quais campos ja gravados aparecem no resumo."""
    ev = ev or {}
    event = str(ev.get("event", ""))
    label = event_label(event)
    severity = str(ev.get("severity") or "info")
    detail = ""

    if event == "lifecycle":
        detail = _truncate(ev.get("msg", ""))
    elif event == "llm_call":
        detail = (f"papel={ev.get('role', '')} modelo={ev.get('model', '')} "
                 f"tokens_in={ev.get('tokens_in', 0)} "
                 f"tokens_out={ev.get('tokens_out', 0)} "
                 f"custo_usd={ev.get('cost_usd', 0)}")
    elif event == "command_generated":
        detail = (f"passo={ev.get('step', '')} ferramenta={ev.get('tool', '')} "
                 f"objetivo={_truncate(ev.get('objective', ''), 100)} "
                 f"comando={_truncate(ev.get('command', ''))}")
    elif event == "guard":
        approved = ev.get("approved")
        detail = (f"passo={ev.get('step', '')} veredito={ev.get('verdict', '')} "
                 f"aprovado={'sim' if approved else 'nao'} "
                 f"motivo={_truncate(ev.get('reason', ''), 100)}")
        severity = "info" if approved else "warning"
    elif event == "executed":
        detail = (f"passo={ev.get('step', '')} "
                 f"codigo_saida={ev.get('exit_code', '')} "
                 f"duracao_s={ev.get('duration_s', '')} "
                 f"fase={ev.get('phase', '') or '-'}")
        if ev.get("exit_code") not in (0, "0", None):
            severity = "warning"
    elif event == "finding":
        detail = (f"{ev.get('finding_id', '')} - "
                 f"{_truncate(ev.get('title', ''), 100)} "
                 f"[{ev.get('severity', '')}]")
    elif event == "verify_evidence":
        detail = (f"achado={ev.get('finding', '')} "
                 f"confirmado={'sim' if ev.get('confirmed') else 'nao'} "
                 f"veredito={ev.get('verdict', '')}")
    elif event == "confidence":
        detail = (f"achado={ev.get('finding', '')} score={ev.get('score', '')} "
                 f"faixa={ev.get('band', '')}")
    elif event == "schema_tightened":
        detail = (f"etapa={ev.get('stage', '')} "
                 f"titulo={_truncate(ev.get('title', ''), 100)}")
    elif event == "box_mode":
        detail = f"modo={ev.get('mode', '')} origem={ev.get('source', '')}"
    elif event == "scope_change":
        detail = "escopo do run foi alterado durante a execucao"
    elif event == "synth_parse_degraded":
        detail = f"motivo={_truncate(ev.get('reason', ''), 120)}"
        severity = "warning"
    elif event == "finding_target_out_of_scope":
        detail = (f"titulo={_truncate(ev.get('title', ''), 100)} "
                 f"alvo={_truncate(ev.get('target', ''), 80)}")
        severity = "warning"
    elif event == "steering_directive_applied":
        detail = (f"de={ev.get('author', '')}: "
                 f"{_truncate(ev.get('text', ''), 140)}")
    else:
        # evento desconhecido/futuro: nunca descarta em silencio, so mostra
        # os campos crus (ja redigidos no momento da gravacao).
        extra = {k: v for k, v in ev.items() if k not in ("ts", "event")}
        detail = _truncate(extra)

    return {
        "ts": str(ev.get("ts", "")),
        "event": event,
        "label": label,
        "detail": detail,
        "severity": severity,
    }


def build_feed(events: List[dict], *, limit: Optional[int] = None) -> List[dict]:
    """Converte a lista crua de eventos (ja lida de audit.jsonl pelo
    viewer) num feed cronologico resumido, do MAIS RECENTE pro mais antigo
    (o que aconteceu agora e o que mais importa acompanhar "ao vivo").
    `limit` corta o feed pelos N mais recentes (padrao: sem corte) - util
    pra runs longos nao deixarem a pagina enorme."""
    out = [summarize_event(ev) for ev in (events or [])]
    out.reverse()
    if limit is not None:
        out = out[:limit]
    return out
