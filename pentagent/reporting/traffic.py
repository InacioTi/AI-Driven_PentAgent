"""
pentagent.reporting.traffic - Log de trafego/requisicoes cross-run
(Fase 57 - task, ultima das quatro paginas inspiradas no ARTEX).

Ate aqui, "quais requisicoes HTTP o agente fez" so dava pra reconstruir
abrindo o `audit.jsonl` de um run por vez no feed de raciocinio (`/run/<id>/
feed`, Fase 37) e juntando mentalmente os eventos `command_generated`
(ferramenta + comando) com `guard` (aprovado/bloqueado) e `executed`
(codigo de saida/duracao) pelo mesmo `step` - nao havia uma visao CROSS-RUN
tipo a pagina "Traffic"/"Requests" do ARTEX.

Este modulo NAO grava nada novo: so LE o `audit.jsonl` ja existente de cada
run conhecido (reusando `_read_events` do viewer, Fase 22/37) e junta os
tres eventos do mesmo `step` numa unica linha de "requisicao". So entram
ferramentas que de fato fazem chamada de rede ao alvo (`HTTP_TRAFFIC_
TOOLS`, um subconjunto documentado de `pentagent.tools.base.NATIVE_TOOLS`
- Fase 3): ferramentas puramente locais/offline (`bin_hash`,
`search_exploit`, `cloud_iam_policy_lint`) ou de outro protocolo
(`ad_ldap_probe`, LDAP) ficam de fora por nao serem "trafego" no sentido
desta pagina.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

# Subconjunto de `pentagent.tools.base.NATIVE_TOOLS` (Fase 3) que de fato
# emite requisicao de rede contra o alvo/API - documentado aqui, nunca uma
# lista nova de ferramentas (so uma classificacao do que ja existe).
HTTP_TRAFFIC_TOOLS = {
    "http_probe", "http_request", "header_probe", "form_probe",
    "cors_probe", "dirfuzz", "inject_fuzz", "browser", "browser_login",
    "auth_login", "burp_mcp", "bbot_run",
    "cloud_s3_probe", "cloud_azure_blob_probe", "cloud_gcs_probe",
    "cloud_aad_tenant_probe", "cloud_aad_user_probe",
}


@dataclass
class TrafficItem:
    run_id: str
    step: int
    ts: str = ""
    tool: str = ""
    command: str = ""
    objective: str = ""
    phase: str = ""
    verdict: str = ""
    approved: Optional[bool] = None
    exit_code: Optional[int] = None
    duration_s: Optional[float] = None
    output_chars: Optional[int] = None


def _collect_run(run_id: str, run_path: Path) -> List[TrafficItem]:
    from pentagent.reporting.viewer import _read_events

    by_step: dict = {}
    for ev in _read_events(run_path):
        event = ev.get("event")
        step = ev.get("step")
        if step is None:
            continue
        item = by_step.setdefault(step, TrafficItem(run_id=run_id, step=step))
        if event == "command_generated":
            tool = str(ev.get("tool", "") or "")
            if tool not in HTTP_TRAFFIC_TOOLS:
                by_step.pop(step, None)
                continue
            item.tool = tool
            item.command = str(ev.get("command", "") or "")
            item.objective = str(ev.get("objective", "") or "")
            item.ts = str(ev.get("ts", "") or item.ts)
        elif event == "guard":
            item.verdict = str(ev.get("verdict", "") or "")
            item.approved = ev.get("approved")
        elif event == "executed":
            item.exit_code = ev.get("exit_code")
            item.duration_s = ev.get("duration_s")
            item.output_chars = ev.get("output_chars")
            item.phase = str(ev.get("phase", "") or "")
            if not item.ts:
                item.ts = str(ev.get("ts", "") or "")

    # so linhas que de fato viraram uma ferramenta HTTP conhecida (um
    # `guard`/`executed` sem o `command_generated` correspondente - ex.:
    # trilha truncada - nao tem como saber se era trafego, entao fica fora)
    return [it for it in by_step.values() if it.tool]


def collect_traffic(runs_dir=None, *, run_id: str = "",
                    tool: str = "") -> List[TrafficItem]:
    """Junta os eventos `command_generated`/`guard`/`executed` do MESMO
    `step`, pra TODOS os runs conhecidos (ou so `run_id`, se informado),
    filtrando pra ferramentas de rede (`HTTP_TRAFFIC_TOOLS`). Ordenado do
    mais recente pro mais antigo. So agregacao de leitura - nenhum evento
    novo e inventado ou reinterpretado."""
    from pentagent.reporting.viewer import _runs_dir, known_runs

    base = _runs_dir(runs_dir)
    rids = [run_id] if run_id else known_runs(runs_dir)
    out: List[TrafficItem] = []
    for rid in rids:
        run_path = base / rid
        if not run_path.exists():
            continue
        out.extend(_collect_run(rid, run_path))

    if tool:
        out = [it for it in out if it.tool == tool]

    out.sort(key=lambda it: (it.ts, it.run_id, it.step), reverse=True)
    return out
