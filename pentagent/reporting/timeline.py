"""
pentagent.reporting.timeline - Timeline de exposicao por ativo (Fase 72).

Visao LONGITUDINAL de um host ao longo de multiplos engajamentos (relevante
para engajamentos recorrentes como VENDITOR-2026/CONECTA, ver memoria do
operador) - "como a postura de seguranca deste alvo evoluiu", nao so "o que
existe agora" (isso ja e o relatorio de UM run) nem "o que mudou entre DUAS
execucoes especificas" (isso ja e o diff da Fase 71).

Reaproveita DUAS coisas que ja existem, sem duplicar logica:
  - pentagent.reporting.history (Fase 34): correlacao de achados do MESMO
    host entre runs, com veredito (novo/persistente/regressao/divergente);
  - pentagent.knowledge.snapshot.diff_graphs (Fase 70/71): diff de
    superficie (ativos/endpoints/vulns) entre execucoes CONSECUTIVAS do
    mesmo host.

O resultado e uma lista de eventos cronologicos de 3 tipos ("run",
"finding", "surface_diff") - deterministico, sem chamada de LLM, mesmo
espirito de coverage_report/diff_graphs.
"""
from __future__ import annotations

from typing import Dict, List, Tuple

from pentagent.knowledge import TargetGraph
from pentagent.knowledge.snapshot import diff_graphs
from pentagent.reporting import history as _history


def _runs_for_host(host: str, runs_dir=None) -> List[Tuple[str, str, str, TargetGraph]]:
    """(run_id, created, engagement, graph) de todo run conhecido cujo
    alvo normaliza para `host` (mesmo criterio de target_host() usado por
    /history), em ordem cronologica (mesmo criterio de desempate de
    history.collect_observations: created, depois run_id)."""
    # import tardio: evita ciclo (viewer importa este modulo)
    from pentagent.reporting.viewer import _load_state, _runs_dir, known_runs

    out = []
    for rid in known_runs(runs_dir):
        state = _load_state(_runs_dir(runs_dir) / rid)
        if state is None:
            continue
        targets = list(getattr(state, "targets", []) or [])
        run_host = _history.target_host(", ".join(targets))
        if run_host != host:
            continue
        created = str(getattr(state, "created", "") or "")
        engagement = str(getattr(state, "engagement", "") or "")
        graph = getattr(state, "graph", None) or TargetGraph()
        out.append((rid, created, engagement, graph))
    out.sort(key=lambda t: (t[1] or "9999-99-99", t[0]))
    return out


def build_timeline(host: str, runs_dir=None) -> List[dict]:
    """Monta a timeline cronologica de eventos pra UM host. Lista vazia
    se o host nao tiver nenhum run conhecido (nunca levanta excecao)."""
    runs = _runs_for_host(host, runs_dir)
    events: List[dict] = []

    for rid, created, engagement, _graph in runs:
        events.append({"type": "run", "ts": created, "run_id": rid,
                       "engagement": engagement})

    obs = [o for o in _history.collect_observations(runs_dir) if o.host == host]
    for lin in _history.correlate_host(obs):
        for o in lin.observations:
            events.append({
                "type": "finding", "ts": o.created, "run_id": o.run_id,
                "title": lin.title, "category": lin.category,
                "severity": o.severity, "status": o.status,
                "lineage_verdict": lin.verdict,
            })

    for (rid_a, _ca, _ea, graph_a), (rid_b, created_b, _eb, graph_b) in \
            zip(runs, runs[1:]):
        d = diff_graphs(graph_a, graph_b)
        total = (len(d["assets"]["new"]) + len(d["assets"]["removed"])
                + len(d["endpoints"]["new"]) + len(d["endpoints"]["removed"])
                + len(d["endpoints"]["changed"])
                + len(d["vulns"]["new"]) + len(d["vulns"]["removed"]))
        if total == 0:
            continue
        events.append({"type": "surface_diff", "ts": created_b,
                       "from_run_id": rid_a, "to_run_id": rid_b, "diff": d})

    events.sort(key=lambda e: (e.get("ts") or "9999-99-99", e.get("run_id", "")))
    return events


def hosts_with_timeline(runs_dir=None) -> List[str]:
    """Hosts com pelo menos 2 runs conhecidos - mesmo CORTE de
    correlate_all (um unico run ainda nao tem 'evolucao' pra mostrar),
    mas calculado direto da lista de runs (nao de achados): um host sem
    NENHUM achado em nenhum run ainda assim tem timeline (run + possivel
    surface_diff), entao nao pode depender de collect_observations()."""
    # import tardio: evita ciclo (viewer importa este modulo)
    from pentagent.reporting.viewer import _load_state, _runs_dir, known_runs

    run_ids_by_host: Dict[str, set] = {}
    for rid in known_runs(runs_dir):
        state = _load_state(_runs_dir(runs_dir) / rid)
        if state is None:
            continue
        targets = list(getattr(state, "targets", []) or [])
        host = _history.target_host(", ".join(targets))
        if not host:
            continue
        run_ids_by_host.setdefault(host, set()).add(rid)
    return sorted(h for h, rids in run_ids_by_host.items() if len(rids) >= 2)
