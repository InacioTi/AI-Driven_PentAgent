"""
pentagent.reporting.assets - Inventario de ativos/escopo (Fase 56 - task).

Ate aqui, "quais ativos esse Red Team ja tocou" exigia abrir run por run e
olhar os alvos declarados (`state.targets`) ou os alvos de cada achado -
nao havia uma visao unica cross-run tipo a pagina "Assets" do ARTEX. Este
modulo agrega por HOST (reusando `target_host()` ja existente desde a
Fase 34/`history.py` - mesmo criterio de agrupamento do `/history`, nunca
uma heuristica nova) quantos runs/engajamentos ja tocaram cada ativo e
quantos achados (total/confirmados/por severidade) ele acumulou - so
contagem, nunca reclassifica nem altera nenhum achado.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List

from pentagent.reporting.history import target_host
from pentagent.reporting.viewer import _load_state, _runs_dir, known_runs


@dataclass
class AssetItem:
    host: str
    runs: List[str] = field(default_factory=list)
    engagements: List[str] = field(default_factory=list)
    total_findings: int = 0
    confirmados: int = 0
    por_severidade: Dict[str, int] = field(default_factory=dict)
    last_seen: str = ""

    def to_dict(self) -> dict:
        d = self.__dict__.copy()
        d["por_severidade"] = dict(self.por_severidade)
        d["runs"] = list(self.runs)
        d["engagements"] = list(self.engagements)
        return d


def collect_assets(runs_dir=None) -> List[AssetItem]:
    """Um `AssetItem` por HOST distinto ja visto em QUALQUER run conhecido
    - como alvo declarado (`state.targets`) OU como alvo de um achado
    (cobre o caso de um achado em host fora da lista original de alvos,
    ex.: redirecionamento/subdominio descoberto durante o proprio run)."""
    agg: Dict[str, AssetItem] = {}

    for rid in known_runs(runs_dir):
        state = _load_state(_runs_dir(runs_dir) / rid)
        if state is None:
            continue
        created = str(getattr(state, "created", "") or "")
        engagement = str(getattr(state, "engagement", "") or "")
        findings = getattr(state, "findings", []) or []

        hosts_this_run = set()
        for t in (getattr(state, "targets", []) or []):
            h = target_host(t)
            if h:
                hosts_this_run.add(h)
        for f in findings:
            h = target_host(str(getattr(f, "target", "") or ""))
            if h:
                hosts_this_run.add(h)

        for h in hosts_this_run:
            item = agg.setdefault(h, AssetItem(host=h))
            if rid not in item.runs:
                item.runs.append(rid)
            if engagement and engagement not in item.engagements:
                item.engagements.append(engagement)
            if created and created > item.last_seen:
                item.last_seen = created

        for f in findings:
            h = target_host(str(getattr(f, "target", "") or ""))
            if not h:
                continue
            item = agg[h]
            item.total_findings += 1
            if str(getattr(f, "status", "") or "") == "confirmado":
                item.confirmados += 1
            sev = str(getattr(f, "severity", "") or "Info")
            item.por_severidade[sev] = item.por_severidade.get(sev, 0) + 1

    return sorted(
        agg.values(),
        key=lambda i: (-i.confirmados, -i.total_findings, i.host),
    )
