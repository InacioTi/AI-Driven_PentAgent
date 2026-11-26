"""
pentagent.reporting.history - Correlacao historica por alvo (Fase 34 - task).

O modo RETESTE (`pentagent/retest/`) ja compara UM laudo anterior
declarado contra UMA reexecucao nova e decide persiste/corrigido/
inconclusivo, fail-closed (nunca afirma "corrigido" sem reproduzir e nao
encontrar o sinal - ver `pentagent.retest.compare`). Este modulo olha
para TODOS os runs conhecidos de uma vez e CORRELACIONA achados do MESMO
alvo ao longo do tempo, sem exigir que o operador declare manualmente
qual e "o laudo anterior" - util pra responder "esse alvo ja foi testado
antes? o que mudou entre campanhas?" direto no viewer, sem reteste manual.

Mesma filosofia fail-closed do modo RETESTE: a correlacao NUNCA afirma
que um achado foi corrigido so porque nao reaparece num run mais recente
(pode simplesmente nao ter sido testado de novo nesse run) - so
classifica um veredito mais forte (REGRESSAO) quando ha evidencia
POSITIVA de oscilacao de status (confirmado -> algo diferente ->
confirmado de novo), nunca por ausencia interpretada.
"""
from __future__ import annotations

import difflib
import re
from dataclasses import dataclass, field
from typing import Dict, List
from urllib.parse import urlparse

from pentagent.reporting.viewer import _load_state, _runs_dir, known_runs

# mesmo limiar calibrado usado em pentagent/reporting/dedup.py - achados do
# MESMO host com texto parecido o bastante sao tratados como o mesmo evento
# real observado em campanhas diferentes.
SIMILARITY_THRESHOLD = 0.72

NOVO = "novo"
PERSISTENTE = "persistente"
REGRESSAO = "regressao"
DIVERGENTE = "ultima_observacao_diverge"


def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", (s or "").strip().lower())


def target_host(target: str) -> str:
    """Normaliza um alvo (URL completa ou host cru) para o HOST - e o
    nivel que faz sentido pra 'por alvo' quando o mesmo cliente tem varios
    endpoints/paths testados ao longo de campanhas diferentes."""
    t = (target or "").strip()
    if not t:
        return ""
    parsed = urlparse(t if "://" in t else f"//{t}")
    host = parsed.hostname or parsed.netloc or t
    return host.lower().strip("/")


@dataclass
class Observation:
    run_id: str
    created: str
    engagement: str
    target: str
    host: str
    finding_id: str
    title: str
    category: str
    severity: str
    status: str


def _finding_text(title: str, category: str) -> str:
    return _norm(f"{category} {title}")


def _same_event(a: Observation, b: Observation) -> bool:
    if a.host != b.host:
        return False
    if a.category and b.category and _norm(a.category) != _norm(b.category):
        return False
    ratio = difflib.SequenceMatcher(
        None, _finding_text(a.title, a.category),
        _finding_text(b.title, b.category)).ratio()
    return ratio >= SIMILARITY_THRESHOLD


def collect_observations(runs_dir=None) -> List[Observation]:
    """Uma `Observation` por achado de cada run conhecido, em ordem
    cronologica por `created` (runs sem `created` ficam por ultimo, nunca
    quebram a ordenacao)."""
    obs: List[Observation] = []
    for rid in known_runs(runs_dir):
        state = _load_state(_runs_dir(runs_dir) / rid)
        if state is None:
            continue
        created = str(getattr(state, "created", "") or "")
        engagement = str(getattr(state, "engagement", "") or "")
        fallback_host = target_host(
            ", ".join(getattr(state, "targets", []) or []))
        for f in (getattr(state, "findings", []) or []):
            target = str(getattr(f, "target", "") or "")
            obs.append(Observation(
                run_id=rid, created=created, engagement=engagement,
                target=target, host=target_host(target) or fallback_host,
                finding_id=str(getattr(f, "id", "")),
                title=str(getattr(f, "title", "")),
                category=str(getattr(f, "category", "")),
                severity=str(getattr(f, "severity", "")),
                status=str(getattr(f, "status", "candidato") or "candidato"),
            ))
    obs.sort(key=lambda o: (o.created or "9999-99-99", o.run_id))
    return obs


def group_by_host(observations: List[Observation]) -> Dict[str, List[Observation]]:
    groups: Dict[str, List[Observation]] = {}
    for o in observations:
        if not o.host:
            continue
        groups.setdefault(o.host, []).append(o)
    return groups


@dataclass
class Lineage:
    host: str
    title: str
    category: str
    observations: List[Observation] = field(default_factory=list)
    verdict: str = NOVO

    def to_dict(self) -> dict:
        return {
            "host": self.host, "title": self.title, "category": self.category,
            "verdict": self.verdict,
            "observations": [o.__dict__ for o in self.observations],
        }


def _verdict_for(obs_sorted: List[Observation]) -> str:
    """Fail-closed por design (mesma filosofia do modo RETESTE - ver
    `pentagent.retest.compare`): nunca afirma que um achado foi corrigido
    so pela ausencia numa campanha posterior - so classifica REGRESSAO
    quando ha evidencia POSITIVA de oscilacao de status observada
    (confirmado -> algo diferente -> confirmado de novo)."""
    if len(obs_sorted) <= 1:
        return NOVO
    statuses = [o.status for o in obs_sorted]
    if all(s == "confirmado" for s in statuses):
        return PERSISTENTE
    saw_confirmed = False
    saw_drop_after_confirmed = False
    for s in statuses:
        if s == "confirmado":
            if saw_drop_after_confirmed:
                return REGRESSAO
            saw_confirmed = True
        elif saw_confirmed:
            saw_drop_after_confirmed = True
    return DIVERGENTE


def correlate_host(obs_for_host: List[Observation]) -> List[Lineage]:
    """Agrupa as observacoes de UM host em linhagens (mesmo evento real
    observado ao longo do tempo), em ordem cronologica, e classifica o
    veredito de cada linhagem. Greedy, comparando contra o PRIMEIRO
    (representante) de cada linhagem ja aberta - mesma heuristica usada
    em `pentagent.reporting.dedup.dedupe_for_report`."""
    lineages: List[Lineage] = []
    for o in obs_for_host:
        match = None
        for lin in lineages:
            if _same_event(lin.observations[0], o):
                match = lin
                break
        if match is None:
            lineages.append(Lineage(host=o.host, title=o.title,
                                    category=o.category, observations=[o]))
        else:
            match.observations.append(o)
    for lin in lineages:
        lin.verdict = _verdict_for(lin.observations)
    return lineages


def correlate_all(runs_dir=None) -> Dict[str, List[Lineage]]:
    """Correlaciona achados de TODOS os runs conhecidos, agrupados por
    host. So inclui hosts alimentados por mais de UM run distinto (um
    unico run nao tem historico pra correlacionar ainda)."""
    by_host = group_by_host(collect_observations(runs_dir))
    out: Dict[str, List[Lineage]] = {}
    for host, obs in by_host.items():
        run_ids = {o.run_id for o in obs}
        if len(run_ids) < 2:
            continue
        out[host] = correlate_host(obs)
    return out
