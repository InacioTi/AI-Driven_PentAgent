"""
pentagent.reporting.inbox - Inbox de achados cross-run (Fase 36 - task).

Ate aqui, todo achado so era visivel dentro da pagina de UM run
(`/run/<id>#achados`) - triar achados de VARIOS runs (ex.: revisar todo
`candidato` ainda pendente de verificacao antes de assinar um lote de
laudos) exigia abrir run por run manualmente. Este modulo junta os
achados de TODOS os runs conhecidos numa unica lista plana, ordenavel e
filtravel por status/severidade - uma central de triagem, nao mais um
relatorio novo: cada achado aqui e so um link de volta pro run de
origem, nenhum dado e duplicado ou reescrito.

Prioridade de exibicao (default, sem filtro): achados `candidato` primeiro
(o que realmente precisa de atencao humana), depois por severidade -
Critical/High/Medium/Low/Info - e dentro de cada grupo, mais recentes
primeiro. Isso e so ordenacao de EXIBICAO; nunca altera status/severidade
do achado em si.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List

from pentagent.reporting.viewer import _load_state, _runs_dir, known_runs

_SEV_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
_STATUS_RANK = {"candidato": 0, "confirmado": 1, "falso_positivo": 2}


@dataclass
class InboxItem:
    run_id: str
    created: str
    engagement: str
    finding_id: str
    title: str
    severity: str
    status: str
    category: str
    target: str
    confidence_band: str

    def to_dict(self) -> dict:
        return self.__dict__.copy()


def collect_inbox(runs_dir=None) -> List[InboxItem]:
    """Um `InboxItem` por achado de cada run conhecido - nenhum dado novo,
    so achatamento do que ja existe em cada `state.json`."""
    items: List[InboxItem] = []
    for rid in known_runs(runs_dir):
        state = _load_state(_runs_dir(runs_dir) / rid)
        if state is None:
            continue
        created = str(getattr(state, "created", "") or "")
        engagement = str(getattr(state, "engagement", "") or "")
        for f in (getattr(state, "findings", []) or []):
            items.append(InboxItem(
                run_id=rid, created=created, engagement=engagement,
                finding_id=str(getattr(f, "id", "")),
                title=str(getattr(f, "title", "")),
                severity=str(getattr(f, "severity", "") or "Info"),
                status=str(getattr(f, "status", "candidato") or "candidato"),
                category=str(getattr(f, "category", "") or ""),
                target=str(getattr(f, "target", "") or ""),
                confidence_band=str(getattr(f, "confidence_band", "") or ""),
            ))
    return items


def filter_inbox(items: List[InboxItem], *, status: str = "",
                 severity: str = "", engagement: str = "",
                 category: str = "") -> List[InboxItem]:
    """Filtro por igualdade exata (case-insensitive); campo vazio = sem
    filtro nessa dimensao. Determinista, sem heuristica de texto livre."""
    def norm(s: str) -> str:
        return (s or "").strip().lower()

    out = items
    if status:
        out = [i for i in out if norm(i.status) == norm(status)]
    if severity:
        out = [i for i in out if norm(i.severity) == norm(severity)]
    if engagement:
        out = [i for i in out if norm(i.engagement) == norm(engagement)]
    if category:
        out = [i for i in out if norm(i.category) == norm(category)]
    return out


class _Desc(str):
    """String que inverte a comparacao - usada so pra ordenar `created`
    decrescente (mais recente primeiro) dentro de uma `sorted()` com
    varias chaves de direcoes diferentes (status/severidade crescentes,
    data decrescente), sem precisar de duas chamadas de sort (que
    quebraria a estabilidade combinada das chaves)."""

    def __lt__(self, other):
        return str.__gt__(self, other)

    def __gt__(self, other):
        return str.__lt__(self, other)


def sort_for_triage(items: List[InboxItem]) -> List[InboxItem]:
    """Ordem de exibicao padrao: candidato > confirmado > falso_positivo;
    dentro de cada status, Critical > ... > Info; dentro de cada
    severidade, run mais recente primeiro. So ordenacao - nunca altera o
    achado em si."""
    return sorted(items, key=lambda i: (
        _STATUS_RANK.get(i.status, 1),
        _SEV_RANK.get(i.severity, 4),
        _Desc(i.created or ""),
    ))


def summarize(items: List[InboxItem]) -> Dict[str, int]:
    """Contagem por status - usada no cabecalho da pagina de inbox."""
    out: Dict[str, int] = {}
    for i in items:
        out[i.status] = out.get(i.status, 0) + 1
    return out


def summarize_severity(items: List[InboxItem]) -> Dict[str, int]:
    """Contagem por severidade (Fase 54) - alimenta os cards de
    estatisticas da pagina `/inbox` (inspirados no breakdown "Critical/
    High/Medium/Low" do ARTEX). So contagem - nunca reclassifica nada."""
    out: Dict[str, int] = {}
    for i in items:
        out[i.severity] = out.get(i.severity, 0) + 1
    return out
