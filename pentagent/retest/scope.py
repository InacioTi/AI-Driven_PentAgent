"""
pentagent.retest.scope - Fase 14 / P5.4: escopo do reteste.

O reteste NAO amplia o escopo do engagement: os alvos do laudo anterior sao
INTERSECTADOS com a allowlist atual (``pentagent.safety.scope.Scope``). Um
achado cujo host saiu do escopo (ou caiu na denylist) e registrado como
``blocked`` - nunca executado - e aparece explicitamente no relatorio de
reteste, para que a ausencia de resultado nao seja confundida com correcao.

Descoberta por padrao e DESLIGADA (``allow_discovery=False``): um caso sem alvo
localizavel nao vira uma varredura nova, a menos que o operador peca.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from pentagent.retest.cases import host_of
from pentagent.retest.report_parser import RetestCase
from pentagent.safety.scope import Scope

SOURCE = "retest"


@dataclass
class RetestScopeResult:
    allowed: List[RetestCase] = field(default_factory=list)
    blocked: List[Dict[str, str]] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    @property
    def allowed_ids(self) -> List[str]:
        return [c.case_id for c in self.allowed]

    @property
    def blocked_ids(self) -> List[str]:
        return [b["case_id"] for b in self.blocked]

    def to_dict(self) -> dict:
        return {
            "allowed": [c.case_id for c in self.allowed],
            "blocked": list(self.blocked),
            "notes": list(self.notes),
        }

    def audit_event(self) -> Dict[str, Any]:
        """Evento ``scope_change`` para a trilha de auditoria (P2.1/P5)."""
        return {
            "source": SOURCE,
            "allowed": self.allowed_ids,
            "blocked": list(self.blocked),
            "notes": list(self.notes),
        }


def _coerce_scope(scope) -> Optional[Scope]:
    if scope is None:
        return None
    if isinstance(scope, Scope):
        return scope
    if isinstance(scope, (list, tuple, set)):
        return Scope([str(e) for e in scope])
    if isinstance(scope, str):
        return Scope([scope])
    raise TypeError(f"escopo nao suportado para reteste: {type(scope)!r}")


def apply_retest_scope(cases: List[RetestCase], scope=None,
                       allow_discovery: bool = False) -> RetestScopeResult:
    """Filtra os casos do laudo pelo escopo autorizado atual."""
    result = RetestScopeResult()
    sc = _coerce_scope(scope)
    if sc is None:
        result.notes.append(
            "nenhum escopo informado: reteste sem filtro de allowlist "
            "(a responsabilidade de escopo fica com o Guard/comando)")
    for case in cases:
        host = host_of(case)
        if not host:
            entry = {"case_id": case.case_id, "target": case.location,
                     "reason": "sem alvo localizavel no laudo"}
            if allow_discovery:
                result.allowed.append(case)
                result.notes.append(
                    f"{case.case_id}: sem alvo localizavel, mantido por "
                    "allow_discovery=True")
            else:
                result.blocked.append(entry)
            continue
        if sc is not None and not sc.contains_url(case.location or host) \
                and not sc.contains_host(host):
            reason = ("fora do escopo autorizado (denylist)"
                      if sc.is_denied(host)
                      else "fora do escopo autorizado (allowlist)")
            result.blocked.append({"case_id": case.case_id,
                                   "target": case.location or host,
                                   "reason": reason})
            continue
        result.allowed.append(case)
    return result
