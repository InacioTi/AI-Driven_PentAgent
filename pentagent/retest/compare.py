"""
pentagent.retest.compare - Fase 14 / P5.3: decisao de 3 vias.

Compara a ASSINATURA reproduzivel declarada no laudo anterior com a saida BRUTA
da reexecucao e decide, de forma DETERMINISTICA:

    persiste      - a assinatura reaparece literalmente na resposta nova;
    corrigido     - a reexecucao respondeu com sucesso e a assinatura NAO
                    reaparece (com sinal de contraste: controle, se houver);
    inconclusivo  - qualquer situacao em que nao se pode afirmar correcao:
                    passo nao reconstruido, execucao sem status ok, resposta
                    vazia, ou ausencia de assinatura reproduzivel no laudo.

Regra anti-falso-positivo (explicita): FAIL-CLOSED. Nao conseguir reproduzir
NUNCA vira "corrigido" - vira "inconclusivo", de modo que um alvo inacessivel,
um WAF novo, uma autenticacao expirada ou uma ferramenta ausente nao sejam
mascarados como remediacao.

A ordenacao do veredito nao usa LLM: usa ``support_in_raw`` (mesma ancora da
Fase 3/P1) sobre o texto observado.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from pentagent.retest.cases import RetestStep
from pentagent.retest.report_parser import RetestCase
from pentagent.safety.evidence import support_in_raw

PERSISTE = "persiste"
CORRIGIDO = "corrigido"
INCONCLUSIVO = "inconclusivo"

DECISIONS = (PERSISTE, CORRIGIDO, INCONCLUSIVO)
EVIDENCE_EXCERPT = 600


@dataclass
class RetestResult:
    case_id: str = ""
    decision: str = INCONCLUSIVO
    title: str = ""
    prior_severity: str = ""
    target: str = ""
    tool: str = ""
    command: str = ""
    signature: str = ""
    reason: str = ""
    evidence: str = ""
    output_sha256: str = ""
    output_chars: int = 0
    matched_tokens: int = 0
    total_tokens: int = 0
    control_used: bool = False
    metrics: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "case_id": self.case_id,
            "decision": self.decision,
            "title": self.title,
            "prior_severity": self.prior_severity,
            "target": self.target,
            "tool": self.tool,
            "command": self.command,
            "signature": self.signature,
            "reason": self.reason,
            "evidence": self.evidence,
            "output_sha256": self.output_sha256,
            "output_chars": self.output_chars,
            "matched_tokens": self.matched_tokens,
            "total_tokens": self.total_tokens,
            "control_used": self.control_used,
            "metrics": dict(self.metrics),
        }


def _excerpt(text: str, limit: int = EVIDENCE_EXCERPT) -> str:
    text = (text or "").strip()
    if len(text) <= limit:
        return text
    return text[:limit].rstrip() + " ...[truncado]"


def _base(case: RetestCase, step: RetestStep,
          run: Optional[dict]) -> RetestResult:
    res = RetestResult(
        case_id=case.case_id,
        title=case.title,
        prior_severity=case.severity,
        target=case.location,
        tool=step.tool,
        command=(run or {}).get("command") or step.command,
        signature=case.signature,
    )
    return res


def decide(case: RetestCase, step: RetestStep, run: Optional[dict],
           control: Optional[dict] = None) -> RetestResult:
    """Decide persiste/corrigido/inconclusivo para um caso retestado.

    ``run``/``control`` sao os resultados crus
    ``{"status", "output", "command"?}`` (mesmo formato do
    ``Orchestrator._guarded_execute``).
    """
    res = _base(case, step, run)

    if not step.ready:
        res.decision = INCONCLUSIVO
        res.reason = "passo nao reconstruido: " + (step.reason or "?")
        return res
    if run is None:
        res.decision = INCONCLUSIVO
        res.reason = "sem resultado de execucao para o passo reconstruido"
        return res

    status = run.get("status")
    output = run.get("output") or ""
    res.output_chars = len(output)
    res.output_sha256 = hashlib.sha256(output.encode("utf-8")).hexdigest()
    res.evidence = _excerpt(output)

    if status != "ok":
        res.decision = INCONCLUSIVO
        res.reason = (f"reexecucao nao concluiu com sucesso (status={status}): "
                      "sem contraste material, correcao nao pode ser afirmada")
        return res
    if not output.strip():
        res.decision = INCONCLUSIVO
        res.reason = ("resposta vazia na reexecucao: nao ha contraste material "
                      "para afirmar correcao")
        return res

    signature = case.signature
    if not signature:
        res.decision = INCONCLUSIVO
        res.reason = ("laudo anterior nao declara assinatura reproduzivel "
                      "(payload/marcador): reteste sem ancora observavel")
        return res

    support = support_in_raw(signature, output)
    res.matched_tokens = support.matched
    res.total_tokens = support.total
    res.metrics = {"support_ratio": support.ratio,
                   "support_reason": support.reason}

    if support.supported:
        res.decision = PERSISTE
        res.reason = (f"assinatura '{_excerpt(signature, 80)}' reaparece na "
                      f"resposta nova ({support.reason}; "
                      f"sha256 saida={res.output_sha256[:16]})")
        return res

    if control is not None and control.get("status") == "ok":
        c_out = control.get("output") or ""
        res.control_used = True
        c_support = support_in_raw(signature, c_out)
        if c_support.supported and not support.supported:
            res.reason = (f"assinatura presente no controle mas AUSENTE na "
                          f"reexecucao do alvo ({support.reason})")
        elif not c_support.supported:
            res.reason = (f"assinatura ausente tambem no controle "
                          f"({support.reason}); contraste declarado")
        else:
            res.reason = support.reason
    else:
        res.reason = (f"assinatura '{_excerpt(signature, 80)}' nao reaparece na "
                      f"reexecucao bem-sucedida ({support.reason}; "
                      f"sha256 saida={res.output_sha256[:16]})")
    res.decision = CORRIGIDO
    return res


def summarize(results: List[RetestResult]) -> Dict[str, Any]:
    """Agrega as decisoes para o cabecalho/relatorio (numeros deterministicos)."""
    counts = {d: 0 for d in DECISIONS}
    for r in results:
        counts[r.decision] = counts.get(r.decision, 0) + 1
    return {
        "total": len(results),
        "persiste": counts[PERSISTE],
        "corrigido": counts[CORRIGIDO],
        "inconclusivo": counts[INCONCLUSIVO],
        "by_decision": counts,
    }
