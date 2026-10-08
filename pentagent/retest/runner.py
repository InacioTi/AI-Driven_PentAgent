"""
pentagent.retest.runner - Fase 14 / P5.5: orquestracao do modo reteste.

Fluxo (o mesmo contrato de seguranca do pentest normal):

    laudo anterior
      -> parse_prior_report      (P5.1, sem inferencia)
      -> apply_retest_scope      (P5.4, interseccao com a allowlist atual)
      -> build_retest_step       (P5.2, registry tipado)
      -> Guard.evaluate          (bloqueio/escopo/comandos destrutivos)
      -> Guard.request_approval  (HITL para risco 'caution')
      -> executor(command)       (injetavel; no CLI usa o executor guardado)
      -> decide                  (P5.3, persiste/corrigido/inconclusivo)

Artefatos gravados em ``<run_dir>/retest/``:
  * ``report.md``   - laudo de reteste (P5.6);
  * ``results.json``- passos, resultados, escopo, metadados e hashes.

Eventos de auditoria vao para o ``audit.jsonl`` do run (mesma trilha), com
``phase="retest"``, o que faz a secao de tempo (P4) funcionar para reteste sem
codigo extra.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from pentagent.retest.cases import RetestStep, build_retest_step
from pentagent.retest.compare import RetestResult, decide, summarize
from pentagent.retest.report import render_retest_report
from pentagent.retest.report_parser import PriorReport, parse_prior_report
from pentagent.retest.scope import RetestScopeResult, apply_retest_scope
from pentagent.safety.audit import AuditLog
from pentagent.safety.guard import BLOCKED, Guard
from pentagent.tools.spec import noise_of

SCHEMA = "pentagent.retest-run/1"
DEFAULT_RISK_POLICY = {"safe": "auto", "caution": "ask", "blocked": "never"}

Executor = Callable[[str], Dict[str, Any]]


@dataclass
class RetestRun:
    run_dir: Path
    prior: PriorReport
    scope_result: RetestScopeResult
    steps: List[RetestStep] = field(default_factory=list)
    results: List[RetestResult] = field(default_factory=list)
    summary: Dict[str, Any] = field(default_factory=dict)
    report_path: str = ""
    results_path: str = ""
    started: str = ""
    finished: str = ""

    @property
    def counts(self) -> Dict[str, int]:
        return dict(self.summary)

    def to_dict(self) -> dict:
        return {
            "schema": SCHEMA,
            "started": self.started,
            "finished": self.finished,
            "summary": dict(self.summary),
            "prior": self.prior.to_dict(),
            "scope": self.scope_result.to_dict(),
            "steps": [s.to_dict() for s in self.steps],
            "results": [r.to_dict() for r in self.results],
            "report_path": self.report_path,
        }


def _deny(step: RetestStep, reason: str) -> RetestStep:
    step.status = "inconclusivo"
    step.reason = reason
    return step


def run_retest(prior_report, run_dir, scope=None, executor: Optional[Executor] = None,
               guard: Optional[Guard] = None,
               risk_policy: Optional[dict] = None,
               allow_discovery: bool = False,
               template: str = "pentagent-v1",
               started: str = "", finished: str = "") -> RetestRun:
    """Executa o modo reteste de ponta a ponta e grava os artefatos."""
    run_dir = Path(run_dir)
    rt_dir = run_dir / "retest"
    rt_dir.mkdir(parents=True, exist_ok=True)
    policy = dict(risk_policy or DEFAULT_RISK_POLICY)

    prior = parse_prior_report(prior_report, template=template)
    scope_result = apply_retest_scope(prior.cases, scope,
                                      allow_discovery=allow_discovery)
    audit = AuditLog(run_dir)
    audit.lifecycle("retest_start", source="retest",
                    prior_sha256=prior.sha256, prior_total=prior.total,
                    allowed=len(scope_result.allowed),
                    blocked=len(scope_result.blocked))
    audit.scope_change(**scope_result.audit_event())

    steps: List[RetestStep] = []
    results: List[RetestResult] = []
    aborted = ""

    for idx, case in enumerate(scope_result.allowed, 1):
        step = build_retest_step(case)
        if step.ready and guard is not None and not aborted:
            if Guard.check_kill_switch(run_dir):
                aborted = "kill switch ativo na trilha do run"
            else:
                decision = guard.evaluate(step.command)
                approved = False
                if decision.verdict != BLOCKED:
                    approved = Guard.request_approval(
                        step.command, decision, policy,
                        noise=noise_of(step.tool))
                audit.guard(step=idx, command=step.command,
                            verdict=decision.verdict, reason=decision.reason,
                            approved=approved)
                if not approved:
                    step = _deny(step, f"guard/HITL negou a execucao: "
                                       f"{decision.verdict} - {decision.reason}")
        if aborted and step.ready:
            step = _deny(step, f"reteste interrompido: {aborted}")

        run: Optional[Dict[str, Any]] = None
        if step.ready and executor is not None:
            t0 = time.perf_counter()
            try:
                run = executor(step.command) or {}
            except Exception as exc:                      # fail-closed
                run = {"status": "erro", "output": f"executor falhou: {exc}"}
            duration = time.perf_counter() - t0
            run.setdefault("command", step.command)
            audit.executed(step=idx, command=step.command,
                           exit_code=0 if run.get("status") == "ok" else 1,
                           duration_s=round(duration, 3),
                           output_chars=len(run.get("output") or ""),
                           phase="retest")
        elif step.ready:
            step = _deny(step, "nenhum executor configurado para o reteste")

        result = decide(case, step, run)
        steps.append(step)
        results.append(result)
        audit.log("retest_case", case_id=case.case_id,
                  decision=result.decision, tool=step.tool,
                  reason=result.reason, sufficient=case.sufficient)

    summary = summarize(results)
    summary["not_retested"] = [
        {"case_id": c.case_id, "missing": list(c.missing)}
        for c in prior.cases if c.case_id not in set(scope_result.allowed_ids)
    ]
    audit.lifecycle("retest_end", **{k: v for k, v in summary.items()
                                     if k != "not_retested"})

    finished = finished or time.strftime("%Y-%m-%dT%H:%M:%S")
    results_path = rt_dir / "results.json"
    report_path = rt_dir / "report.md"

    report_md = render_retest_report(prior, scope_result, results,
                                     run_dir=run_dir, started=started,
                                     finished=finished,
                                     events=audit.read_all())
    report_path.write_text(report_md, encoding="utf-8")

    out = RetestRun(run_dir=run_dir, prior=prior, scope_result=scope_result,
                    steps=steps, results=results, summary=summary,
                    report_path=str(report_path), results_path=str(results_path),
                    started=started, finished=finished)
    results_path.write_text(
        json.dumps(out.to_dict(), ensure_ascii=False, indent=2, default=str),
        encoding="utf-8")
    return out
