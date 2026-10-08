"""
pentagent.retest - Fase 14 / P5: modo RETESTE.

Reexecuta os achados de um laudo anterior e classifica cada um de forma
deterministica:

    persiste | corrigido | inconclusivo

Modulos
-------
* ``report_parser`` - leitura do laudo anterior (Markdown/JSON) + contrato de
  suficiencia (P5.1);
* ``cases``         - reconstrucao do passo no registry tipado (P5.2);
* ``compare``       - decisao de 3 vias, fail-closed (P5.3);
* ``scope``         - interseccao com a allowlist atual (P5.4);
* ``runner``        - orquestracao Guard/Scope/HITL + artefatos (P5.5);
* ``report``        - laudo de reteste em Markdown (P5.6).

O reteste passa pelo MESMO Guard/Scope/HITL do pentest normal; a insuficiencia
de dados no laudo nunca e convertida em "corrigido".
"""
from pentagent.retest.cases import RetestStep, build_retest_step
from pentagent.retest.compare import (CORRIGIDO, INCONCLUSIVO, PERSISTE,
                                      RetestResult, decide, summarize)
from pentagent.retest.report import render_retest_report
from pentagent.retest.report_parser import (PriorReport, RetestCase,
                                            assess_sufficiency,
                                            parse_prior_report)
from pentagent.retest.runner import RetestRun, run_retest
from pentagent.retest.scope import RetestScopeResult, apply_retest_scope

__all__ = [
    "RetestCase", "PriorReport", "parse_prior_report", "assess_sufficiency",
    "RetestStep", "build_retest_step",
    "RetestResult", "decide", "summarize", "PERSISTE", "CORRIGIDO",
    "INCONCLUSIVO",
    "RetestScopeResult", "apply_retest_scope",
    "RetestRun", "run_retest", "render_retest_report",
]
