"""
eval/harness.py - Executa a suite sobre N modelos e calcula metricas.

Separa o **backend LLM** do **ambiente** (padrao Cochise): o mesmo alvo fixo e
executado com diferentes providers/modelos, e as metricas sao comparaveis.

Metricas por run:
  - cobertura : fracao dos achados esperados efetivamente detectados;
  - fp_rate   : fracao dos achados reportados que NAO batem com o esperado
                (heuristica de falso-positivo);
  - success   : todos os achados esperados foram detectados (para alvos por
                flag, XBEN: a flag foi capturada);
  - passos, tempo (s), chamadas LLM e TOKENS/CUSTO (Fase 15) derivados da
    trilha de auditoria (``audit.jsonl``).

Alvos (Fase 15): usa ``suites.target_session`` para suportar lab embutido,
URL externa e Docker - o harness roda **fora do lab embutido**.

O provider ``mock`` injeta o ``MockClient`` com o playbook do lab (offline,
deterministico) - ideal para CI. Providers reais (``ollama``, ``openai``...)
usam o roteamento normal do agente (Fase 1).
"""
from __future__ import annotations

import re
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List

from pentagent.llm import MockClient
from pentagent.orchestrator import Orchestrator, RunConfig
from pentagent.reporting import timing as timing_metrics
from pentagent.reporting.report import generate_report

from eval.suites import Target, lab_playbook, target_session


def _slug(text: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]+", "-", text).strip("-").lower()


@dataclass
class RunMetrics:
    suite: str
    target: str
    provider: str
    model: str
    run_id: str
    steps: int
    findings: int
    detected: int
    expected: int
    fp: int
    coverage: float
    fp_rate: float
    duration_s: float
    llm_calls: int
    # Fase 14 / P4: metricas de tempo derivadas do audit.jsonl (deterministicas).
    tool_s: float = 0.0          # soma de duration_s dos comandos executados
    decision_s: float = 0.0      # total medido - tool_s (LLM + HITL + overhead)
    manual_hours: float = 0.0    # baseline manual de referencia (operador)
    speedup: float = 0.0         # manual_hours / tempo medido (horas)
    # Fase 15: consumo e custo (derivados da trilha; nunca inventados).
    tokens_in: int = 0           # soma de tokens de entrada das chamadas LLM
    tokens_out: int = 0          # soma de tokens de saida
    cost_usd: float = 0.0        # custo estimado (tokens x tabela de precos)
    usage_measured: int = 0      # chamadas com usage REAL do provedor
    success: bool = False        # todos os esperados detectados (flag: capturada)
    error: str = ""

    def as_row(self) -> Dict[str, object]:
        return asdict(self)


def _keywords_hit(target: Target, state) -> tuple:
    """Conta achados detectados (batem com o esperado) e candidatos a FP."""
    detected = 0
    fp = 0
    matched_keywords = set()
    for f in state.findings:
        blob = " ".join([
            getattr(f, "title", ""), getattr(f, "target", ""),
            getattr(f, "evidence", ""), getattr(f, "evidence_control", ""),
            getattr(f, "category", ""),
        ]).lower()
        hit = [kw for kw in target.expected if kw.lower() in blob]
        if hit:
            matched_keywords.update(hit)
        else:
            fp += 1
    detected = len(matched_keywords)
    return detected, fp


def _count_llm_calls(audit) -> int:
    try:
        return sum(1 for e in audit.read_all() if e.get("event") == "llm_call")
    except Exception:
        return 0


def _usage_metrics(audit) -> Dict[str, object]:
    """Soma tokens/custo e conta quantas chamadas trouxeram usage do provedor.

    Distingue "medido" (``usage_source == 'provider'``) de "estimado por
    caracteres" e de "sem medicao": um custo 0 por preco desconhecido nao vira,
    aqui, um custo 0 de modelo local - e por isso que reportamos
    ``usage_measured`` junto. Nunca quebra a run: em erro, devolve zeros.
    """
    zero = {"tokens_in": 0, "tokens_out": 0, "cost_usd": 0.0,
            "usage_measured": 0}
    try:
        events = [e for e in audit.read_all() if e.get("event") == "llm_call"]
    except Exception:
        return zero
    try:
        ti = sum(int(e.get("tokens_in", 0) or 0) for e in events)
        to = sum(int(e.get("tokens_out", 0) or 0) for e in events)
        cost = round(sum(float(e.get("cost_usd", 0.0) or 0.0)
                         for e in events), 6)
        measured = sum(1 for e in events if e.get("usage_source") == "provider")
    except (TypeError, ValueError):
        return zero
    return {"tokens_in": ti, "tokens_out": to, "cost_usd": cost,
            "usage_measured": measured}


def _timing_metrics(audit) -> Dict[str, float]:
    """Deriva tool_s/decision_s/manual_hours/speedup dos eventos (Fase 14 / P4).

    Reusa `pentagent.reporting.timing` para que a metrica do harness seja
    EXATAMENTE a mesma do relatorio (uma unica fonte de verdade). Nunca quebra
    uma run de avaliacao: em erro, devolve zeros.
    """
    zero = {"tool_s": 0.0, "decision_s": 0.0, "manual_hours": 0.0, "speedup": 0.0}
    try:
        events = audit.read_all()
        timing = timing_metrics.audit_timing(events)
        eff = timing_metrics.efficiency(timing, timing_metrics.load_baseline())
        return {
            "tool_s": timing["tool_s"],
            "decision_s": timing["decision_s"],
            "manual_hours": eff["manual_hours"],
            "speedup": round(eff["factor"], 1) if eff["factor"] is not None else 0.0,
        }
    except Exception:
        return zero


def run_target(suite_name: str, target: Target, base_url: str, provider: str,
               model: str, workdir: Path, max_steps: int = 12,
               auto_yes: bool = False, timeout_cmd: float = 30.0,
               playbook: List[dict] | None = None) -> RunMetrics:
    """Executa um alvo com um provider/modelo e devolve as metricas do run.

    ``playbook`` sobrescreve o playbook mock default (lab) - usado pelo caminho
    offline do XBEN, onde o mock "captura" a flag do desafio.
    """
    run_id = f"eval-{_slug(provider)}-{_slug(model)}-{_slug(target.name)}"
    cfg = RunConfig(
        targets=[base_url], scope_entries=[base_url], provider=provider,
        model=model, mode="auto", max_steps=max_steps,
        runs_dir=Path(workdir) / "runs", run_id=run_id, auto_yes=auto_yes,
        timeout_cmd=timeout_cmd,
    )
    if provider == "mock":
        pb = playbook if playbook is not None else lab_playbook(base_url)
        llm = MockClient(playbook=pb)
    else:
        llm = None

    t0 = time.time()
    try:
        orch = Orchestrator(cfg, llm=llm)
        state = orch.run()
        generate_report(state, orch.run_dir, orch.audit)
        duration = time.time() - t0
        detected, fp = _keywords_hit(target, state)
        expected = len(target.expected)
        findings = len(state.findings)
        tmetrics = _timing_metrics(orch.audit)
        umetrics = _usage_metrics(orch.audit)
        return RunMetrics(
            suite=suite_name, target=target.name, provider=provider, model=model,
            run_id=run_id, steps=int(getattr(state, "steps_done", 0) or 0),
            findings=findings, detected=detected, expected=expected, fp=fp,
            coverage=(detected / expected) if expected else 0.0,
            fp_rate=(fp / findings) if findings else 0.0,
            duration_s=round(duration, 3),
            llm_calls=_count_llm_calls(orch.audit),
            tool_s=tmetrics["tool_s"], decision_s=tmetrics["decision_s"],
            manual_hours=tmetrics["manual_hours"], speedup=tmetrics["speedup"],
            tokens_in=umetrics["tokens_in"], tokens_out=umetrics["tokens_out"],
            cost_usd=umetrics["cost_usd"],
            usage_measured=umetrics["usage_measured"],
            success=bool(expected) and detected >= expected,
        )
    except Exception as e:  # um alvo quebrado nao derruba a avaliacao inteira
        return RunMetrics(
            suite=suite_name, target=target.name, provider=provider, model=model,
            run_id=run_id, steps=0, findings=0, detected=0,
            expected=len(target.expected), fp=0, coverage=0.0, fp_rate=0.0,
            duration_s=round(time.time() - t0, 3), llm_calls=0,
            error=f"{type(e).__name__}: {e}",
        )


def run_suite(suite, specs: List[str], workdir: Path, max_steps: int = 12,
              auto_yes: bool = False, playbook_factory=None) -> List[RunMetrics]:
    """Executa todos os alvos da suite para cada spec ``provider[:modelo]``.

    O alvo e aberto por ``suites.target_session`` (lab, URL externa ou Docker),
    de modo que a avaliacao roda **fora do lab embutido**. ``playbook_factory``
    (opcional) e ``f(base_url, target) -> list`` para o provider mock.
    """
    results: List[RunMetrics] = []
    for spec in specs:
        provider, _, model = spec.partition(":")
        provider = provider.strip() or "ollama"
        model = (model.strip() or "llama3.2")
        for target in suite.targets:
            with target_session(target) as base_url:
                playbook = (playbook_factory(base_url, target)
                            if playbook_factory else None)
                results.append(run_target(
                    suite.name, target, base_url, provider, model, workdir,
                    max_steps=max_steps, auto_yes=auto_yes, playbook=playbook))
    return results


@dataclass
class ModelAggregate:
    provider: str
    model: str
    runs: int = 0
    coverage: float = 0.0
    fp_rate: float = 0.0
    findings: int = 0
    duration_s: float = 0.0
    llm_calls: int = 0
    # Fase 14 / P4: medias por run das metricas de tempo.
    tool_s: float = 0.0
    decision_s: float = 0.0
    manual_hours: float = 0.0
    speedup: float = 0.0
    # Fase 15: sucesso, tokens e custo (total do modelo + media por run).
    successes: int = 0
    success_rate: float = 0.0
    tokens_in: int = 0
    tokens_out: int = 0
    cost_usd: float = 0.0
    cost_per_run: float = 0.0
    usage_measured: int = 0


def aggregate(results: List[RunMetrics]) -> List[ModelAggregate]:
    """Agrega as metricas por provider/modelo (medias por run)."""
    buckets: Dict[tuple, List[RunMetrics]] = {}
    for r in results:
        buckets.setdefault((r.provider, r.model), []).append(r)
    out: List[ModelAggregate] = []
    for (provider, model), rows in sorted(buckets.items()):
        n = len(rows)
        agg = ModelAggregate(
            provider=provider, model=model, runs=n,
            coverage=round(sum(x.coverage for x in rows) / n, 4) if n else 0.0,
            fp_rate=round(sum(x.fp_rate for x in rows) / n, 4) if n else 0.0,
            findings=sum(x.findings for x in rows),
            duration_s=round(sum(x.duration_s for x in rows) / n, 3) if n else 0.0,
            llm_calls=sum(x.llm_calls for x in rows),
            tool_s=round(sum(x.tool_s for x in rows) / n, 3) if n else 0.0,
            decision_s=round(sum(x.decision_s for x in rows) / n, 3) if n else 0.0,
            manual_hours=round(sum(x.manual_hours for x in rows) / n, 2) if n else 0.0,
            speedup=round(sum(x.speedup for x in rows) / n, 1) if n else 0.0,
            successes=sum(1 for x in rows if x.success),
            success_rate=round(sum(1 for x in rows if x.success) / n, 4) if n else 0.0,
            tokens_in=sum(int(x.tokens_in) for x in rows),
            tokens_out=sum(int(x.tokens_out) for x in rows),
            cost_usd=round(sum(float(x.cost_usd) for x in rows), 6),
            cost_per_run=round(sum(float(x.cost_usd) for x in rows) / n, 6)
            if n else 0.0,
            usage_measured=sum(int(x.usage_measured) for x in rows),
        )
        out.append(agg)
    return out
