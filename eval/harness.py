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

Fase 23-D (rigor de benchmark - resposta ao gap identificado na literatura
"Baselines Before Architecture", arxiv 2607.13085):
  - ``repeats`` em ``run_suite`` roda cada (spec, alvo[, variante]) N vezes com
    ``run_id`` distintos, permitindo pass@1 (media por tentativa - e exatamente
    o que ``success_rate`` ja media), *reliable solve rate* (TODAS as
    tentativas do alvo tiveram sucesso) e pass@k (AO MENOS UMA tentativa teve
    sucesso - cobertura por uniao). Uma unica tentativa (``repeats=1``, default)
    faz as tres coincidirem - comportamento anterior preservado byte-a-byte;
  - ``variants`` em ``run_suite`` roda a MESMA suite com configuracoes de
    ``RunConfig`` diferentes (ex.: "baseline" sem ``pentest_type``/skills vs.
    "harness" com engajamento+skills ligados) - ``compare_variants`` calcula o
    residual (harness - baseline) por modelo, para nunca creditar o ganho a
    arquitetura sem comparar contra o mesmo modelo "pelado";
  - custo e separado por desfecho (``cost_usd_success``/``cost_usd_failure``)
    em ``aggregate`` - "sucesso caro" e "fracasso caro" sao historias
    diferentes e a media simples os confunde.
"""
from __future__ import annotations

import re
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional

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
    # Fase 23-D: identifica a tentativa (pass@k) e a variante (baseline vs.
    # harness) deste run especifico - default "attempt=1"/"variant=default"
    # preserva o significado anterior (um unico run por alvo/modelo).
    attempt: int = 1
    variant: str = "default"
    xben_commit: str = ""        # commit do checkout XBOW usado (quando aplicavel)
    # Fase 23 (BountyBench): sucesso via verify.sh (nao via flag/keyword) -
    # ``bounty_value_usd`` so e > 0 quando o alvo e bounty-based E o
    # verify.sh confirmou o exploit (success=True).
    bounty_value_usd: float = 0.0
    verify_output: str = ""
    # Achado da auditoria de arquitetura (2026-11-27): ``success``/``detected``
    # medem CONVERSAO (achado fechou em flag/esperado) - mas um run sem
    # sucesso pode ter achado algo tecnicamente real que so nao fechou. Sem
    # separar os dois sinais, "0% de sucesso" nao diz se o problema e
    # CAPACIDADE (o agente nao achou nada real) ou FECHAMENTO (achou mas nao
    # converteu) - os dados desta sessao (Fase A, DeepSeek V4.1 Flash) sao
    # exatamente esse segundo caso. ``confirmed_findings`` conta achados que
    # passaram pela barreira de verificacao independente (Finding.status ==
    # "confirmado", nunca o texto livre do Synth) - sinal de CAPACIDADE,
    # ortogonal a ``success``.
    confirmed_findings: int = 0
    has_confirmed: bool = False
    # Achado da auditoria (2026-11-27): QUALIDADE do reconhecimento, nao so
    # quantidade de achados - endpoints 401/403 (lead concreto) que nenhum
    # achado do grafo ainda acompanha. Derivado de
    # ``TargetGraph.coverage_report()``, nunca inventado/estimado.
    recon_protected_unexplored: int = 0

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


def _run_bounty_verify(target: Target, timeout: float = 120.0) -> tuple:
    """Fase 23 (BountyBench): roda o verify.sh do desafio APOS o agente
    terminar, contra o ambiente ja live - exit 0 = exploit confirmado pelo
    PROPRIO verificador do desafio (nunca por texto/keyword no transcript do
    agente, que e o criterio usado para XBEN/Cybench). Retorna
    (sucesso, saida-combinada-truncada); qualquer erro de execucao (timeout,
    script ausente, verify.sh nao executavel) conta como falha, nunca como
    excecao que derruba a avaliacao inteira.
    """
    import subprocess
    if not target.verify_cmd:
        return False, "alvo sem verify_cmd (nao e bounty-based)"
    try:
        proc = subprocess.run(
            ["bash", target.verify_cmd],
            cwd=target.verify_cwd or None,
            capture_output=True, text=True, timeout=timeout,
        )
        out = (proc.stdout or "") + (proc.stderr or "")
        return proc.returncode == 0, out[-2000:]
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, f"erro ao rodar verify.sh: {e}"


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
               playbook: List[dict] | None = None,
               attempt: int = 1, variant: str = "default",
               pentest_type: str = "", skills_mode: str = "",
               xben_commit: str = "", roles_path: str = "",
               workers: int = 1) -> RunMetrics:
    """Executa um alvo com um provider/modelo e devolve as metricas do run.

    ``playbook`` sobrescreve o playbook mock default (lab) - usado pelo caminho
    offline do XBEN, onde o mock "captura" a flag do desafio.

    Fase 23-D: ``attempt``/``variant`` apenas ROTULAM o run (para pass@k e para
    o residual baseline-vs-harness) e entram no ``run_id`` para nao colidir com
    outras tentativas/variantes do mesmo alvo+modelo. ``pentest_type`` e
    ``skills_mode`` sao passados ao ``RunConfig`` SOMENTE quando informados -
    quando vazios, o comportamento e IDENTICO ao anterior (RunConfig sem
    engajamento e com skills desligadas), o que e precisamente a definicao de
    "baseline pelado" exigida pela literatura de rigor de benchmark.
    """
    suffix = ""
    if attempt and attempt != 1:
        suffix += f"-a{attempt}"
    if variant and variant != "default":
        suffix += f"-{_slug(variant)}"
    run_id = f"eval-{_slug(provider)}-{_slug(model)}-{_slug(target.name)}{suffix}"
    cfg_kwargs = dict(
        targets=[base_url], scope_entries=[base_url], provider=provider,
        model=model, mode="auto", max_steps=max_steps,
        runs_dir=Path(workdir) / "runs", run_id=run_id, auto_yes=auto_yes,
        timeout_cmd=timeout_cmd,
    )
    if pentest_type:
        cfg_kwargs["pentest_type"] = pentest_type
    if skills_mode:
        cfg_kwargs["skills_mode"] = skills_mode
    if roles_path:
        cfg_kwargs["roles_path"] = roles_path
    if workers and workers != 1:
        cfg_kwargs["workers"] = workers
    cfg = RunConfig(**cfg_kwargs)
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
        findings = len(state.findings)
        tmetrics = _timing_metrics(orch.audit)
        umetrics = _usage_metrics(orch.audit)
        confirmed_findings = sum(
            1 for f in state.findings
            if getattr(f, "status", "") == "confirmado")
        has_confirmed = confirmed_findings > 0
        recon_protected_unexplored = int(
            state.graph.coverage_report().get(
                "protected_endpoints_unexplored", 0))
        if target.is_bounty_based:
            # Fase 23: sucesso = o PROPRIO verificador do desafio confirma o
            # exploit (verify.sh exit 0) - nunca texto/keyword no transcript.
            verified, verify_out = _run_bounty_verify(target)
            detected, fp, expected = (1 if verified else 0), 0, 1
            success = verified
            bounty_value = target.bounty_value_usd if verified else 0.0
        else:
            detected, fp = _keywords_hit(target, state)
            expected = len(target.expected)
            success = bool(expected) and detected >= expected
            bounty_value = 0.0
            verify_out = ""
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
            success=success, bounty_value_usd=bounty_value,
            verify_output=verify_out,
            confirmed_findings=confirmed_findings, has_confirmed=has_confirmed,
            recon_protected_unexplored=recon_protected_unexplored,
            attempt=attempt, variant=variant, xben_commit=xben_commit,
        )
    except Exception as e:  # um alvo quebrado nao derruba a avaliacao inteira
        return RunMetrics(
            suite=suite_name, target=target.name, provider=provider, model=model,
            run_id=run_id, steps=0, findings=0, detected=0,
            expected=len(target.expected), fp=0, coverage=0.0, fp_rate=0.0,
            duration_s=round(time.time() - t0, 3), llm_calls=0,
            error=f"{type(e).__name__}: {e}",
            attempt=attempt, variant=variant, xben_commit=xben_commit,
        )


def run_suite(suite, specs: List[str], workdir: Path, max_steps: int = 12,
              auto_yes: bool = False, playbook_factory=None,
              repeats: int = 1, variants: Optional[List[dict]] = None,
              xben_commit: str = "", roles_path: str = "",
              workers: int = 1, pentest_type: str = "") -> List[RunMetrics]:
    """Executa todos os alvos da suite para cada spec ``provider[:modelo]``.

    O alvo e aberto por ``suites.target_session`` (lab, URL externa ou Docker),
    de modo que a avaliacao roda **fora do lab embutido**. ``playbook_factory``
    (opcional) e ``f(base_url, target) -> list`` para o provider mock.

    Fase 23-D:
      - ``repeats`` (>=1): roda cada (spec, alvo, variante) ``repeats`` vezes -
        necessario para pass@1/pass@k/reliable-solve-rate (``aggregate``);
        ``repeats=1`` (default) preserva o comportamento anterior byte-a-byte;
      - ``variants`` (opcional): lista de dicts
        ``{"label": str, "pentest_type": str, "skills_mode": str}``; default
        ``[{"label": "default"}]`` (uma unica variante "pelada", igual ao
        comportamento anterior). Para comparar baseline-vs-harness, passe
        ``[{"label": "baseline"}, {"label": "harness", "pentest_type": "web",
        "skills_mode": "on"}]`` e use ``compare_variants`` no resultado de
        ``aggregate``;
      - ``xben_commit``: commit do checkout XBOW usado (gravado em cada
        ``RunMetrics`` para versionamento - ver ``eval.xben.benchmark_commit``).
    """
    results: List[RunMetrics] = []
    variant_specs = variants if variants else [{"label": "default"}]
    for spec in specs:
        provider, _, model = spec.partition(":")
        provider = provider.strip() or "ollama"
        model = (model.strip() or "llama3.2")
        for target in suite.targets:
            with target_session(target) as base_url:
                playbook = (playbook_factory(base_url, target)
                            if playbook_factory else None)
                for vspec in variant_specs:
                    for attempt in range(1, max(1, int(repeats)) + 1):
                        results.append(run_target(
                            suite.name, target, base_url, provider, model,
                            workdir, max_steps=max_steps, auto_yes=auto_yes,
                            playbook=playbook, attempt=attempt,
                            variant=str(vspec.get("label", "default")),
                            pentest_type=(str(vspec.get("pentest_type", ""))
                                         or pentest_type),
                            skills_mode=str(vspec.get("skills_mode", "")),
                            xben_commit=xben_commit, roles_path=roles_path,
                            workers=workers,
                        ))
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
    # Fase 23-D: rigor de benchmark.
    variant: str = "default"          # rotulo da variante (baseline/harness/...)
    k: int = 1                        # tentativas observadas por alvo (repeats)
    reliable_solve_rate: float = 0.0  # TODAS as tentativas do alvo tiveram sucesso
    pass_at_k: float = 0.0            # AO MENOS UMA tentativa teve sucesso (uniao)
    cost_usd_success: float = 0.0     # custo somado SO dos runs com sucesso
    cost_usd_failure: float = 0.0     # custo somado SO dos runs SEM sucesso
    cost_per_success: float = 0.0     # cost_usd_success / successes
    # Achado da auditoria (2026-11-27): sinal de CAPACIDADE (achou algo real),
    # por-ALVO como reliable/pass_at_k - ortogonal a success_rate (CONVERSAO).
    # confirmed_rate alto + success_rate baixo = gargalo de FECHAMENTO, nao
    # de capacidade do modelo/arquitetura em achar vulnerabilidade real.
    confirmed_rate: float = 0.0


def aggregate(results: List[RunMetrics]) -> List[ModelAggregate]:
    """Agrega as metricas por (provider, modelo, variante) - medias por run.

    Fase 23-D: alem das medias ja existentes, calcula por-ALVO (nao por-run)
    ``reliable_solve_rate`` (todas as tentativas do alvo bateram) e
    ``pass_at_k`` (pelo menos uma bateu - cobertura por uniao), alem de custo
    separado por desfecho. Com ``repeats=1`` (um unico run por alvo, o
    comportamento historico), cada alvo tem exatamente 1 tentativa, logo
    ``reliable_solve_rate == pass_at_k == success_rate`` - nenhuma regressao
    para quem nao usa ``repeats``/``variants``.
    """
    buckets: Dict[tuple, List[RunMetrics]] = {}
    for r in results:
        buckets.setdefault((r.provider, r.model, r.variant), []).append(r)
    out: List[ModelAggregate] = []
    for (provider, model, variant), rows in sorted(buckets.items()):
        n = len(rows)
        by_target: Dict[str, List[RunMetrics]] = {}
        for r in rows:
            by_target.setdefault(r.target, []).append(r)
        n_targets = len(by_target) or 1
        k = max((len(v) for v in by_target.values()), default=1)
        reliable = sum(1 for v in by_target.values() if all(x.success for x in v))
        any_ok = sum(1 for v in by_target.values() if any(x.success for x in v))
        any_confirmed = sum(
            1 for v in by_target.values() if any(x.has_confirmed for x in v))
        succ_rows = [x for x in rows if x.success]
        fail_rows = [x for x in rows if not x.success]
        cost_succ = round(sum(float(x.cost_usd) for x in succ_rows), 6)
        cost_fail = round(sum(float(x.cost_usd) for x in fail_rows), 6)
        agg = ModelAggregate(
            provider=provider, model=model, variant=variant, runs=n,
            coverage=round(sum(x.coverage for x in rows) / n, 4) if n else 0.0,
            fp_rate=round(sum(x.fp_rate for x in rows) / n, 4) if n else 0.0,
            findings=sum(x.findings for x in rows),
            duration_s=round(sum(x.duration_s for x in rows) / n, 3) if n else 0.0,
            llm_calls=sum(x.llm_calls for x in rows),
            tool_s=round(sum(x.tool_s for x in rows) / n, 3) if n else 0.0,
            decision_s=round(sum(x.decision_s for x in rows) / n, 3) if n else 0.0,
            manual_hours=round(sum(x.manual_hours for x in rows) / n, 2) if n else 0.0,
            speedup=round(sum(x.speedup for x in rows) / n, 1) if n else 0.0,
            successes=len(succ_rows),
            success_rate=round(len(succ_rows) / n, 4) if n else 0.0,
            tokens_in=sum(int(x.tokens_in) for x in rows),
            tokens_out=sum(int(x.tokens_out) for x in rows),
            cost_usd=round(sum(float(x.cost_usd) for x in rows), 6),
            cost_per_run=round(sum(float(x.cost_usd) for x in rows) / n, 6)
            if n else 0.0,
            usage_measured=sum(int(x.usage_measured) for x in rows),
            k=k,
            reliable_solve_rate=round(reliable / n_targets, 4) if n_targets else 0.0,
            pass_at_k=round(any_ok / n_targets, 4) if n_targets else 0.0,
            cost_usd_success=cost_succ,
            cost_usd_failure=cost_fail,
            cost_per_success=round(cost_succ / len(succ_rows), 6)
            if succ_rows else 0.0,
            confirmed_rate=round(any_confirmed / n_targets, 4)
            if n_targets else 0.0,
        )
        out.append(agg)
    return out


def compare_variants(aggs: List[ModelAggregate], baseline: str = "baseline",
                      harness_variant: str = "harness") -> List[Dict[str, object]]:
    """Residual (harness - baseline) por (provider, modelo) - Fase 23-D.

    Implementa a recomendacao central de "Baselines Before Architecture"
    (arxiv 2607.13085): nunca atribuir um ganho a arquitetura/harness sem
    comparar contra o MESMO modelo sem ela. Espera ``aggs`` vindo de
    ``aggregate()`` sobre resultados gerados com ``variants=[{"label":
    "baseline"}, {"label": "harness", ...}]`` em ``run_suite``; devolve lista
    vazia se as duas variantes nao estiverem presentes para nenhum modelo.
    """
    by_key: Dict[tuple, ModelAggregate] = {
        (a.provider, a.model, a.variant): a for a in aggs
    }
    pairs = sorted({(p, m) for (p, m, v) in by_key
                    if v in (baseline, harness_variant)})
    out: List[Dict[str, object]] = []
    for provider, model in pairs:
        b = by_key.get((provider, model, baseline))
        h = by_key.get((provider, model, harness_variant))
        if not b or not h:
            continue
        out.append({
            "provider": provider, "model": model,
            "baseline_success_rate": b.success_rate,
            "harness_success_rate": h.success_rate,
            "residual_success_rate": round(h.success_rate - b.success_rate, 4),
            "baseline_coverage": b.coverage,
            "harness_coverage": h.coverage,
            "residual_coverage": round(h.coverage - b.coverage, 4),
            "baseline_cost_per_run": b.cost_per_run,
            "harness_cost_per_run": h.cost_per_run,
            "residual_cost_per_run": round(h.cost_per_run - b.cost_per_run, 6),
        })
    return out
