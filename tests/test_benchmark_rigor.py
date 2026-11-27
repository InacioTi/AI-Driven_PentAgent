"""
Fase 23-D - Rigor de benchmark (pass@k, baseline-vs-harness, custo por
desfecho, versionamento do commit XBEN).

Motivacao: "Baselines Before Architecture" (arxiv 2607.13085) - um harness que
roda uma unica vez por alvo e nunca compara contra um baseline "pelado" nao
sustenta a afirmacao de que a ARQUITETURA (e nao o modelo) produziu o ganho.
Este arquivo testa, em dois niveis:
  1. unitario - ``aggregate``/``compare_variants`` sobre ``RunMetrics``
     sinteticos (cobre casos de sucesso parcial que o provider ``mock``
     deterministico do lab nao produz sozinho);
  2. integracao - ``run_suite``/CLI com ``--repeats``/``--compare-harness``
     reais contra o lab embutido.
"""
from __future__ import annotations

import json
import subprocess

import pytest

from eval import harness, run as eval_run, xben
from eval.harness import RunMetrics
from eval.suites import get_suite, lab_session


def _row(target, success, cost=0.0, variant="default", attempt=1,
         provider="mock", model="m1", coverage=None, fp_rate=0.0,
         has_confirmed=None):
    cov = coverage if coverage is not None else (1.0 if success else 0.0)
    # Por padrao, has_confirmed acompanha success (preserva o historico de
    # quem nao passa o parametro); testes da metrica dupla sobrescrevem.
    confirmed = has_confirmed if has_confirmed is not None else success
    return RunMetrics(
        suite="s", target=target, provider=provider, model=model,
        run_id=f"{provider}-{model}-{target}-{attempt}-{variant}",
        steps=1, findings=1, detected=1 if success else 0, expected=1, fp=0,
        coverage=cov, fp_rate=fp_rate, duration_s=1.0, llm_calls=1,
        cost_usd=cost, success=success, attempt=attempt, variant=variant,
        confirmed_findings=(1 if confirmed else 0), has_confirmed=confirmed,
    )


# --------------------------------------------------------------------------- #
# Achado da auditoria (2026-11-27): metrica dupla capacidade (confirmado) vs.
# conversao (success/pass@k) - diagnostica SE o gargalo e achar vulnerabilidade
# real ou fechar o achado em sucesso/flag.
def test_confirmed_rate_capacidade_alta_mesmo_com_conversao_zero():
    """Reproduz o padrao real desta sessao: achado confirmado em TODOS os
    alvos, mas nenhum fechou em sucesso - confirmed_rate alto, success_rate
    zero, diagnostico claro de gargalo de FECHAMENTO."""
    rows = [
        _row("A", success=False, has_confirmed=True),
        _row("B", success=False, has_confirmed=True),
    ]
    agg = harness.aggregate(rows)[0]
    assert agg.success_rate == 0.0
    assert agg.confirmed_rate == 1.0


def test_confirmed_rate_zero_quando_nenhum_achado_e_confirmado():
    """Contraste: sem achado confirmado em lugar nenhum - diagnostico de
    gargalo de CAPACIDADE (o agente nao achou nada real), nao de fechamento."""
    rows = [
        _row("A", success=False, has_confirmed=False),
        _row("B", success=False, has_confirmed=False),
    ]
    agg = harness.aggregate(rows)[0]
    assert agg.success_rate == 0.0
    assert agg.confirmed_rate == 0.0


def test_confirmed_rate_e_por_alvo_como_pass_at_k():
    """2 tentativas do MESMO alvo: uma confirma, a outra nao -> o alvo conta
    como confirmado (uniao, igual a pass_at_k), nao a media das tentativas."""
    rows = [
        _row("A", success=False, attempt=1, has_confirmed=True),
        _row("A", success=False, attempt=2, has_confirmed=False),
    ]
    agg = harness.aggregate(rows)[0]
    assert agg.confirmed_rate == 1.0


# --------------------------------------------------------------------------- #
# aggregate(): pass@1 / reliable / pass@k / custo por desfecho
def test_aggregate_repeats_1_preserva_comportamento_anterior():
    """Com 1 tentativa por alvo (default historico), as 3 metricas coincidem."""
    rows = [_row("A", True), _row("B", False)]
    aggs = harness.aggregate(rows)
    assert len(aggs) == 1
    a = aggs[0]
    assert a.k == 1
    assert a.success_rate == 0.5
    assert a.reliable_solve_rate == a.pass_at_k == a.success_rate


def test_aggregate_pass_at_k_e_reliable_com_multiplas_tentativas():
    rows = [
        # alvo A: 3 tentativas, 2 sucessos -> any=True, all=False
        _row("A", True, attempt=1), _row("A", False, attempt=2),
        _row("A", True, attempt=3),
        # alvo B: 2 tentativas, ambas sucesso -> any=True, all=True
        _row("B", True, attempt=1), _row("B", True, attempt=2),
    ]
    aggs = harness.aggregate(rows)
    assert len(aggs) == 1
    a = aggs[0]
    assert a.k == 3  # maior numero de tentativas observado (alvo A)
    assert a.runs == 5
    # pass@1 (media por TENTATIVA, nao por alvo): 4 sucessos em 5 tentativas
    assert a.success_rate == pytest.approx(0.8)
    # reliable: so o alvo B teve TODAS as tentativas com sucesso -> 1/2 alvos
    assert a.reliable_solve_rate == pytest.approx(0.5)
    # pass@k: ambos os alvos tiveram AO MENOS uma tentativa com sucesso
    assert a.pass_at_k == pytest.approx(1.0)


def test_aggregate_custo_por_desfecho():
    rows = [
        _row("A", True, cost=1.0), _row("B", True, cost=3.0),
        _row("C", False, cost=0.5),
    ]
    a = harness.aggregate(rows)[0]
    assert a.cost_usd_success == pytest.approx(4.0)
    assert a.cost_usd_failure == pytest.approx(0.5)
    assert a.cost_per_success == pytest.approx(2.0)


def test_aggregate_custo_por_desfecho_sem_sucesso_nao_quebra():
    rows = [_row("A", False, cost=1.0)]
    a = harness.aggregate(rows)[0]
    assert a.cost_usd_success == 0.0
    assert a.cost_per_success == 0.0
    assert a.cost_usd_failure == pytest.approx(1.0)


def test_aggregate_agrupa_por_variante_separadamente():
    rows = [
        _row("A", True, variant="baseline"),
        _row("A", False, variant="harness"),
    ]
    aggs = harness.aggregate(rows)
    by_variant = {a.variant: a for a in aggs}
    assert set(by_variant) == {"baseline", "harness"}
    assert by_variant["baseline"].success_rate == 1.0
    assert by_variant["harness"].success_rate == 0.0


# --------------------------------------------------------------------------- #
# compare_variants(): residual harness - baseline
def test_compare_variants_residual():
    rows = [
        _row("A", True, cost=1.0, variant="baseline", coverage=0.5),
        _row("A", True, cost=2.0, variant="harness", coverage=1.0),
    ]
    aggs = harness.aggregate(rows)
    residual = harness.compare_variants(aggs)
    assert len(residual) == 1
    r = residual[0]
    assert r["provider"] == "mock" and r["model"] == "m1"
    assert r["residual_success_rate"] == pytest.approx(0.0)
    assert r["residual_coverage"] == pytest.approx(0.5)
    assert r["residual_cost_per_run"] == pytest.approx(1.0)


def test_compare_variants_vazio_sem_as_duas_variantes():
    rows = [_row("A", True, variant="default")]
    aggs = harness.aggregate(rows)
    assert harness.compare_variants(aggs) == []


# --------------------------------------------------------------------------- #
# run_target(): rotulagem attempt/variant/xben_commit no run_id e na metrica
def test_run_target_attempt_1_default_preserva_run_id_antigo(tmp_path):
    suite = get_suite("web")
    target = suite.targets[0]
    with lab_session() as base:
        m = harness.run_target("web", target, base, "mock", "eval-model",
                               tmp_path, max_steps=6)
    assert m.run_id == "eval-mock-eval-model-lab-embutido"
    assert m.attempt == 1 and m.variant == "default"


def test_run_target_attempt_e_variant_aparecem_no_run_id(tmp_path):
    suite = get_suite("web")
    target = suite.targets[0]
    with lab_session() as base:
        m = harness.run_target("web", target, base, "mock", "eval-model",
                               tmp_path, max_steps=6, attempt=2,
                               variant="harness", pentest_type="web",
                               skills_mode="on", xben_commit="abc123")
    assert m.run_id == "eval-mock-eval-model-lab-embutido-a2-harness"
    assert m.attempt == 2 and m.variant == "harness"
    assert m.xben_commit == "abc123"
    assert m.error == ""


# --------------------------------------------------------------------------- #
# run_suite(): repeats + variants de ponta a ponta (lab embutido, offline)
def test_run_suite_repeats_gera_tentativas_distintas(tmp_path):
    suite = get_suite("web")
    results = harness.run_suite(suite, ["mock:alpha"], tmp_path, max_steps=6,
                                repeats=3)
    assert len(results) == 3
    assert {r.attempt for r in results} == {1, 2, 3}
    assert len({r.run_id for r in results}) == 3  # sem colisao de run_id
    aggs = harness.aggregate(results)
    assert aggs[0].k == 3
    assert aggs[0].reliable_solve_rate == 1.0  # mock do lab e deterministico


def test_run_suite_variants_baseline_harness(tmp_path):
    suite = get_suite("web")
    variants = [{"label": "baseline"},
                {"label": "harness", "pentest_type": "web", "skills_mode": "on"}]
    results = harness.run_suite(suite, ["mock:alpha"], tmp_path, max_steps=6,
                                variants=variants)
    assert len(results) == 2
    assert {r.variant for r in results} == {"baseline", "harness"}
    aggs = harness.aggregate(results)
    residual = harness.compare_variants(aggs)
    assert len(residual) == 1
    assert residual[0]["residual_success_rate"] == pytest.approx(0.0)


# --------------------------------------------------------------------------- #
# CLI: --repeats/--compare-harness/--xben-commit-dir
def test_cli_repeats_e_compare_harness(tmp_path):
    rc = eval_run.main(["run", "--suite", "web", "--models", "mock",
                        "--repeats", "2", "--compare-harness",
                        "--out", str(tmp_path)])
    assert rc == 0
    md = next(tmp_path.glob("eval_web_*.md")).read_text(encoding="utf-8")
    assert "Residual harness vs. baseline" in md
    payload = json.loads(next(tmp_path.glob("eval_web_*.json"))
                         .read_text(encoding="utf-8"))
    variants = {a["variant"] for a in payload["aggregates"]}
    assert variants == {"baseline", "harness"}
    ks = {a["k"] for a in payload["aggregates"]}
    assert ks == {2}


def test_cli_xben_commit_dir_propaga_para_resultados(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "a@b.c"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "a"], cwd=repo, check=True)
    (repo / "f.txt").write_text("x", encoding="utf-8")
    subprocess.run(["git", "add", "f.txt"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)

    out_dir = tmp_path / "out"
    rc = eval_run.main(["run", "--suite", "web", "--models", "mock",
                        "--xben-commit-dir", str(repo), "--out", str(out_dir)])
    assert rc == 0
    payload = json.loads(next(out_dir.glob("eval_web_*.json"))
                         .read_text(encoding="utf-8"))
    commits = {r["xben_commit"] for r in payload["results"]}
    assert len(commits) == 1
    commit = commits.pop()
    assert len(commit) == 40 and all(c in "0123456789abcdef" for c in commit)


def test_cli_xben_commit_dir_invalido_nao_quebra(tmp_path, capsys):
    rc = eval_run.main(["run", "--suite", "web", "--models", "mock",
                        "--xben-commit-dir", str(tmp_path / "nao-existe"),
                        "--out", str(tmp_path / "out")])
    assert rc == 0
    err = capsys.readouterr().err
    assert "aviso" in err.lower()


# --------------------------------------------------------------------------- #
# eval.xben.benchmark_commit(): versionamento do checkout XBOW
def test_benchmark_commit_repo_git_valido(tmp_path):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.email", "a@b.c"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.name", "a"], cwd=tmp_path, check=True)
    (tmp_path / "f.txt").write_text("x", encoding="utf-8")
    subprocess.run(["git", "add", "f.txt"], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=tmp_path, check=True)
    info = xben.benchmark_commit(str(tmp_path))
    assert info["note"] == ""
    assert len(info["commit"]) == 40


def test_benchmark_commit_diretorio_nao_git(tmp_path):
    info = xben.benchmark_commit(str(tmp_path))
    assert info["commit"] == ""
    assert "git" in info["note"] or "checkout" in info["note"]


def test_benchmark_commit_diretorio_inexistente():
    info = xben.benchmark_commit("/caminho/que/nao/existe/xyz")
    assert info["commit"] == ""
    assert "nao encontrado" in info["note"]


def test_benchmark_commit_repo_dir_vazio():
    info = xben.benchmark_commit("")
    assert info == {"repo_dir": "", "commit": "", "note": "repo_dir nao informado"}
