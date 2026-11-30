"""
Fase 8 - Harness de avaliacao proprio.

Criterio de aceite do ROADMAP: ``python -m eval run --suite web --models ...``
gera uma tabela comparativa versionada.

Blocos testados:
  1. registry de suites/alvos (``list``/``get_suite``);
  2. ``run_target`` (mock) contra o lab -> cobertura maxima, sem FP;
  3. agregacao por provider/modelo;
  4. CLI ``run`` grava artefatos versionados (.md/.csv/.json);
  5. suite desconhecida -> codigo de saida 2.

Tudo offline e loopback (o provider ``mock`` nao usa rede/modelo).
"""
from __future__ import annotations

import json

import pytest

from eval import harness, run as eval_run
from eval.suites import get_suite, list_suites, lab_session, lab_playbook


def test_list_and_get_suite():
    names = {s.name for s in list_suites()}
    assert "web" in names
    web = get_suite("web")
    assert web.targets and web.targets[0].kind == "lab"
    assert "robots" in web.targets[0].expected


def test_get_suite_desconhecida():
    with pytest.raises(KeyError):
        get_suite("nao-existe")


def test_lab_playbook_parametrizado():
    pb = lab_playbook("http://127.0.0.1:9999")
    blob = " ".join(e["response"] for e in pb)
    assert "http://127.0.0.1:9999" in blob
    assert "127.0.0.1:8008" not in blob


def test_run_target_mock_cobertura_maxima(tmp_path):
    suite = get_suite("web")
    target = suite.targets[0]
    with lab_session() as base:
        m = harness.run_target("web", target, base, "mock", "eval-model",
                               tmp_path, max_steps=12)
    assert m.error == ""
    assert m.expected == 4
    assert m.detected == 4
    assert m.coverage == 1.0
    assert m.findings >= 4
    assert m.fp == 0
    assert m.fp_rate == 0.0
    assert m.llm_calls > 0
    # Achado da auditoria (2026-11-27): sinal de CAPACIDADE (achado passou
    # pela verificacao independente), separado de sucesso/conversao.
    assert m.confirmed_findings == 4
    assert m.has_confirmed is True
    # Achado da auditoria (2026-11-27): metrica de qualidade do recon
    # (TargetGraph.coverage_report()). Contra o lab mock, todo achado
    # confirmado tem endpoint protegido correspondente acompanhado, entao
    # nao deve sobrar nenhum "lead" sem fechamento.
    assert m.recon_protected_unexplored == 0
    assert (tmp_path / "runs" / m.run_id / "report.md").exists()


def test_run_suite_e_aggregate(tmp_path):
    suite = get_suite("web")
    results = harness.run_suite(suite, ["mock:alpha", "mock:beta"], tmp_path,
                                max_steps=12)
    assert len(results) == 2
    assert {r.model for r in results} == {"alpha", "beta"}
    aggs = harness.aggregate(results)
    assert len(aggs) == 2
    for a in aggs:
        assert a.runs == 1
        assert a.coverage == 1.0
        assert a.findings >= 4


def test_cli_run_grava_artefatos(tmp_path):
    rc = eval_run.main(["run", "--suite", "web", "--models", "mock",
                        "--out", str(tmp_path)])
    assert rc == 0
    mds = list(tmp_path.glob("eval_web_*.md"))
    csvs = list(tmp_path.glob("eval_web_*.csv"))
    jsons = list(tmp_path.glob("eval_web_*.json"))
    assert mds and csvs and jsons
    md = mds[0].read_text(encoding="utf-8")
    assert "Resumo por modelo" in md
    assert "mock" in md
    payload = json.loads(jsons[0].read_text(encoding="utf-8"))
    assert payload["suite"] == "web"
    assert payload["results"][0]["coverage"] == 1.0


def test_cli_suite_desconhecida(tmp_path, capsys):
    rc = eval_run.main(["run", "--suite", "inexistente",
                        "--out", str(tmp_path)])
    assert rc == 2


def test_cli_list(capsys):
    rc = eval_run.main(["list"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "web" in out
