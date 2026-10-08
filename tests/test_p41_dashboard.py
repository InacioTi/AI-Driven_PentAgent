"""
Testes da Fase 14 / P4.1 - dashboard de observabilidade sobre o harness de eval.

Problema tratado: o harness grava um JSON por execucao, mas acompanhar a
EVOLUCAO (cobertura media e taxa de falso-positivo por modelo) exigia abrir
varios arquivos na mao. Este modulo (`eval/dashboard`) le os JSONs e monta UM
HTML auto-contido.

Guardrails verificados aqui:
  * 100% determinista: sem `datetime.now()` no corpo quando `generated_at` e
    passado; series ordenadas por rotulo e pontos por data;
  * SEM CDN, SEM JavaScript: o HTML abre offline;
  * o dashboard nao recalcula metricas nem inventa dados - so renderiza o que o
    harness gravou (usa agregados; cai para a media dos runs);
  * escapa HTML do conteudo vindo dos resultados.
"""
from __future__ import annotations

import json
from pathlib import Path

from eval import dashboard as D


def _ds(suite="web", stamp="20260101-000000", model="mock", cov=1.0, fp=0.0,
        findings=4):
    row = {"provider": "mock", "model": model, "coverage": cov, "fp_rate": fp,
           "findings": findings, "runs": 1}
    return {"suite": suite, "specs": [model], "generated_at": stamp,
            "results": [row],
            "aggregates": [dict(row, runs=1)]}


def _write(tmp_path: Path, name: str, data) -> Path:
    p = tmp_path / name
    p.write_text(json.dumps(data), encoding="utf-8")
    return p


# --------------------------------------------------------------------------- #
# load_datasets
def test_load_datasets_dir_inexistente(tmp_path):
    assert D.load_datasets(tmp_path / "nada") == []


def test_load_datasets_le_e_ordena_por_nome(tmp_path):
    _write(tmp_path, "eval_web_20260102-000000.json", _ds(stamp="b"))
    _write(tmp_path, "eval_web_20260101-000000.json", _ds(stamp="a"))
    _write(tmp_path, "ignorar.json", _ds())  # sem prefixo eval_
    ds = D.load_datasets(tmp_path)
    assert [d["_file"] for d in ds] == [
        "eval_web_20260101-000000.json", "eval_web_20260102-000000.json"]


def test_load_datasets_ignora_json_invalido(tmp_path):
    (tmp_path / "eval_x_bad.json").write_text("{ quebrado", encoding="utf-8")
    assert D.load_datasets(tmp_path) == []


# --------------------------------------------------------------------------- #
# _series
def test_series_usa_agregados(tmp_path):
    s = D._series(_ds(model="alpha", cov=0.5, fp=0.25))
    assert set(s) == {"mock:alpha"}
    row = s["mock:alpha"]
    assert row["coverage"] == 0.5 and row["fp_rate"] == 0.25


def test_series_fallback_media_dos_runs(tmp_path):
    ds = {"suite": "web", "generated_at": "t", "results": [
        {"provider": "p", "model": "m", "coverage": 1.0, "fp_rate": 0.0,
         "findings": 4},
        {"provider": "p", "model": "m", "coverage": 0.0, "fp_rate": 1.0,
         "findings": 2}],
        "aggregates": []}
    row = D._series(ds)["p:m"]
    assert row["coverage"] == 0.5
    assert row["fp_rate"] == 0.5
    assert row["findings"] == 6 and row["runs"] == 2


# --------------------------------------------------------------------------- #
# build_points
def test_build_points_achata_e_ordena():
    points = D.build_points([_ds(stamp="20260102", model="b"),
                             _ds(stamp="20260101", model="a")])
    assert [p["_stamp"] for p in points] == ["20260101", "20260102"]
    assert all(p["label"] == "mock:" + ("a" if p["_stamp"] == "20260101" else "b")
               for p in points)


# --------------------------------------------------------------------------- #
# render_html
def test_render_html_contem_kpis_e_series():
    html = D.render_html([_ds()], generated_at="2026-01-01 00:00:00")
    assert "<!DOCTYPE html>" in html
    assert "Dashboard de Avaliacao (P4.1)" in html
    assert "Runs avaliados" in html and "Modelos" in html
    assert "Cobertura media por execucao" in html
    assert "Taxa de falso-positivo por execucao" in html


def test_render_html_sem_cdn_nem_js():
    html = D.render_html([_ds()], generated_at="t")
    assert "<script" not in html.lower()
    assert "http://" not in html and "https://" not in html
    assert "<style>" in html  # CSS inline


def test_render_html_e_deterministico_com_timestamp_fixo():
    a = D.render_html([_ds()], generated_at="2026-01-01 00:00:00")
    b = D.render_html([_ds()], generated_at="2026-01-01 00:00:00")
    assert a == b


def test_render_html_escapa_conteudo():
    ds = _ds()
    ds["suite"] = "<b>web</b>"
    html = D.render_html([ds], generated_at="t")
    assert "&lt;b&gt;web&lt;/b&gt;" in html
    assert "<b>web</b>" not in html


def test_render_html_sem_dados_nao_quebra():
    html = D.render_html([], generated_at="t")
    assert "_sem dados_" in html


# --------------------------------------------------------------------------- #
# build_dashboard
def test_build_dashboard_escreve_html_padrao(tmp_path):
    _write(tmp_path, "eval_web_20260101-000000.json", _ds())
    out = D.build_dashboard(tmp_path)
    assert out == tmp_path / "dashboard.html"
    assert out.exists() and "Dashboard" in out.read_text(encoding="utf-8")


def test_build_dashboard_out_customizado(tmp_path):
    _write(tmp_path, "eval_web_20260101-000000.json", _ds())
    out = D.build_dashboard(tmp_path, tmp_path / "sub" / "dash.html")
    assert out.exists()


def test_build_dashboard_sem_resultados_ainda_gera(tmp_path):
    out = D.build_dashboard(tmp_path)
    assert out.exists()
