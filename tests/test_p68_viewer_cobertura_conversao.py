"""
Fase 68 (parte 2) - cobertura de reconhecimento e metrica dupla
confirmado/convertido ao vivo, na pagina /run/<id> do viewer.

Antes desta fase, essas duas medidas so apareciam no relatorio Markdown
final (pentagent/reporting/report.py), depois do run terminar. Aqui elas
entram em run_summary()/render_run() pra atualizar enquanto o run esta em
andamento (mesmo mecanismo de auto-refresh ja usado no resto da pagina).
"""
from __future__ import annotations

from pathlib import Path

from pentagent.knowledge import TargetGraph
from pentagent.memory import Finding, RunState
from pentagent.reporting.viewer import render_run, run_summary


def _make_run(runs_dir: Path, run_id: str, *, findings=None, graph=None) -> Path:
    d = runs_dir / run_id
    d.mkdir(parents=True, exist_ok=True)
    st = RunState(run_id=run_id, created="2026-01-01T00:00:00",
                 targets=["https://alvo.local"], scope=["alvo.local"],
                 provider="mock", model="mock", mode="auto")
    st.findings = findings or []
    if graph is not None:
        st.graph = graph
    st.save(d / "state.json")
    return d


def test_coverage_vazia_nao_quebra_run_sem_grafo(tmp_path):
    _make_run(tmp_path, "r1")
    summary = run_summary("r1", tmp_path)
    assert summary["coverage"]["assets"] == 0
    assert summary["coverage"]["endpoints"] == 0
    html = render_run(summary)
    assert "Cobertura de reconhecimento" in html


def test_coverage_reflete_endpoints_protegidos_nao_acompanhados(tmp_path):
    g = TargetGraph()
    g._add_endpoint("http://alvo/", status=200, method="GET")
    g._add_endpoint("http://alvo/admin", status=403, method="GET")
    _make_run(tmp_path, "r2", graph=g)
    summary = run_summary("r2", tmp_path)
    assert summary["coverage"]["protected_endpoints"] == 1
    assert summary["coverage"]["protected_endpoints_unexplored"] == 1
    html = render_run(summary)
    assert "endpoints protegidos" in html
    assert "Lead concreto ainda nao fechado" in html


def test_conversion_sem_achados_e_zero_a_zero(tmp_path):
    _make_run(tmp_path, "r3")
    summary = run_summary("r3", tmp_path)
    conv = summary["findings"]["conversion"]
    assert conv["confirmados_pelo_synth"] == 0
    assert conv["convertidos_alta_confianca"] == 0
    html = render_run(summary)
    assert "confirmados pelo Synth" in html
    assert "convertidos (confianca alta)" in html


def test_conversion_mostra_gap_entre_confirmado_e_convertido(tmp_path):
    # confirmado SEM caminho independente de evidencia: conta como
    # "confirmado pelo Synth" mas NAO chega na faixa "alta" (ver
    # pentagent/safety/confidence.py::score_finding - CAP_UNVERIFIED).
    f = Finding(id="F-1", title="SQLi", severity="High", target="t",
               phase="exploit", status="confirmado")
    _make_run(tmp_path, "r4", findings=[f])
    summary = run_summary("r4", tmp_path)
    conv = summary["findings"]["conversion"]
    assert conv["confirmados_pelo_synth"] == 1
    assert conv["convertidos_alta_confianca"] == 0
    html = render_run(summary)
    assert "ainda NAO foram promovidos a confianca alta" in html


def test_conversion_confirmado_e_verificado_conta_como_convertido(tmp_path):
    f = Finding(id="F-1", title="SQLi", severity="High", target="t",
               phase="exploit", status="confirmado",
               evidence_verified=True, evidence_support_ratio=1.0,
               evidence_diff_added=30, evidence_diff_removed=0)
    _make_run(tmp_path, "r5", findings=[f])
    summary = run_summary("r5", tmp_path)
    conv = summary["findings"]["conversion"]
    assert conv["confirmados_pelo_synth"] == 1
    assert conv["convertidos_alta_confianca"] == 1
    html = render_run(summary)
    assert "ainda NAO foram promovidos" not in html
