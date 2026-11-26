"""
Fase 30 - agrupamento do indice do viewer por engajamento/campanha.

O campo `--engagement` ja existia ponta-a-ponta (CLI, RunState, relatorio
Markdown, formulario /launch) mas o indice web listava todos os runs numa
unica lista plana. Runs sem engajamento caem no grupo "Avulsos".
"""
from __future__ import annotations

from pathlib import Path

from pentagent.memory import RunState
from pentagent.reporting.viewer import render_index, run_summary


def _make_run(runs_dir: Path, run_id: str, engagement: str = "") -> None:
    d = runs_dir / run_id
    d.mkdir(parents=True, exist_ok=True)
    st = RunState(run_id=run_id, created="2026-11-26T10:00:00",
                 targets=["https://alvo.local"], scope=["alvo.local"],
                 provider="mock", model="mock", mode="auto",
                 engagement=engagement)
    st.save(d / "state.json")
    (d / "audit.jsonl").write_text("", encoding="utf-8")


def test_run_summary_expoe_engagement(tmp_path):
    _make_run(tmp_path, "run-eng-1", engagement="Campanha Assai Q4")
    s = run_summary("run-eng-1", tmp_path)
    assert s["engagement"] == "Campanha Assai Q4"


def test_run_sem_engagement_fica_vazio_no_resumo(tmp_path):
    _make_run(tmp_path, "run-solo")
    s = run_summary("run-solo", tmp_path)
    assert s["engagement"] == ""


def test_render_index_agrupa_por_engajamento(tmp_path):
    _make_run(tmp_path, "run-a", engagement="Campanha Assai Q4")
    _make_run(tmp_path, "run-b", engagement="Campanha Assai Q4")
    _make_run(tmp_path, "run-c")  # sem engajamento -> "Avulsos"

    html = render_index(tmp_path)

    assert "Campanha Assai Q4" in html
    assert "Avulsos" in html
    assert "run-a" in html and "run-b" in html and "run-c" in html
    # o grupo com engajamento nomeado aparece ANTES de "Avulsos"
    assert html.index("Campanha Assai Q4") < html.index("Avulsos")


def test_render_index_sem_runs_nao_mostra_grupos(tmp_path):
    html = render_index(tmp_path)
    assert "Avulsos" not in html
    assert "Nenhum run encontrado" in html
