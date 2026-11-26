"""
Fase 31 - mapeamento MITRE ATT&CK exposto no viewer web.

O mapeamento deterministico/offline ja existia em
`pentagent/knowledge/mitre.py` e era usado no relatorio Markdown; faltava
no viewer web. `run_summary()` agora inclui `mitre.rows`/`mitre.coverage`
e `render_run()` mostra uma secao "MITRE ATT&CK" com tecnica/tatica por
achado.
"""
from __future__ import annotations

from pathlib import Path

from pentagent.memory import Finding, RunState
from pentagent.reporting.viewer import render_run, run_summary


def _make_run(runs_dir: Path, run_id: str = "run-mitre") -> None:
    d = runs_dir / run_id
    d.mkdir(parents=True, exist_ok=True)
    st = RunState(run_id=run_id, created="2026-11-26T10:00:00",
                 targets=["https://alvo.local"], scope=["alvo.local"],
                 provider="mock", model="mock", mode="auto")
    st.findings.append(Finding(
        id="F-1", title="Injecao SQL refletida", severity="High",
        target="https://alvo.local/busca?q=1", phase="exploit",
        description="parametro q vulneravel a SQLi", category="sqli",
        status="confirmado"))
    st.save(d / "state.json")
    (d / "audit.jsonl").write_text("", encoding="utf-8")


def test_run_summary_expoe_mapeamento_mitre(tmp_path):
    _make_run(tmp_path)
    s = run_summary("run-mitre", tmp_path)
    rows = s["mitre"]["rows"]
    assert len(rows) == 1
    assert rows[0]["technique_id"] == "T1190"
    assert "Initial Access" in s["mitre"]["coverage"]["tactics"]


def test_render_run_mostra_secao_mitre(tmp_path):
    _make_run(tmp_path)
    html = render_run(run_summary("run-mitre", tmp_path))
    assert "MITRE ATT&amp;CK" in html
    assert "T1190" in html
    assert "Initial Access" in html


def test_render_run_sem_achados_nao_mostra_secao_mitre(tmp_path):
    d = tmp_path / "run-vazio"
    d.mkdir()
    RunState(run_id="run-vazio", created="2026-11-26T10:00:00",
             targets=["https://alvo.local"], scope=["alvo.local"],
             provider="mock", model="mock", mode="auto").save(d / "state.json")
    (d / "audit.jsonl").write_text("", encoding="utf-8")
    html = render_run(run_summary("run-vazio", tmp_path))
    assert "MITRE ATT&amp;CK" not in html
