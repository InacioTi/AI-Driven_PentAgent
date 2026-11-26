"""
Fase 29 (task #29) - dashboard de taxa de sucesso (precisao) por classe de
vulnerabilidade, por-run e cross-run (indice).

`pentagent/knowledge/techniques.py` ganhou `category_for_finding`,
`category_stats` e `merge_category_stats` (reaproveitando o MESMO
`resolve_category` ja usado pelo retry estruturado - Fase 25/27 - sem
duplicar a heuristica de casamento de texto). `run_summary()` expoe
`findings.by_category`; `render_run()` mostra um card "Precisao por classe
de vulnerabilidade" por run; `render_index()` mostra o agregado cross-run.
"""
from __future__ import annotations

from pathlib import Path

from pentagent.knowledge.techniques import (category_for_finding,
                                            category_stats,
                                            merge_category_stats)
from pentagent.memory import Finding, RunState
from pentagent.reporting.viewer import render_index, render_run, run_summary


def _make_run(runs_dir: Path, run_id: str, findings) -> None:
    d = runs_dir / run_id
    d.mkdir(parents=True, exist_ok=True)
    st = RunState(run_id=run_id, created="2026-11-26T10:00:00",
                 targets=["https://alvo.local"], scope=["alvo.local"],
                 provider="mock", model="mock", mode="auto")
    st.findings.extend(findings)
    st.save(d / "state.json")
    (d / "audit.jsonl").write_text("", encoding="utf-8")


# --------------------------------------------------------------------------- #
def test_category_for_finding_usa_campo_estruturado():
    f = Finding(id="F-1", title="algo generico", severity="High",
               target="t", phase="exploit", category="sqli")
    assert category_for_finding(f) == "sqli"


def test_category_for_finding_fallback_titulo_descricao():
    f = Finding(id="F-2", title="Cross-Site Scripting refletido",
               severity="Medium", target="t", phase="test", category="")
    assert category_for_finding(f) == "xss"


def test_category_for_finding_outro_quando_sem_casamento():
    f = Finding(id="F-3", title="latencia inesperada observada no servico",
               severity="Low", target="t", phase="recon", category="")
    assert category_for_finding(f) == "outro"


def test_category_stats_calcula_taxa_de_confirmacao():
    findings = [
        Finding(id="F-1", title="SQLi", severity="High", target="t",
               phase="exploit", category="sqli", status="confirmado"),
        Finding(id="F-2", title="SQLi 2", severity="High", target="t",
               phase="exploit", category="sqli", status="falso_positivo"),
        Finding(id="F-3", title="SQLi 3", severity="High", target="t",
               phase="exploit", category="sqli", status="candidato"),
    ]
    stats = category_stats(findings)
    row = stats["sqli"]
    assert row["total"] == 3
    assert row["confirmado"] == 1
    assert row["falso_positivo"] == 1
    assert row["candidato"] == 1
    assert row["confirmation_rate"] == 0.5  # 1/(1+1), candidato fora do denom


def test_category_stats_none_quando_so_candidatos():
    findings = [Finding(id="F-1", title="XSS", severity="Medium", target="t",
                        phase="test", category="xss", status="candidato")]
    assert category_stats(findings)["xss"]["confirmation_rate"] is None


def test_merge_category_stats_soma_contagens_sem_media_de_taxa():
    run_a = category_stats([
        Finding(id="F-1", title="SQLi", severity="High", target="t",
               phase="exploit", category="sqli", status="confirmado"),
    ])
    run_b = category_stats([
        Finding(id="F-2", title="SQLi 2", severity="High", target="t",
               phase="exploit", category="sqli", status="falso_positivo"),
        Finding(id="F-3", title="SQLi 3", severity="High", target="t",
               phase="exploit", category="sqli", status="falso_positivo"),
    ])
    merged = merge_category_stats([run_a, run_b])
    row = merged["sqli"]
    assert row["total"] == 3
    assert row["confirmado"] == 1
    assert row["falso_positivo"] == 2
    assert row["confirmation_rate"] == 1 / 3


# --------------------------------------------------------------------------- #
def test_run_summary_expoe_by_category(tmp_path):
    _make_run(tmp_path, "run-cat", [
        Finding(id="F-1", title="SQLi", severity="High", target="t",
               phase="exploit", category="sqli", status="confirmado"),
    ])
    s = run_summary("run-cat", tmp_path)
    assert s["findings"]["by_category"]["sqli"]["confirmado"] == 1
    assert s["findings"]["items"][0]["category"] == "sqli"


def test_render_run_mostra_card_de_precisao_por_classe(tmp_path):
    _make_run(tmp_path, "run-cat2", [
        Finding(id="F-1", title="SQLi", severity="High", target="t",
               phase="exploit", category="sqli", status="confirmado"),
    ])
    html = render_run(run_summary("run-cat2", tmp_path))
    assert "Precisao por classe de vulnerabilidade" in html
    assert "SQL Injection" in html


def test_render_run_sem_achados_nao_mostra_card_de_classe(tmp_path):
    d = tmp_path / "run-vazio2"
    d.mkdir()
    RunState(run_id="run-vazio2", created="2026-11-26T10:00:00",
             targets=["https://alvo.local"], scope=["alvo.local"],
             provider="mock", model="mock", mode="auto").save(d / "state.json")
    (d / "audit.jsonl").write_text("", encoding="utf-8")
    html = render_run(run_summary("run-vazio2", tmp_path))
    assert "Precisao por classe de vulnerabilidade" not in html


def test_render_index_agrega_precisao_entre_runs(tmp_path):
    _make_run(tmp_path, "run-x", [
        Finding(id="F-1", title="SQLi", severity="High", target="t",
               phase="exploit", category="sqli", status="confirmado"),
    ])
    _make_run(tmp_path, "run-y", [
        Finding(id="F-2", title="SQLi 2", severity="High", target="t",
               phase="exploit", category="sqli", status="falso_positivo"),
    ])
    html = render_index(tmp_path)
    assert "Precisao por classe de vulnerabilidade (todos os runs)" in html
    assert "SQL Injection" in html
