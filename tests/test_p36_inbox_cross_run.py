"""
Fase 36 (task #36) - inbox de achados cross-run (triagem central).

Ate aqui, todo achado so era visivel dentro da pagina de UM run
(`/run/<id>#achados`) - triar achados de VARIOS runs de uma vez exigia
abrir run por run manualmente. `pentagent/reporting/inbox.py` junta os
achados de TODOS os runs conhecidos numa lista plana, ordenavel (por
padrao: candidato > confirmado > falso_positivo, por severidade, mais
recente primeiro) e filtravel por status/severidade/engajamento/classe -
sem duplicar ou alterar nenhum dado do run de origem.
"""
from __future__ import annotations

from pathlib import Path

from pentagent.memory import Finding, RunState
from pentagent.reporting.inbox import (InboxItem, collect_inbox,
                                       filter_inbox, sort_for_triage,
                                       summarize)
from pentagent.reporting.viewer import render_inbox


def _make_run(runs_dir: Path, run_id: str, created: str, findings,
             engagement: str = "") -> None:
    d = runs_dir / run_id
    d.mkdir(parents=True, exist_ok=True)
    st = RunState(run_id=run_id, created=created, targets=["https://alvo.local"],
                 scope=["alvo.local"], provider="mock", model="mock",
                 mode="auto", engagement=engagement)
    st.findings.extend(findings)
    st.save(d / "state.json")
    (d / "audit.jsonl").write_text("", encoding="utf-8")


def _item(status, severity, created="2026-01-01", fid="F1"):
    return InboxItem(run_id="r", created=created, engagement="",
                     finding_id=fid, title="t", severity=severity,
                     status=status, category="sqli", target="t",
                     confidence_band="")


# --------------------------------------------------------------------------- #
def test_sort_for_triage_prioriza_candidato_depois_severidade_depois_recencia():
    items = [
        _item("confirmado", "High", "2026-01-01", "F1"),
        _item("candidato", "Critical", "2026-06-01", "F2"),
        _item("candidato", "High", "2026-03-01", "F3"),
        _item("falso_positivo", "Low", "2026-02-01", "F4"),
    ]
    ordered = sort_for_triage(items)
    assert [i.finding_id for i in ordered] == ["F2", "F3", "F1", "F4"]


def test_filter_inbox_por_status():
    items = [_item("candidato", "High", fid="F1"), _item("confirmado", "High", fid="F2")]
    out = filter_inbox(items, status="candidato")
    assert [i.finding_id for i in out] == ["F1"]


def test_filter_inbox_case_insensitive():
    items = [_item("Candidato", "High", fid="F1")]
    assert len(filter_inbox(items, status="candidato")) == 1


def test_summarize_conta_por_status():
    items = [_item("candidato", "High", fid="F1"), _item("candidato", "Low", fid="F2"),
             _item("confirmado", "High", fid="F3")]
    assert summarize(items) == {"candidato": 2, "confirmado": 1}


def test_collect_inbox_agrega_achados_de_varios_runs(tmp_path):
    _make_run(tmp_path, "r1", "2026-01-01T00:00:00",
             [Finding(id="F1", title="SQLi", severity="High", target="t",
                      phase="exploit", category="sqli", status="candidato")])
    _make_run(tmp_path, "r2", "2026-02-01T00:00:00",
             [Finding(id="F2", title="XSS", severity="Medium", target="t",
                      phase="exploit", category="xss", status="confirmado")])
    items = collect_inbox(tmp_path)
    assert len(items) == 2
    assert {i.run_id for i in items} == {"r1", "r2"}


# --------------------------------------------------------------------------- #
def test_render_inbox_lista_achados_de_todos_os_runs(tmp_path):
    _make_run(tmp_path, "r1", "2026-01-01T00:00:00",
             [Finding(id="F1", title="SQLi refletido", severity="High", target="t",
                      phase="exploit", category="sqli", status="candidato")])
    _make_run(tmp_path, "r2", "2026-02-01T00:00:00",
             [Finding(id="F2", title="XSS armazenado", severity="Medium", target="t",
                      phase="exploit", category="xss", status="confirmado")])
    html = render_inbox(tmp_path)
    assert "SQLi refletido" in html and "XSS armazenado" in html
    assert "/run/r1#achados" in html and "/run/r2#achados" in html


def test_render_inbox_filtra_por_status_via_querystring(tmp_path):
    _make_run(tmp_path, "r1", "2026-01-01T00:00:00",
             [Finding(id="F1", title="SQLi refletido", severity="High", target="t",
                      phase="exploit", category="sqli", status="candidato")])
    _make_run(tmp_path, "r2", "2026-02-01T00:00:00",
             [Finding(id="F2", title="XSS armazenado", severity="Medium", target="t",
                      phase="exploit", category="xss", status="confirmado")])
    html = render_inbox(tmp_path, status="candidato")
    assert "SQLi refletido" in html
    assert "XSS armazenado" not in html


def test_render_inbox_sem_achados_nao_quebra(tmp_path):
    html = render_inbox(tmp_path)
    assert "nenhum achado" in html
