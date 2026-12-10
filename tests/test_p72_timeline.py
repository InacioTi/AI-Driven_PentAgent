"""
Fase 72 - timeline de exposicao por ativo.

Reaproveita history.py (Fase 34, correlacao de achados por host) e
snapshot.diff_graphs (Fase 70/71, diff de superficie entre execucoes
consecutivas) para montar uma visao longitudinal: como a postura de um
alvo evoluiu ao longo de multiplos engajamentos.
"""
from __future__ import annotations

from pathlib import Path

from pentagent.memory import Finding, RunState
from pentagent.reporting.timeline import build_timeline, hosts_with_timeline


def _make_run(runs_dir: Path, run_id: str, *, created: str,
              target="https://alvo.local", engagement="",
              endpoints=(), findings=()):
    d = runs_dir / run_id
    d.mkdir(parents=True, exist_ok=True)
    st = RunState(run_id=run_id, created=created, targets=[target],
                 scope=["alvo.local"], provider="mock", model="mock",
                 mode="auto", engagement=engagement)
    for url, status in endpoints:
        st.graph.ingest("http_probe", {"urls": [{"url": url, "status": status}]})
    st.findings = list(findings)
    st.save(d / "state.json")
    return d


def test_host_sem_nenhum_run_devolve_lista_vazia(tmp_path):
    assert build_timeline("nao-existe.local", tmp_path) == []


def test_host_com_um_unico_run_so_tem_evento_run_e_findings(tmp_path):
    f = Finding(id="F-1", title="XSS", severity="Medium",
               target="http://alvo.local/x", phase="test", status="candidato")
    _make_run(tmp_path, "r1", created="2026-01-01T00:00:00",
              endpoints=[("http://alvo.local/a", 200)], findings=[f])
    events = build_timeline("alvo.local", tmp_path)
    types = {e["type"] for e in events}
    assert types == {"run", "finding"}
    assert all(e["type"] != "surface_diff" for e in events)


def test_timeline_combina_run_finding_e_surface_diff_em_ordem_cronologica(tmp_path):
    f1 = Finding(id="F-1", title="Painel admin exposto", severity="High",
                target="http://alvo.local/admin", phase="recon",
                category="exposure", status="confirmado")
    f2 = Finding(id="F-2", title="Painel admin exposto", severity="High",
                target="http://alvo.local/admin", phase="recon",
                category="exposure", status="confirmado")
    _make_run(tmp_path, "r1", created="2026-01-01T00:00:00",
              engagement="VENDITOR-2026",
              endpoints=[("http://alvo.local/admin", 403)], findings=[f1])
    _make_run(tmp_path, "r2", created="2026-02-01T00:00:00",
              engagement="VENDITOR-2026",
              endpoints=[("http://alvo.local/admin", 200),
                        ("http://alvo.local/novo", 200)], findings=[f2])

    events = build_timeline("alvo.local", tmp_path)
    ts_sequence = [e["ts"] for e in events]
    assert ts_sequence == sorted(ts_sequence)

    diffs = [e for e in events if e["type"] == "surface_diff"]
    assert len(diffs) == 1
    assert diffs[0]["from_run_id"] == "r1"
    assert diffs[0]["to_run_id"] == "r2"
    assert diffs[0]["diff"]["endpoints"]["new"] == ["http://alvo.local/novo"]
    assert diffs[0]["diff"]["endpoints"]["changed"][0]["old_status"] == 403

    runs = [e for e in events if e["type"] == "run"]
    assert {e["run_id"] for e in runs} == {"r1", "r2"}
    assert all(e["engagement"] == "VENDITOR-2026" for e in runs)

    findings_events = [e for e in events if e["type"] == "finding"]
    assert len(findings_events) == 2
    assert all(e["lineage_verdict"] for e in findings_events)


def test_surface_diff_omitido_quando_nao_ha_mudanca_entre_runs_consecutivos(tmp_path):
    _make_run(tmp_path, "r1", created="2026-01-01T00:00:00",
              endpoints=[("http://alvo.local/a", 200)])
    _make_run(tmp_path, "r2", created="2026-02-01T00:00:00",
              endpoints=[("http://alvo.local/a", 200)])
    events = build_timeline("alvo.local", tmp_path)
    assert not any(e["type"] == "surface_diff" for e in events)


def test_hosts_with_timeline_exige_pelo_menos_dois_runs(tmp_path):
    _make_run(tmp_path, "r1", created="2026-01-01T00:00:00")
    assert "alvo.local" not in hosts_with_timeline(tmp_path)
    _make_run(tmp_path, "r2", created="2026-02-01T00:00:00")
    assert "alvo.local" in hosts_with_timeline(tmp_path)
