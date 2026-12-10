"""
Fase 72 - pagina /timeline/<host> no viewer.
"""
from __future__ import annotations

import threading
import urllib.request
from pathlib import Path

from pentagent.memory import Finding, RunState
from pentagent.reporting.viewer import (build_server, render_history_index,
                                        render_timeline)


def _make_run(runs_dir: Path, run_id: str, *, created: str,
              target="https://alvo.local", endpoints=(), findings=()):
    d = runs_dir / run_id
    d.mkdir(parents=True, exist_ok=True)
    st = RunState(run_id=run_id, created=created, targets=[target],
                 scope=["alvo.local"], provider="mock", model="mock",
                 mode="auto")
    for url, status in endpoints:
        st.graph.ingest("http_probe", {"urls": [{"url": url, "status": status}]})
    st.findings = list(findings)
    st.save(d / "state.json")
    return d


def test_render_timeline_sem_runs_mostra_nao_encontrada():
    html = render_timeline("nao-existe.local", Path("/tmp/vazio-xyz"))
    assert "Sem timeline" in html


def test_render_timeline_com_historico_real_de_duas_execucoes(tmp_path):
    f1 = Finding(id="F-1", title="Painel admin exposto", severity="High",
                target="http://alvo.local/admin", phase="recon",
                category="exposure", status="confirmado")
    f2 = Finding(id="F-2", title="Painel admin exposto", severity="High",
                target="http://alvo.local/admin", phase="recon",
                category="exposure", status="confirmado")
    _make_run(tmp_path, "r1", created="2026-01-01T00:00:00",
              endpoints=[("http://alvo.local/admin", 403)], findings=[f1])
    _make_run(tmp_path, "r2", created="2026-02-01T00:00:00",
              endpoints=[("http://alvo.local/admin", 200)], findings=[f2])

    html = render_timeline("alvo.local", tmp_path)
    assert "Timeline de exposicao" in html
    assert "r1" in html and "r2" in html
    assert "Painel admin exposto" in html
    assert "diff de superficie" in html


def test_render_history_index_lista_link_para_timeline(tmp_path):
    _make_run(tmp_path, "r1", created="2026-01-01T00:00:00",
              findings=[Finding(id="F-1", title="X", severity="Low",
                               target="http://alvo.local/x", phase="recon",
                               status="confirmado")])
    _make_run(tmp_path, "r2", created="2026-02-01T00:00:00",
              findings=[Finding(id="F-2", title="X", severity="Low",
                               target="http://alvo.local/x", phase="recon",
                               status="confirmado")])
    html = render_history_index(tmp_path)
    assert "/timeline/alvo.local" in html


def test_rota_http_timeline_responde_200(tmp_path):
    _make_run(tmp_path, "r1", created="2026-01-01T00:00:00",
              endpoints=[("http://alvo.local/a", 200)])
    _make_run(tmp_path, "r2", created="2026-02-01T00:00:00",
              endpoints=[("http://alvo.local/a", 200),
                        ("http://alvo.local/b", 200)])
    srv, _ = build_server(runs_dir=tmp_path, host="127.0.0.1", port=0)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        with urllib.request.urlopen(
                f"http://127.0.0.1:{port}/timeline/alvo.local", timeout=5) as r:
            assert r.status == 200
            body = r.read().decode("utf-8")
            assert "alvo.local" in body
    finally:
        srv.shutdown()
        srv.server_close()
