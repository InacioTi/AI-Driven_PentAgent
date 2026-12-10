"""
Fase 71 - dashboard: visualizacao do diff de superficie entre execucoes.

Peca visual do modo continuo/CTEM (sobre o mecanismo de diff da Fase 70):
o viewer compara DIRETO os grafos de duas execucoes ja existentes em
runs-dir (sem exigir snapshot persistido antes) e mostra o que mudou.
"""
from __future__ import annotations

import threading
import urllib.error
import urllib.request
from pathlib import Path

from pentagent.memory import RunState
from pentagent.reporting.viewer import build_server, diff_view, render_diff, render_run


def _make_run(runs_dir: Path, run_id: str, endpoints, *, target="https://alvo.local"):
    d = runs_dir / run_id
    d.mkdir(parents=True, exist_ok=True)
    st = RunState(run_id=run_id, created="2026-01-01T00:00:00",
                 targets=[target], scope=["alvo.local"],
                 provider="mock", model="mock", mode="auto")
    for url, status in endpoints:
        st.graph.ingest("http_probe", {"urls": [{"url": url, "status": status}]})
    st.save(d / "state.json")
    return d


def test_diff_view_none_quando_run_nao_existe(tmp_path):
    _make_run(tmp_path, "r1", [("http://alvo.local/a", 200)])
    assert diff_view("r1", "nao-existe", tmp_path) is None
    assert diff_view("nao-existe", "r1", tmp_path) is None


def test_diff_view_mostra_novo_sumido_e_mudou(tmp_path):
    _make_run(tmp_path, "r1", [("http://alvo.local/a", 200),
                              ("http://alvo.local/admin", 403)])
    _make_run(tmp_path, "r2", [("http://alvo.local/a", 200),
                              ("http://alvo.local/admin", 200),
                              ("http://alvo.local/novo", 200)])
    v = diff_view("r1", "r2", tmp_path)
    assert v["from_run_id"] == "r1"
    assert v["to_run_id"] == "r2"
    d = v["diff"]
    assert d["endpoints"]["new"] == ["http://alvo.local/novo"]
    assert d["endpoints"]["changed"][0]["old_status"] == 403
    assert d["endpoints"]["changed"][0]["new_status"] == 200


def test_render_diff_none_mostra_nao_encontrado():
    html = render_diff(None)
    assert "nao foi encontrado" in html


def test_render_diff_mostra_secoes_e_contagens(tmp_path):
    _make_run(tmp_path, "r1", [("http://alvo.local/admin", 403)])
    _make_run(tmp_path, "r2", [("http://alvo.local/admin", 200),
                              ("http://alvo.local/novo", 200)])
    v = diff_view("r1", "r2", tmp_path)
    html = render_diff(v)
    assert "Diff de superficie" in html
    assert "http://alvo.local/novo" in html
    assert "403" in html and "200" in html


def test_render_run_mostra_form_de_comparar_execucoes(tmp_path):
    _make_run(tmp_path, "r1", [("http://alvo.local/a", 200)])
    from pentagent.reporting.viewer import run_summary
    summary = run_summary("r1", tmp_path)
    html = render_run(summary)
    assert "/run/r1/diff" in html
    assert "Comparar com outra execucao" in html


# --------------------------------------------------------------------------- #
# Rota HTTP real
def test_rota_http_diff_responde_200_com_dois_runs_validos(tmp_path):
    _make_run(tmp_path, "r1", [("http://alvo.local/admin", 403)])
    _make_run(tmp_path, "r2", [("http://alvo.local/admin", 200)])
    srv, _ = build_server(runs_dir=tmp_path, host="127.0.0.1", port=0)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        with urllib.request.urlopen(
                f"http://127.0.0.1:{port}/run/r1/diff?other=r2", timeout=5) as r:
            assert r.status == 200
            body = r.read().decode("utf-8")
            assert "r1" in body and "r2" in body
    finally:
        srv.shutdown()
        srv.server_close()


def test_rota_http_diff_run_inexistente_responde_404(tmp_path):
    _make_run(tmp_path, "r1", [("http://alvo.local/admin", 403)])
    srv, _ = build_server(runs_dir=tmp_path, host="127.0.0.1", port=0)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        try:
            urllib.request.urlopen(
                f"http://127.0.0.1:{port}/run/r1/diff?other=nao-existe", timeout=5)
            assert False, "esperava HTTPError 404"
        except urllib.error.HTTPError as e:
            assert e.code == 404
    finally:
        srv.shutdown()
        srv.server_close()
