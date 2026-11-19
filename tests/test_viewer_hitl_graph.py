"""
Fase 23-B - viewer web operavel: grafo de ativos + HITL via UI.

Cobre as duas extensoes do viewer (``pentagent/reporting/viewer.py``) feitas
em resposta ao item "dashboard web operavel" do roadmap:

  1. ``/run/<id>/graph`` - visualizacao do grafo de ativos (SVG inline,
     derivado de ``state.graph``) - NUNCA expoe o segredo de uma credencial;
  2. ``POST /api/run/<id>/approve`` - aprovacao HITL pela UI, opt-in via
     ``hitl_enabled`` (default False = viewer continua estritamente
     read-only, como o C2 original exige).
"""
from __future__ import annotations

import json
import threading
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import pytest

from pentagent.knowledge import TargetGraph
from pentagent.memory import RunState
from pentagent.reporting import hitl_bridge as hb
from pentagent.reporting.viewer import build_server, graph_view, render_graph


# --------------------------------------------------------------------------- #
# Helpers
def _make_run_with_graph(runs_dir: Path, run_id: str = "run-graph") -> Path:
    d = runs_dir / run_id
    d.mkdir(parents=True, exist_ok=True)
    st = RunState(run_id=run_id, created="2026-11-19T10:00:00",
                 targets=["https://alvo.local"], scope=["alvo.local"],
                 provider="mock", model="mock", mode="auto")
    g = TargetGraph()
    g.assets["alvo.local"] = {
        "host": "alvo.local",
        "ports": [{"port": 443, "proto": "tcp", "service": "https",
                   "state": "open", "version": ""}],
        "sources": ["nmap_scan"],
    }
    g._link("alvo.local", "alvo.local:443", "port")
    g.endpoints["https://alvo.local/admin"] = {
        "url": "https://alvo.local/admin", "status": 200, "method": "GET",
        "sources": [],
    }
    g.add_credential("admin", "S3cret!Senha", "https://alvo.local")
    g.sync_vuln("F-1", "https://alvo.local/admin", "Login fraco",
               category="auth")
    # aresta solta deliberada (src desconhecido) - precisa ser descartada
    g.edges.append({"src": "fantasma", "dst": "alvo.local", "kind": "x"})
    st.graph = g
    st.save(d / "state.json")
    (d / "audit.jsonl").write_text("", encoding="utf-8")
    return d


@pytest.fixture()
def runs_dir(tmp_path: Path) -> Path:
    rd = tmp_path / "runs"
    _make_run_with_graph(rd, "run-graph")
    return rd


@pytest.fixture()
def server_hitl(runs_dir: Path):
    srv, host = build_server(runs_dir=runs_dir, host="127.0.0.1", port=0,
                             hitl_enabled=True)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        yield f"http://127.0.0.1:{port}", runs_dir
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.fixture()
def server_readonly(runs_dir: Path):
    srv, host = build_server(runs_dir=runs_dir, host="127.0.0.1", port=0)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        yield f"http://127.0.0.1:{port}", runs_dir
    finally:
        srv.shutdown()
        srv.server_close()


def _get(url: str):
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def _post(url: str, fields: dict):
    data = urllib.parse.urlencode(fields).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode("utf-8", "replace"), r.geturl()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace"), None


# --------------------------------------------------------------------------- #
# graph_view() / render_graph() - funcoes puras
def test_graph_view_monta_nos_e_descarta_aresta_solta(runs_dir):
    v = graph_view("run-graph", runs_dir)
    assert v is not None
    ids = {n["id"] for n in v["nodes"]}
    assert "alvo.local" in ids
    assert "alvo.local:443" in ids
    assert "https://alvo.local/admin" in ids
    assert "cred:admin" in ids
    assert "vuln:F-1" in ids
    # a aresta com src="fantasma" (no inexistente) nunca aparece
    assert all(e["src"] in ids and e["dst"] in ids for e in v["edges"])
    assert not any(e["src"] == "fantasma" for e in v["edges"])


def test_graph_view_nunca_inclui_o_segredo_da_credencial(runs_dir):
    v = graph_view("run-graph", runs_dir)
    blob = json.dumps(v)
    assert "S3cret" not in blob
    cred_nodes = [n for n in v["nodes"] if n["kind"] == "credential"]
    assert cred_nodes and cred_nodes[0]["label"] == "usuario: admin"


def test_graph_view_run_desconhecido_e_none(runs_dir):
    assert graph_view("nao-existe", runs_dir) is None


def test_render_graph_sem_nos_e_seguro():
    html = render_graph({"run_id": "r", "nodes": [], "edges": []})
    assert "Nenhum ativo" in html


def test_render_graph_none_e_seguro():
    html = render_graph(None)
    assert "nao encontrado" in html.lower()


def test_render_graph_svg_tem_colunas_por_tipo(runs_dir):
    v = graph_view("run-graph", runs_dir)
    html = render_graph(v)
    assert "<svg" in html
    assert "Ativos" in html and "Credenciais" in html and "Endpoints" in html
    assert "S3cret" not in html


# --------------------------------------------------------------------------- #
# HTTP: pagina /run/<id>/graph
def test_http_graph_page(server_readonly):
    base, _ = server_readonly
    code, body = _get(f"{base}/run/run-graph/graph")
    assert code == 200
    assert "Grafo de ativos" in body
    assert "S3cret" not in body


def test_http_graph_page_run_invalido_404(server_readonly):
    base, _ = server_readonly
    code, _ = _get(f"{base}/run/nao-existe/graph")
    assert code == 404


def test_api_run_summary_inclui_contagem_do_grafo(server_readonly):
    base, _ = server_readonly
    code, body = _get(f"{base}/api/run/run-graph")
    assert code == 200
    data = json.loads(body)
    # 4 arestas BRUTAS no state.graph (porta, auth, exposes + a solta
    # "fantasma" que o teste injeta de proposito); `graph_view` filtra a
    # solta para a RENDERIZACAO, mas a contagem aqui reflete `state.graph`
    # como gravado (sem filtro) - ver `test_graph_view_monta_nos_e_descarta_
    # aresta_solta` para a filtragem.
    assert data["graph"] == {"assets": 1, "endpoints": 1, "credentials": 1,
                             "vulns": 1, "edges": 4}
    assert data["hitl_pending"] is None


def test_run_page_linka_para_o_grafo(server_readonly):
    base, _ = server_readonly
    code, body = _get(f"{base}/run/run-graph")
    assert code == 200
    assert "/run/run-graph/graph" in body


# --------------------------------------------------------------------------- #
# HTTP: POST /api/run/<id>/approve (HITL via UI)
def test_post_approve_sem_hitl_ui_devolve_403(server_readonly):
    base, _ = server_readonly
    code, body, _ = _post(f"{base}/api/run/run-graph/approve",
                          {"kind": "fase", "key": "recon", "decision": "aprovar"})
    assert code == 403


def test_post_approve_fora_da_rota_continua_405(server_hitl):
    """C2: toda rota FORA de /approve continua 405 em POST, mesmo com
    hitl_enabled=True - a excecao e estritamente essa UMA rota."""
    base, _ = server_hitl
    req = urllib.request.Request(f"{base}/", data=b"x", method="POST")
    with pytest.raises(urllib.error.HTTPError) as exc:
        urllib.request.urlopen(req, timeout=10)
    assert exc.value.code == 405


def test_put_delete_patch_continuam_405_mesmo_com_hitl_ui(server_hitl):
    base, _ = server_hitl
    for method in ("PUT", "DELETE", "PATCH"):
        req = urllib.request.Request(f"{base}/run/run-graph", method=method)
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(req, timeout=10)
        assert exc.value.code == 405


def test_post_approve_run_invalido_404(server_hitl):
    base, _ = server_hitl
    code, _, _ = _post(f"{base}/api/run/nao-existe/approve",
                       {"kind": "fase", "key": "recon", "decision": "aprovar"})
    assert code == 404


def test_post_approve_sem_kind_ou_key_400(server_hitl):
    base, _ = server_hitl
    code, _, _ = _post(f"{base}/api/run/run-graph/approve", {"decision": "aprovar"})
    assert code == 400


def test_post_approve_grava_decisao_e_redireciona(server_hitl):
    base, runs_dir = server_hitl
    code, body, final_url = _post(
        f"{base}/api/run/run-graph/approve",
        {"kind": "fase", "key": "recon", "decision": "aprovar"})
    assert code == 200  # urllib segue o redirect 303 ate /run/<id>
    assert final_url.endswith("/run/run-graph")
    decision = json.loads(
        (runs_dir / "run-graph" / hb.DECISION_FILENAME).read_text())
    assert decision == {"kind": "fase", "key": "recon", "approved": True}


def test_post_approve_negar_grava_approved_false(server_hitl):
    base, runs_dir = server_hitl
    _post(f"{base}/api/run/run-graph/approve",
         {"kind": "item", "key": "WSTG-INFO-00", "decision": "negar"})
    decision = json.loads(
        (runs_dir / "run-graph" / hb.DECISION_FILENAME).read_text())
    assert decision["approved"] is False


def test_pending_gate_aparece_na_pagina_do_run(server_hitl):
    base, runs_dir = server_hitl
    pending_path = runs_dir / "run-graph" / hb.PENDING_FILENAME
    pending_path.write_text(
        json.dumps({"kind": "fase", "key": "recon",
                   "what": "iniciar a fase recon", "ts": 0}),
        encoding="utf-8")
    code, body = _get(f"{base}/run/run-graph")
    assert code == 200
    assert "Validacao humana pendente" in body
    assert "iniciar a fase recon" in body
    assert "/api/run/run-graph/approve" in body


def test_token_tambem_protege_approve(runs_dir):
    srv, _ = build_server(runs_dir=runs_dir, host="127.0.0.1", port=0,
                          hitl_enabled=True, token="segredo123")
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        base = f"http://127.0.0.1:{port}"
        data = urllib.parse.urlencode(
            {"kind": "fase", "key": "recon", "decision": "aprovar"}).encode()
        req = urllib.request.Request(f"{base}/api/run/run-graph/approve",
                                     data=data, method="POST")
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(req, timeout=10)
        assert exc.value.code == 401
        assert not (runs_dir / "run-graph" / hb.DECISION_FILENAME).exists()

        # com o token certo, o POST grava a decisao; o redirect 303 (para
        # /run/<id>) nao leva o token adiante - o GET seguinte tambem exige
        # token (mesma regra de qualquer outra rota) e 401, o que e esperado
        # neste bind nao-loopback-equivalente; o que importa e que a
        # decisao foi persistida.
        req2 = urllib.request.Request(
            f"{base}/api/run/run-graph/approve?token=segredo123",
            data=data, method="POST")
        try:
            urllib.request.urlopen(req2, timeout=10)
        except urllib.error.HTTPError as e:
            assert e.code == 401
        decision = json.loads(
            (runs_dir / "run-graph" / hb.DECISION_FILENAME).read_text())
        assert decision == {"kind": "fase", "key": "recon", "approved": True}
    finally:
        srv.shutdown()
        srv.server_close()
