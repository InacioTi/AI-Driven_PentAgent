"""
Fase 7 - Servidor MCP (expor o agente a clientes MCP).

Cobre o criterio de aceite da Fase 7 do ROADMAP:

  - handshake JSON-RPC 2.0 (``initialize``) e ``tools/list``;
  - ``tools/call`` para ``start_run`` (provider mock, ``wait=true``),
    ``get_report``, ``list_findings``, ``kill_run`` e ``list_runs``;
  - erros de tool viram ``isError=true`` (nunca derrubam o servidor) e metodos
    desconhecidos viram erro de protocolo (-32601);
  - transportes **stdio** (linha-a-linha) e **HTTP** (POST /mcp + /healthz),
    com autenticacao opcional por token.

Estrategia:
  - o transporte stdio e exercitado com ``io.StringIO`` (sem subprocess);
  - o transporte HTTP sobe em porta efemera (127.0.0.1) em thread;
  - o E2E usa o lab local (porta efemera) com ``provider=mock`` para nao
    depender de rede/modelo e ``runs_dir`` isolado em ``tmp_path``.

Tudo loopback e sem dependencias externas.
"""
from __future__ import annotations

import importlib.util
import io
import json
import threading
from pathlib import Path

import httpx
import pytest

from pentagent.mcp_server import McpServer, build_http_handler, serve_stdio

PROJECT_ROOT = Path(__file__).resolve().parent.parent


# --------------------------------------------------------------------------- #
# Fixtures / helpers
@pytest.fixture()
def lab_url(tmp_path):
    """Lab vulneravel em thread (porta efemera, somente 127.0.0.1)."""
    spec = importlib.util.spec_from_file_location(
        "labapp_mcp", PROJECT_ROOT / "lab" / "app.py")
    assert spec and spec.loader
    labapp = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(labapp)

    labapp.seed_files()
    labapp.init_db()
    srv = labapp.ThreadingHTTPServer(("127.0.0.1", 0), labapp.LabHandler)
    srv.daemon_threads = True
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever,
                          kwargs={"poll_interval": 0.05}, daemon=True)
    th.start()
    yield f"http://127.0.0.1:{port}"
    srv.shutdown()
    srv.server_close()


def _rpc(server, method, params=None, rid=1):
    """Executa um request via transporte stdio e devolve o objeto de resposta."""
    req = {"jsonrpc": "2.0", "id": rid, "method": method}
    if params is not None:
        req["params"] = params
    buf = io.StringIO()
    serve_stdio(server, stdin=io.StringIO(json.dumps(req) + "\n"), stdout=buf)
    out = buf.getvalue().strip()
    assert out, "servidor nao respondeu ao request"
    return json.loads(out)


def _call(server, name, arguments=None, rid=1):
    return _rpc(server, "tools/call",
                {"name": name, "arguments": arguments or {}}, rid=rid)


# --------------------------------------------------------------------------- #
# 1) Handshake e descoberta de tools
def test_initialize_handshake(tmp_path):
    server = McpServer(runs_dir=tmp_path)
    resp = _rpc(server, "initialize", {"protocolVersion": "2024-11-05"})
    assert "result" in resp
    res = resp["result"]
    assert res["serverInfo"]["name"] == "pentagent"
    assert res["capabilities"]["tools"]["listChanged"] is False
    assert "protocolVersion" in res


def test_notification_sem_resposta(tmp_path):
    server = McpServer(runs_dir=tmp_path)
    buf = io.StringIO()
    line = json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"})
    serve_stdio(server, stdin=io.StringIO(line + "\n"), stdout=buf)
    assert buf.getvalue().strip() == ""


def test_tools_list_expoe_tools_esperadas(tmp_path):
    server = McpServer(runs_dir=tmp_path)
    resp = _rpc(server, "tools/list")
    names = {t["name"] for t in resp["result"]["tools"]}
    assert {"start_run", "get_report", "list_findings", "kill_run",
            "list_runs"} <= names
    for t in resp["result"]["tools"]:
        assert "inputSchema" in t and t["description"]


def test_metodo_desconhecido_e_erro_protocolo(tmp_path):
    server = McpServer(runs_dir=tmp_path)
    resp = _rpc(server, "metodo/inexistente")
    assert resp["error"]["code"] == -32601


def test_parse_error_em_linha_invalida(tmp_path):
    server = McpServer(runs_dir=tmp_path)
    buf = io.StringIO()
    serve_stdio(server, stdin=io.StringIO("{nao eh json}\n"), stdout=buf)
    resp = json.loads(buf.getvalue().strip())
    assert resp["error"]["code"] == -32700


# --------------------------------------------------------------------------- #
# 2) tools/call - erros de tool viram isError (nao erro de protocolo)
def test_start_run_sem_target_e_is_error(tmp_path):
    server = McpServer(runs_dir=tmp_path)
    resp = _call(server, "start_run", {})
    assert "result" in resp
    assert resp["result"]["isError"] is True
    assert "[erro]" in resp["result"]["content"][0]["text"]


def test_tool_desconhecida_no_call(tmp_path):
    server = McpServer(runs_dir=tmp_path)
    resp = _call(server, "nao_existe", {})
    # tool desconhecida no tools/call = erro de protocolo (-32602)
    assert resp["error"]["code"] == -32602


def test_get_report_run_inexistente_e_is_error(tmp_path):
    server = McpServer(runs_dir=tmp_path)
    resp = _call(server, "get_report", {"run_id": "nao-existe"})
    assert resp["result"]["isError"] is True


def test_kill_run_sem_run_id_e_is_error(tmp_path):
    server = McpServer(runs_dir=tmp_path)
    resp = _call(server, "kill_run", {})
    assert resp["result"]["isError"] is True


def test_list_findings_sem_runs_e_is_error(tmp_path):
    server = McpServer(runs_dir=tmp_path)
    resp = _call(server, "list_findings", {})
    assert resp["result"]["isError"] is True


# --------------------------------------------------------------------------- #
# 3) E2E: start_run (mock, wait) -> get_report / list_findings / kill_run
def test_start_run_mock_e2e(lab_url, tmp_path):
    server = McpServer(runs_dir=tmp_path)
    resp = _call(server, "start_run", {
        "target": lab_url, "provider": "mock", "mode": "auto",
        "max_steps": 8, "run_id": "mcp-e2e", "wait": True,
    }, rid=10)
    assert resp["result"]["isError"] is False
    text = resp["result"]["content"][0]["text"]
    assert "run concluido: mcp-e2e" in text
    assert (tmp_path / "mcp-e2e" / "state.json").exists()

    # list_runs enxerga o run
    runs = json.loads(_call(server, "list_runs", {}, rid=11)["result"]
                      ["content"][0]["text"])
    assert any(r["run_id"] == "mcp-e2e" for r in runs["runs"])

    # get_report devolve Markdown
    rep = _call(server, "get_report", {"run_id": "mcp-e2e"}, rid=12)
    assert rep["result"]["isError"] is False
    md = rep["result"]["content"][0]["text"]
    assert "mcp-e2e" in md

    # list_findings devolve JSON estruturado
    lf = _call(server, "list_findings", {"run_id": "mcp-e2e"}, rid=13)
    payload = json.loads(lf["result"]["content"][0]["text"])
    assert payload["run_id"] == "mcp-e2e"
    assert payload["count"] >= 1
    assert all("title" in f and "severity" in f for f in payload["findings"])


def test_list_findings_filtro_severidade(lab_url, tmp_path):
    server = McpServer(runs_dir=tmp_path)
    _call(server, "start_run", {
        "target": lab_url, "provider": "mock", "mode": "auto",
        "max_steps": 8, "run_id": "mcp-filter", "wait": True,
    }, rid=20)
    lf = _call(server, "list_findings",
               {"run_id": "mcp-filter", "severity": "Critical"}, rid=21)
    payload = json.loads(lf["result"]["content"][0]["text"])
    assert payload["count"] == 0  # o mock so gera Info


def test_kill_run_escreve_flag(lab_url, tmp_path):
    server = McpServer(runs_dir=tmp_path)
    _call(server, "start_run", {
        "target": lab_url, "provider": "mock", "mode": "auto",
        "max_steps": 8, "run_id": "mcp-kill", "wait": True,
    }, rid=30)
    resp = _call(server, "kill_run", {"run_id": "mcp-kill"}, rid=31)
    assert resp["result"]["isError"] is False
    assert (tmp_path / "mcp-kill" / "kill.flag").exists()


# --------------------------------------------------------------------------- #
# 4) provider=mock usa MockClient (nao toca a rede/modelo)
def test_provider_mock_nao_usa_llmclient(monkeypatch, lab_url, tmp_path):
    calls = {"n": 0}

    def _boom(*_a, **_k):
        calls["n"] += 1
        raise AssertionError("LLMClient nao deveria ser usado no provider=mock")

    monkeypatch.setattr("pentagent.llm.LLMClient.chat", _boom)
    server = McpServer(runs_dir=tmp_path)
    resp = _call(server, "start_run", {
        "target": lab_url, "provider": "mock", "mode": "auto",
        "max_steps": 8, "run_id": "mcp-offline", "wait": True,
    }, rid=40)
    assert resp["result"]["isError"] is False
    assert calls["n"] == 0


# --------------------------------------------------------------------------- #
# 5) Transporte HTTP
@pytest.fixture()
def http_server(tmp_path):
    def _start(token=None):
        server = McpServer(runs_dir=tmp_path)
        handler = build_http_handler(server, token)
        from http.server import ThreadingHTTPServer
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        httpd.daemon_threads = True
        port = httpd.server_address[1]
        th = threading.Thread(target=httpd.serve_forever,
                              kwargs={"poll_interval": 0.05}, daemon=True)
        th.start()
        return httpd, server, f"http://127.0.0.1:{port}"
    started = []
    yield _start, started
    for httpd, _ in started:
        httpd.shutdown()
        httpd.server_close()


def test_http_healthz(http_server):
    start, started = http_server
    httpd, _server, base = start()
    started.append((httpd, None))
    r = httpx.get(f"{base}/healthz", timeout=5)
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert "start_run" in body["tools"]


def test_http_tools_list_e_call(http_server):
    start, started = http_server
    httpd, _server, base = start()
    started.append((httpd, None))
    r = httpx.post(f"{base}/mcp", timeout=5, json={
        "jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert r.status_code == 200
    assert {t["name"] for t in r.json()["result"]["tools"]} >= {"start_run"}

    r2 = httpx.post(f"{base}/mcp", timeout=5, json={
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": "start_run", "arguments": {}}})
    assert r2.json()["result"]["isError"] is True


def test_http_autenticacao_por_token(http_server):
    start, started = http_server
    httpd, _server, base = start(token="segredo")
    started.append((httpd, None))
    # sem token -> 401
    r = httpx.post(f"{base}/mcp", timeout=5, json={
        "jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert r.status_code == 401
    # token errado -> 401
    r2 = httpx.post(f"{base}/mcp", timeout=5, headers={
        "Authorization": "Bearer errado"}, json={
        "jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert r2.status_code == 401
    # token correto -> 200
    r3 = httpx.post(f"{base}/mcp", timeout=5, headers={
        "Authorization": "Bearer segredo"}, json={
        "jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert r3.status_code == 200


def test_http_notificacao_retorna_202(http_server):
    start, started = http_server
    httpd, _server, base = start()
    started.append((httpd, None))
    r = httpx.post(f"{base}/mcp", timeout=5, json={
        "jsonrpc": "2.0", "method": "notifications/initialized"})
    assert r.status_code == 202


# --------------------------------------------------------------------------- #
# 6) CLI: subcomando mcp registrado
def test_cli_registra_subcomando_mcp():
    from pentagent.cli import build_parser
    args = build_parser().parse_args(["mcp", "--transport", "http",
                                      "--port", "9001", "--host", "127.0.0.1"])
    assert args.cmd == "mcp"
    assert args.transport == "http"
    assert args.port == 9001
    assert args.no_auth is False  # Fase 23-E/F: default e com autenticacao


def test_cli_registra_flag_no_auth():
    from pentagent.cli import build_parser
    args = build_parser().parse_args(["mcp", "--transport", "http",
                                      "--no-auth"])
    assert args.no_auth is True


def test_cli_mcp_bind_nao_loopback_sem_token_falha_com_mensagem(capsys):
    """Fase 23-E/F: `pentagent mcp` tambem recusa bind exposto sem token -
    a politica fail-closed vive em `serve_http`, e o CLI so repassa o erro
    (sem engolir/ignorar)."""
    from pentagent.cli import build_parser, cmd_mcp
    args = build_parser().parse_args(["mcp", "--transport", "http",
                                      "--host", "0.0.0.0", "--port", "0"])
    rc = cmd_mcp(args)
    assert rc == 2
    out = capsys.readouterr().out
    assert "erro de configuracao" in out.lower()
