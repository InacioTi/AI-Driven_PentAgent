"""
Fase 23-E/F - autenticacao PADRAO no servidor MCP HTTP.

Resposta direta ao FBI FLASH-20261113-001 sobre o ARTEX (>1600 consoles
expostos sem autenticacao): ao contrario do viewer (so leitura), o
servidor MCP executa acoes reais (``start_run``/``kill_run``), entao a
autenticacao vira o PADRAO em ``build_server``/``serve_http`` - nunca
opt-in, e nunca contornavel num bind nao-loopback.

``build_http_handler`` (mecanismo sem politica, usado por
tests/test_mcp_server.py) nao muda - estes testes cobrem a POLITICA na
camada de cima.
"""
from __future__ import annotations

import threading

import httpx
import pytest

from pentagent.mcp_server import McpServer, McpServerError, build_server


@pytest.fixture()
def server(tmp_path):
    return McpServer(runs_dir=tmp_path)


def _run(httpd):
    th = threading.Thread(target=httpd.serve_forever,
                          kwargs={"poll_interval": 0.05}, daemon=True)
    th.start()
    return th


def test_sem_token_gera_um_automaticamente(server):
    """Autenticacao e o padrao: sem --token/env, um token e GERADO - o
    servidor nunca sobe aberto silenciosamente."""
    httpd, token, auto = build_server(server, host="127.0.0.1", port=0)
    try:
        assert auto is True
        assert token and len(token) >= 32  # secrets.token_hex(24) -> 48 chars
        _run(httpd)
        port = httpd.server_address[1]
        base = f"http://127.0.0.1:{port}"
        r = httpx.post(f"{base}/mcp", timeout=5,
                       json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert r.status_code == 401  # sem o token gerado, nega
        r2 = httpx.post(f"{base}/mcp", timeout=5,
                        headers={"Authorization": f"Bearer {token}"},
                        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert r2.status_code == 200
    finally:
        httpd.server_close()


def test_token_explicito_e_respeitado_sem_gerar_outro(server):
    httpd, token, auto = build_server(server, host="127.0.0.1", port=0,
                                      token="meu-token")
    try:
        assert auto is False
        assert token == "meu-token"
    finally:
        httpd.server_close()


def test_no_auth_explicito_desliga_em_loopback(server):
    httpd, token, auto = build_server(server, host="127.0.0.1", port=0,
                                      no_auth=True)
    try:
        assert token == "" and auto is False
        _run(httpd)
        port = httpd.server_address[1]
        r = httpx.post(f"http://127.0.0.1:{port}/mcp", timeout=5,
                       json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert r.status_code == 200  # sem auth, como pedido explicitamente
    finally:
        httpd.server_close()


def test_bind_nao_loopback_sem_token_e_recusado(server):
    """Fail-closed: nunca sobe exposto a rede sem um token EXPLICITO -
    nem com auto-geracao, nem com --no-auth."""
    with pytest.raises(McpServerError):
        build_server(server, host="0.0.0.0", port=0)


def test_bind_nao_loopback_com_no_auth_ainda_e_recusado(server):
    with pytest.raises(McpServerError):
        build_server(server, host="0.0.0.0", port=0, no_auth=True)


def test_bind_nao_loopback_com_token_explicito_e_aceito(server):
    httpd, token, auto = build_server(server, host="0.0.0.0", port=0,
                                      token="segredo-explicito")
    try:
        assert token == "segredo-explicito" and auto is False
    finally:
        httpd.server_close()


def test_no_auth_e_token_sao_mutuamente_exclusivos(server):
    with pytest.raises(McpServerError):
        build_server(server, host="127.0.0.1", port=0, token="x", no_auth=True)


def test_cada_chamada_a_build_server_gera_token_diferente(server, tmp_path):
    """Tokens gerados nao sao previsiveis/reaproveitados entre subidas."""
    server2 = McpServer(runs_dir=tmp_path)
    httpd1, token1, _ = build_server(server, host="127.0.0.1", port=0)
    httpd2, token2, _ = build_server(server2, host="127.0.0.1", port=0)
    try:
        assert token1 != token2
    finally:
        httpd1.server_close()
        httpd2.server_close()
