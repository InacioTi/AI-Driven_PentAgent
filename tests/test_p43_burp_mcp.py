"""
Testes da Fase 14 / P4.3 - cliente MCP do Burp Suite (registry wiring + guard).

Problema tratado: o Burp Suite e o "cockpit" do pentester humano, mas o agente
nao enxergava o que ele ja observou (historico do Proxy, issues do Scanner).
Este modulo (`pentagent.tools.burp_mcp`) fala JSON-RPC 2.0 por stdio com um
servidor MCP do Burp, sem dependencia externa.

Guardrails verificados aqui:
  * CARREGADO SOB DEMANDA: sem PENTAGENT_BURP_MCP_CMD nada roda (fail-closed);
  * acoes de LEITURA (issues/history/tools) sao SAFE; acoes que ENVIAM trafego
    (request/repeater/scan/collaborator) sao CAUTION no Guard (aprovacao humana);
  * a saida do Burp e DADO NAO CONFIAVEL (P1.4): issues viram LEADS candidatos,
    NUNCA confirmados - a promocao exige evidencia independente (P2.3);
  * a resolucao de nome de tool e por aliases e auditavel (falha em claro);
  * o cliente nunca derruba o loop do agente (erros viram texto "[erro]").
"""
from __future__ import annotations

import json

import pytest

from pentagent.knowledge import TargetGraph
from pentagent.memory import RunState
from pentagent.safety.guard import CAUTION, SAFE, Guard
from pentagent.tools import burp_mcp as B
from pentagent.tools import spec as SPEC

ISSUES = json.dumps([
    {"name": "SQL injection", "severity": "High", "host": "app.local",
     "path": "/login", "detail": "parametro id"},
    {"name": "Cookie sem flag", "severity": "Low", "url": "http://app.local/x",
     "confidence": "Tentative"},
])


def _server(names):
    """Transporte falso que responde initialize/tools/list/tools/call."""

    def fn(method, params):
        if method == "initialize":
            return {"protocolVersion": B.PROTOCOL_VERSION,
                    "serverInfo": {"name": "fake-burp"}}
        if method == "tools/list":
            return {"tools": [{"name": n} for n in names]}
        if method == "tools/call":
            name = params.get("name")
            if name == "get_scanner_issues":
                return {"content": [{"type": "text", "text": ISSUES}]}
            return {"content": [{"type": "text", "text": f"ok:{name}"}]}
        raise AssertionError(f"metodo inesperado: {method}")

    return B.BurpMCP(client=B.MCPClient(B.CallableTransport(fn)))


ALL_TOOLS = ["get_scanner_issues", "get_proxy_http_history",
             "send_http1_request", "send_to_repeater",
             "generate_collaborator_payload", "start_active_scan"]


class _Scope:
    def check_command(self, cmd):
        return (True, "")


# --------------------------------------------------------------------------- #
# Configuracao / carga sob demanda
def test_disponivel_so_com_env(monkeypatch):
    monkeypatch.delenv(B.ENV_CMD, raising=False)
    assert B.available() is False
    monkeypatch.setenv(B.ENV_CMD, "npx -y burp-mcp-server")
    assert B.available() is True


def test_connect_sem_env_falha_claro(monkeypatch):
    monkeypatch.delenv(B.ENV_CMD, raising=False)
    with pytest.raises(B.BurpMCPError):
        B.connect()


def test_connect_com_transporte_injetado():
    bridge = B.connect(transport=B.CallableTransport(lambda m, p: {}))
    assert isinstance(bridge, B.BurpMCP)


def test_cli_sem_env_devolve_erro(monkeypatch):
    monkeypatch.delenv(B.ENV_CMD, raising=False)
    out = B.burp_mcp_cli("action=issues")
    assert out.startswith("[erro]")
    assert B.ENV_CMD in out


# --------------------------------------------------------------------------- #
# Protocolo / resolucao
def test_initialize_e_cacheado():
    calls = {"n": 0}

    def fac(method, params):
        calls["n"] += 1
        return {}
    client = B.MCPClient(B.CallableTransport(fac))
    client.initialize()
    assert calls["n"] == 1
    client.initialize()
    assert calls["n"] == 1  # cacheado: nao re-chama o transporte


def test_erro_jsonrpc_vira_excecao():
    def boom(method, params):
        raise RuntimeError("servidor caiu")
    client = B.MCPClient(B.CallableTransport(boom))
    with pytest.raises(B.BurpMCPError):
        client.list_tools()


def test_resolve_por_alias_exato_e_substring():
    bridge = _server(ALL_TOOLS)
    assert bridge.resolve("scanner_issues") == "get_scanner_issues"
    assert bridge.resolve("http_request") == "send_http1_request"
    assert bridge.resolve("active_scan") == "start_active_scan"
    # variante de nome: casa por substring do primeiro radical
    variante = _server(["get_scanner_issues_v2"])
    assert variante.resolve("scanner_issues") == "get_scanner_issues_v2"


def test_resolve_sem_tool_devolve_vazio():
    assert _server(["irrelevante"]).resolve("collaborator") == ""


def test_text_of_extrai_content_e_erro():
    assert B._text_of({"content": [{"type": "text", "text": "a"},
                                   {"type": "text", "text": "b"}]}) == "a\nb"
    assert "[erro da tool]" in B._text_of(
        {"isError": True, "content": [{"type": "text", "text": "x"}]})


# --------------------------------------------------------------------------- #
# parse_issues / leads
def test_parse_issues_json_array_e_severidade():
    issues = B.parse_issues(ISSUES)
    assert len(issues) == 2
    assert issues[0]["severity"] == "High"
    assert issues[1]["severity"] == "Low"
    assert issues[0]["source"] == "burp-scanner"


def test_parse_issues_host_a_partir_de_url():
    issues = B.parse_issues('[{"name": "X", "url": "http://host.local/p"}]')
    assert issues[0]["host"] == "host.local"


def test_parse_issues_aceita_prefixo_e_dict_wrapper():
    pref = B.parse_issues("log humano\n" + '{"issues": [{"name": "A"}]}')
    assert pref and pref[0]["name"] == "A"
    single = B.parse_issues('{"name": "B", "severity": "Medium"}')
    assert single[0]["severity"] == "Medium"


def test_parse_issues_invalido_nao_inventa():
    assert B.parse_issues("") == []
    assert B.parse_issues("sem json aqui") == []
    assert B.parse_issues("{quebrado") == []


def test_leads_sao_candidatos_nunca_confirmados():
    leads = B.leads_as_findings(B.parse_issues(ISSUES))
    assert len(leads) == 2
    for f in leads:
        assert f.status == "candidato"
        assert "P2.3" in f.verification
        assert f.id.startswith("BURP-")
    assert leads[0].severity == "High"  # severidade do Burp preservada como rotulo
    assert leads[0].category == "sql-injection"


def test_ingest_issues_adiciona_e_e_idempotente():
    state = RunState(run_id="r", created="c", targets=["x"], scope=["x"],
                     provider="mock", model="mock")
    state.graph = TargetGraph()
    first = B.ingest_issues(state, B.parse_issues(ISSUES))
    assert first["findings"] == 2
    assert first["graph_vulns"] == 2
    second = B.ingest_issues(state, B.parse_issues(ISSUES))
    assert second["findings"] == 0 and second["graph_vulns"] == 0
    assert len(state.findings) == 2


# --------------------------------------------------------------------------- #
# CLI nativo (dispatch) - com transporte injetado
def test_cli_action_tools_lista(monkeypatch):
    monkeypatch.setattr(B, "connect", lambda *a, **k: _server(ALL_TOOLS))
    out = B.burp_mcp_cli("action=tools")
    assert "get_scanner_issues" in out
    parsed = json.loads([ln for ln in out.splitlines()
                         if ln.startswith("json:")][0][5:])
    assert parsed["tools"] == ALL_TOOLS


def test_cli_action_issues_estrutura(monkeypatch):
    monkeypatch.setattr(B, "connect", lambda *a, **k: _server(ALL_TOOLS))
    out = B.burp_mcp_cli("action=issues")
    assert "[burp] action=issues capability=scanner_issues" in out
    parsed = B.parse_burp_mcp(out)
    assert parsed["ok"] is True
    assert parsed["action"] == "issues"
    assert len(parsed["issues"]) == 2


def test_cli_action_desconhecida(monkeypatch):
    monkeypatch.setattr(B, "connect", lambda *a, **k: _server(ALL_TOOLS))
    out = B.burp_mcp_cli("action=explodir-tudo")
    assert "acao desconhecida" in out


def test_cli_request_exige_target_e_content(monkeypatch):
    monkeypatch.setattr(B, "connect", lambda *a, **k: _server(ALL_TOOLS))
    out = B.burp_mcp_cli("action=request")
    assert "'request' exige target" in out


def test_cli_request_envia_com_parametros(monkeypatch):
    monkeypatch.setattr(B, "connect", lambda *a, **k: _server(ALL_TOOLS))
    out = B.burp_mcp_cli("action=request target=app.local port=80 "
                         "content=\"GET / HTTP/1.1\"")
    assert "action=request" in out
    parsed = B.parse_burp_mcp(out)
    assert parsed["capability"] == "http_request"


def test_cli_scan_resolve_active_scan(monkeypatch):
    monkeypatch.setattr(B, "connect", lambda *a, **k: _server(ALL_TOOLS))
    out = B.burp_mcp_cli("action=scan target=app.local")
    parsed = B.parse_burp_mcp(out)
    assert parsed["capability"] == "active_scan"


def test_parse_burp_mcp_sem_json():
    assert B.parse_burp_mcp("nada util")["ok"] is False


# --------------------------------------------------------------------------- #
# Guard: leitura SAFE, envio CAUTION
def test_guard_burp_leitura_e_safe():
    g = Guard(_Scope())
    assert g.evaluate("burp_mcp action=issues").verdict == SAFE
    assert g.evaluate("burp_mcp action=history regex=admin").verdict == SAFE
    assert g.evaluate("burp_mcp action=tools").verdict == SAFE


def test_guard_burp_envio_e_caution():
    g = Guard(_Scope())
    for cmd in ("burp_mcp action=request target=x content=GET",
                "burp_mcp action=repeater",
                "burp_mcp action=scan target=x",
                "burp_mcp action=collaborator"):
        assert g.evaluate(cmd).verdict == CAUTION, cmd


# --------------------------------------------------------------------------- #
# Registry wiring
def test_burp_mcp_esta_no_native_tools():
    from pentagent.tools.base import NATIVE_TOOLS
    assert "burp_mcp" in NATIVE_TOOLS


def test_spec_burp_mcp_e_caution_com_parser():
    sp = SPEC.TOOL_SPECS["burp_mcp"]
    assert sp.risk == "caution"
    assert sp.parse is not None
    assert "issues" in sp.params[0].choices


def test_builder_burp_mcp_canonico_e_escapa_conteudo():
    cmd = SPEC.build_command("burp_mcp", {"action": "request", "target": "h",
                                          "port": 80, "https": False,
                                          "content": "GET / HTTP/1.1\nHost: h"})
    assert cmd.startswith("burp_mcp action=request")
    assert "target=h" in cmd and "port=80" in cmd
    assert "https=" not in cmd      # False nao vira flag
    assert "\\n" in cmd             # quebra de linha escapada (nao quebra KV)
