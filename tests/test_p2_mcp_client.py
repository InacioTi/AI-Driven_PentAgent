"""
Testes da Fase 14 / P2.1 - cliente MCP GENERICO (nao so Burp).

Cobre: carga de config (YAML/JSON), fail-closed sem arquivo, segredo so via env,
namespacing + colisao, risco por trust/safe_capabilities, scope_params fora do
escopo -> BLOCKED, transporte falso (initialize/list/call), saida remota marcada
como NAO CONFIAVEL e nao execucao sem Guard+Scope.
"""
from __future__ import annotations

import json

import pytest

from pentagent.safety.audit import AuditLog
from pentagent.safety.guard import BLOCKED, CAUTION, SAFE, Guard
from pentagent.safety.scope import Scope
from pentagent.tools import mcp_client as M


def _fake_client(tools, result_fn=None):
    def fn(method, params):
        if method == "initialize":
            return {"protocolVersion": "2024-11-05", "serverInfo": {"name": "fake"}}
        if method == "tools/list":
            return {"tools": tools}
        if method == "tools/call":
            name = params.get("name")
            if result_fn:
                return result_fn(name, params.get("arguments") or {})
            return {"content": [{"type": "text", "text": f"ok:{name}"}]}
        raise AssertionError(f"metodo inesperado: {method}")

    return M.MCPClient(M.CallableTransport(fn), name="fake")


def _cfg(**kw):
    base = dict(name="burp", transport="stdio", command=["echo"],
                trust="caution")
    base.update(kw)
    return M.McpServerConfig.from_dict(base)


# --------------------------------------------------------------------------- #
# Carga de configuracao
def test_load_servers_yaml(tmp_path):
    cfg = tmp_path / "mcp.yaml"
    cfg.write_text(
        "version: 1\n"
        "servers:\n"
        "  - name: burp\n"
        "    transport: stdio\n"
        "    command: ['npx', '-y', 'burp-mcp-server']\n"
        "    trust: caution\n"
        "    safe_capabilities: [issues, history]\n"
        "  - name: github\n"
        "    transport: http\n"
        "    url: 'http://127.0.0.1:9000/mcp'\n"
        "    token_env: PENTAGENT_GITHUB_MCP_TOKEN\n"
        "    enabled: false\n", encoding="utf-8")
    servers = M.load_mcp_servers(str(cfg))
    assert [s.name for s in servers] == ["burp", "github"]
    assert servers[0].command == ["npx", "-y", "burp-mcp-server"]
    assert servers[1].transport == "http"
    assert servers[1].token_env == "PENTAGENT_GITHUB_MCP_TOKEN"
    assert servers[1].enabled is False


def test_load_servers_json(tmp_path):
    cfg = tmp_path / "mcp.json"
    cfg.write_text(json.dumps({"servers": [
        {"name": "s1", "transport": "stdio", "command": ["x"]}]}), encoding="utf-8")
    servers = M.load_mcp_servers(str(cfg))
    assert servers[0].name == "s1"


def test_load_missing_file_is_fail_closed(tmp_path):
    assert M.load_mcp_servers(str(tmp_path / "nope.yaml")) == []


def test_literal_secret_rejected():
    with pytest.raises(M.McpConfigError):
        M.McpServerConfig.from_dict(
            {"name": "x", "transport": "http", "url": "http://h/mcp",
             "token": "supersecret"})


def test_token_env_is_allowed():
    c = M.McpServerConfig.from_dict(
        {"name": "x", "transport": "http", "url": "http://h/mcp",
         "token_env": "MY_TOKEN"})
    assert c.token_env == "MY_TOKEN"


def test_stdio_requires_command_and_http_requires_url():
    with pytest.raises(M.McpConfigError):
        M.McpServerConfig.from_dict({"name": "x", "transport": "stdio"})
    with pytest.raises(M.McpConfigError):
        M.McpServerConfig.from_dict({"name": "x", "transport": "http"})


def test_invalid_transport_and_trust_rejected():
    with pytest.raises(M.McpConfigError):
        M.McpServerConfig.from_dict({"name": "x", "transport": "carrier-pigeon"})
    with pytest.raises(M.McpConfigError):
        M.McpServerConfig.from_dict(
            {"name": "x", "transport": "stdio", "command": ["x"], "trust": "paranoid"})


# --------------------------------------------------------------------------- #
# Registro / namespacing / risco
def test_namespacing_and_risk():
    cfg = _cfg(trust="safe", safe_capabilities=["issues"])
    client = _fake_client([{"name": "issues"}, {"name": "send"}])
    bindings = M.register_bindings(cfg, client)
    names = {b.local_name: b.risk for b in bindings}
    assert names["mcp__burp__issues"] == "safe"
    assert names["mcp__burp__send"] == "caution"  # fora de safe_capabilities
    assert all(b.local_name.startswith("mcp__") for b in bindings)


def test_default_trust_is_caution_even_with_caps():
    cfg = _cfg(trust="caution", safe_capabilities=["issues"])
    client = _fake_client([{"name": "issues"}])
    b = M.register_bindings(cfg, client)[0]
    assert b.risk == "caution"


def test_collision_with_native_rejected(monkeypatch):
    cfg = _cfg()
    client = _fake_client([{"name": "nmap_scan"}])
    # finge um TOOL_SPECS com o nome namespaced colidente
    monkeypatch.setitem(M.TOOL_SPECS, "mcp__burp__nmap_scan", object())
    with pytest.raises(M.McpConfigError):
        M.register_bindings(cfg, client)


def test_scope_params_inferred_from_schema():
    cfg = _cfg()
    client = _fake_client([{
        "name": "fetch", "inputSchema": {"properties": {
            "url": {"type": "string"}, "count": {"type": "integer"}}}}])
    b = M.register_bindings(cfg, client)[0]
    assert b.scope_params == ["url"]


# --------------------------------------------------------------------------- #
# Execucao guardada
def _guard(entries):
    scope = Scope(entries)
    return Guard(scope), scope


def test_call_blocked_out_of_scope():
    cfg = _cfg(trust="safe", safe_capabilities=["fetch"])
    client = _fake_client([{
        "name": "fetch", "inputSchema": {"properties": {"url": {"type": "string"}}}}])
    b = M.register_bindings(cfg, client)[0]
    guard, scope = _guard(["app.local"])
    res = M.call_tool(b, {"url": "https://evil.example/x"}, client, guard, scope)
    assert res.ok is False and res.verdict == BLOCKED
    assert "fora do escopo" in res.error


def test_call_caution_requires_approval():
    cfg = _cfg(trust="caution")
    client = _fake_client([{"name": "send"}])
    b = M.register_bindings(cfg, client)[0]
    guard, scope = _guard(["app.local"])
    # sem aprovacao -> nao executa
    denied = M.call_tool(b, {}, client, guard, scope)
    assert denied.ok is False and denied.verdict == CAUTION
    # com aprovacao explicita -> executa
    ok = M.call_tool(b, {}, client, guard, scope, approve=lambda c, d: True)
    assert ok.ok is True and ok.approved is True


def test_safe_tool_executes_and_output_is_untrusted():
    cfg = _cfg(trust="safe", safe_capabilities=["issues"])
    client = _fake_client([{"name": "issues"}])
    b = M.register_bindings(cfg, client)[0]
    guard, scope = _guard(["app.local"])
    res = M.call_tool(b, {}, client, guard, scope)
    assert res.ok is True and res.verdict == SAFE
    from pentagent.safety.untrusted import is_wrapped
    assert is_wrapped(res.output)


def test_call_writes_audit(tmp_path):
    cfg = _cfg(trust="safe", safe_capabilities=["issues"])
    client = _fake_client([{"name": "issues"}])
    b = M.register_bindings(cfg, client)[0]
    guard, scope = _guard(["app.local"])
    audit = AuditLog(tmp_path)
    M.call_tool(b, {}, client, guard, scope, audit=audit)
    events = [e["event"] for e in audit.read_all()]
    assert "mcp_tool_call" in events


def test_register_all_fail_closed_per_server(tmp_path):
    audit = AuditLog(tmp_path)
    good = _cfg(name="good", trust="safe", safe_capabilities=["issues"])
    bad = _cfg(name="bad", trust="caution")
    transport_good = M.CallableTransport(lambda m, p: (
        {"tools": [{"name": "issues"}]} if m == "tools/list"
        else {"protocolVersion": "x"}))

    def boom(method, params):
        raise RuntimeError("servidor caiu")

    transports = {"good": transport_good, "bad": M.CallableTransport(boom)}
    bindings = M.register_all([good, bad], transports=transports, audit=audit)
    assert [b.local_name for b in bindings] == ["mcp__good__issues"]
    events = [e["event"] for e in audit.read_all()]
    assert "mcp_server_connected" in events
    assert "mcp_server_error" in events


def test_http_transport_uses_token_env(monkeypatch):
    monkeypatch.setenv("MY_MCP_TOKEN", "s3cr3t")
    cfg = _cfg(name="h", transport="http", url="http://127.0.0.1:9/mcp",
               token_env="MY_MCP_TOKEN", command=[])
    t = M._make_transport(cfg)
    assert isinstance(t, M.HttpTransport)
    assert t.token == "s3cr3t"
