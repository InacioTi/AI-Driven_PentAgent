"""
pentagent.tools.mcp_client - Cliente MCP GENERICO (Fase 14 / P2.1).

Generaliza o cliente especifico do Burp (``pentagent/tools/burp_mcp.py``) para
consumir QUALQUER servidor MCP (stdio ou http), expondo cada tool remota como um
binding namespaced ``mcp__<server>__<remote>``.

Principio central preservado: a IA NUNCA e a autoridade final. Uma tool MCP NAO
tem caminho privilegiado - ela passa pelo MESMO `Guard` (risco) e MESMO `Scope`
(allowlist/denylist) que qualquer ferramenta local:

  * o risco e decidido por ``trust`` + ``safe_capabilities`` (default CAUTION),
    nunca por heuristica de LLM;
  * cada binding declara ``scope_params`` (nomes de parametros que carregam alvo);
    antes de executar, os valores desses parametros sao validados com
    ``Scope.contains_url``/``contains_host`` - fail-closed: um alvo que nao pode
    ser escopado vira BLOCKED;
  * a saida remota e DADO NAO CONFIAVEL (P1.4): entra em ``wrap_untrusted`` antes
    de ir a qualquer prompt, e o modulo NUNCA marca achado como ``confirmado``.

Fail-closed por design: sem arquivo de configuracao, NENHUMA tool MCP e
registrada; um servidor mal configurado nao derruba o run (gera evento
``mcp_server_error`` e segue).

Tokens NUNCA vao no arquivo de configuracao: so o NOME da variavel de ambiente
(``token_env``). A carga rejeita qualquer campo que pareca um segredo literal.
"""
from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from pentagent.tools.burp_mcp import (  # noqa: F401 - CallableTransport re-exported
    CallableTransport, MCPClient, StdioTransport, _text_of,
)
from pentagent.tools.spec import TOOL_SPECS

NAMESPACE = "mcp__"
ENV_CONFIG = "PENTAGENT_MCP_CONFIG"
DEFAULT_CONFIG = "config/mcp_servers.yaml"
TRUST_LEVELS = ("safe", "caution")
TRANSPORTS = ("stdio", "http")

# Campos que NUNCA podem aparecer com valor no arquivo (so o NOME da env).
_SECRET_KEYS = ("token", "secret", "apikey", "api_key", "password", "passwd",
                "authorization_value", "bearer", "credential")


class McpConfigError(RuntimeError):
    """Configuracao de MCP invalida (fail-closed)."""


@dataclass
class McpServerConfig:
    name: str
    transport: str = "stdio"
    command: List[str] = field(default_factory=list)
    url: str = ""
    auth_header: str = ""
    token_env: str = ""
    timeout_s: float = 30.0
    trust: str = "caution"
    safe_capabilities: List[str] = field(default_factory=list)
    enabled: bool = True
    env_allow: List[str] = field(default_factory=lambda: ["PATH"])

    @staticmethod
    def from_dict(raw: dict) -> "McpServerConfig":
        if not isinstance(raw, dict):
            raise McpConfigError("entrada de servidor MCP deve ser um objeto")
        name = str(raw.get("name") or "").strip()
        if not name:
            raise McpConfigError("servidor MCP sem 'name'")
        # segredo literal no arquivo -> recusa (so token_env e aceito)
        for k in raw:
            if str(k).strip().lower().replace("-", "_") in _SECRET_KEYS:
                val = raw.get(k)
                if val not in (None, "", {}):
                    raise McpConfigError(
                        f"servidor '{name}': campo '{k}' guarda segredo literal; "
                        "use 'token_env' com o NOME da variavel de ambiente")
        transport = str(raw.get("transport") or "stdio").strip().lower()
        if transport not in TRANSPORTS:
            raise McpConfigError(
                f"servidor '{name}': transport '{transport}' invalido "
                f"(aceitos: {', '.join(TRANSPORTS)})")
        trust = str(raw.get("trust") or "caution").strip().lower()
        if trust not in TRUST_LEVELS:
            raise McpConfigError(
                f"servidor '{name}': trust '{trust}' invalido "
                f"(aceitos: {', '.join(TRUST_LEVELS)})")
        command = raw.get("command") or []
        if isinstance(command, str):
            command = command.split()
        command = [str(c) for c in command]
        if transport == "stdio" and not command:
            raise McpConfigError(f"servidor '{name}': transporte stdio exige 'command'")
        url = str(raw.get("url") or "").strip()
        if transport == "http" and not url:
            raise McpConfigError(f"servidor '{name}': transporte http exige 'url'")
        safe_caps = raw.get("safe_capabilities") or []
        if isinstance(safe_caps, str):
            safe_caps = [s.strip() for s in safe_caps.split(",") if s.strip()]
        env_allow = raw.get("env_allow") or ["PATH"]
        if isinstance(env_allow, str):
            env_allow = [s.strip() for s in env_allow.split(",") if s.strip()]
        try:
            timeout = float(raw.get("timeout_s", 30) or 30)
        except (TypeError, ValueError):
            raise McpConfigError(f"servidor '{name}': timeout_s invalido")
        return McpServerConfig(
            name=name, transport=transport, command=command, url=url,
            auth_header=str(raw.get("auth_header") or "").strip(),
            token_env=str(raw.get("token_env") or "").strip(),
            timeout_s=timeout, trust=trust,
            safe_capabilities=[str(s) for s in safe_caps],
            enabled=bool(raw.get("enabled", True)),
            env_allow=[str(s) for s in env_allow],
        )


@dataclass
class McpToolBinding:
    server: str
    remote_name: str
    local_name: str
    risk: str
    input_schema: dict = field(default_factory=dict)
    scope_params: List[str] = field(default_factory=list)
    description: str = ""

    def to_dict(self) -> dict:
        return {
            "server": self.server, "remote_name": self.remote_name,
            "local_name": self.local_name, "risk": self.risk,
            "scope_params": list(self.scope_params),
            "description": self.description,
        }


@dataclass
class McpCallResult:
    """Resultado auditavel de uma chamada MCP (sempre passou por Guard+Scope)."""
    ok: bool
    server: str
    tool: str
    verdict: str = ""
    approved: bool = False
    output: str = ""
    error: str = ""
    duration_s: float = 0.0

    def to_dict(self) -> dict:
        return {
            "ok": self.ok, "server": self.server, "tool": self.tool,
            "verdict": self.verdict, "approved": self.approved,
            "output": self.output, "error": self.error,
            "duration_s": round(self.duration_s, 3),
        }


# --------------------------------------------------------------------------- #
# Carga de configuracao
def default_config_path() -> str:
    return os.getenv(ENV_CONFIG, "") or DEFAULT_CONFIG


def _load_raw(path: Path) -> Any:
    raw = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".json":
        return json.loads(raw)
    try:
        import yaml  # type: ignore
    except ImportError:
        return json.loads(raw)
    return yaml.safe_load(raw)


def load_mcp_servers(path: Optional[str] = None) -> List[McpServerConfig]:
    """Le a lista de servidores MCP. Fail-closed: sem arquivo -> lista vazia."""
    p = Path(path) if path else Path(default_config_path())
    if not p.exists():
        return []
    data = _load_raw(p)
    if not isinstance(data, dict):
        raise McpConfigError(f"config MCP invalido (esperado objeto): {p}")
    servers = data.get("servers") or []
    if not isinstance(servers, list):
        raise McpConfigError("config MCP: 'servers' deve ser uma lista")
    return [McpServerConfig.from_dict(s) for s in servers]


# --------------------------------------------------------------------------- #
# Transportes
class HttpTransport:
    """Transporte JSON-RPC 2.0 por HTTP (POST de um unico endpoint)."""

    def __init__(self, url: str, header: str = "", token: str = "",
                 timeout: float = 30.0):
        self.url = url
        self.header = header or "Authorization"
        self.token = token
        self.timeout = timeout

    def start(self) -> None:
        return

    def close(self) -> None:
        return

    def request(self, payload: dict) -> dict:
        import httpx

        headers = {"Content-Type": "application/json"}
        if self.token:
            headers[self.header] = self.token
        resp = httpx.post(self.url, json=payload, headers=headers,
                          timeout=self.timeout)
        resp.raise_for_status()
        return resp.json()


def _make_transport(cfg: McpServerConfig):
    if cfg.transport == "http":
        token = os.getenv(cfg.token_env, "") if cfg.token_env else ""
        return HttpTransport(cfg.url, header=cfg.auth_header, token=token,
                             timeout=cfg.timeout_s)
    return StdioTransport(cfg.command, timeout=cfg.timeout_s)


def _child_env(cfg: McpServerConfig) -> dict:
    """Ambiente propagado ao subprocess (allowlist) - evita vazar segredos."""
    env = {k: os.environ[k] for k in cfg.env_allow if k in os.environ}
    env.setdefault("PYTHONIOENCODING", "utf-8")
    return env


# --------------------------------------------------------------------------- #
# Descoberta / registro
def connect_server(cfg: McpServerConfig, transport=None):
    """Abre a conexao MCP (transporte injetavel para testes)."""
    t = transport if transport is not None else _make_transport(cfg)
    return MCPClient(t, name=cfg.name)


def discover_bindings(cfg: McpServerConfig, client) -> List[McpToolBinding]:
    """Lista as tools do servidor e constroi bindings namespaced."""
    tools = client.list_tools()
    bindings: List[McpToolBinding] = []
    for t in tools:
        if not isinstance(t, dict):
            continue
        remote = str(t.get("name") or "").strip()
        if not remote:
            continue
        schema = t.get("inputSchema") or t.get("input_schema") or {}
        scope_params = _infer_scope_params(schema)
        bindings.append(McpToolBinding(
            server=cfg.name, remote_name=remote,
            local_name=f"{NAMESPACE}{cfg.name}__{remote}",
            risk=risk_of(cfg, remote),
            input_schema=schema if isinstance(schema, dict) else {},
            scope_params=scope_params,
        ))
    return bindings


# nomes de parametro que costumam carregar alvo de rede
_TARGET_HINTS = ("url", "uri", "host", "hostname", "target", "endpoint",
                 "address", "domain", "base_url")


def _infer_scope_params(schema: dict) -> List[str]:
    props = (schema or {}).get("properties")
    if not isinstance(props, dict):
        return []
    out = []
    for name in props:
        low = str(name).lower()
        if any(h == low or low.endswith("_" + h) or low.startswith(h)
               for h in _TARGET_HINTS):
            out.append(str(name))
    return out


def risk_of(cfg: McpServerConfig, remote_name: str) -> str:
    """Risco do binding: SAFE so quando trust=safe E a tool esta em
    safe_capabilities. Qualquer duvida -> CAUTION."""
    if cfg.trust != "safe":
        return "caution"
    caps = {c.strip().lower() for c in cfg.safe_capabilities}
    return "safe" if remote_name.strip().lower() in caps else "caution"


def register_bindings(cfg: McpServerConfig, client) -> List[McpToolBinding]:
    """Registra bindings verificando COLISAO com nomes nativos/namespaced."""
    bindings = discover_bindings(cfg, client)
    for b in bindings:
        if b.local_name in TOOL_SPECS:
            raise McpConfigError(
                f"colisao de nome: '{b.local_name}' ja existe em TOOL_SPECS")
    return bindings


def register_all(servers: Optional[List[McpServerConfig]] = None,
                 transports: Optional[Dict[str, Any]] = None,
                 audit=None) -> List[McpToolBinding]:
    """Registra TODOS os servidores habilitados (fail-closed por servidor).

    Um servidor ruim nao derruba os demais: o erro vira evento
    ``mcp_server_error`` e o loop segue.
    """
    servers = servers if servers is not None else load_mcp_servers()
    transports = transports or {}
    all_bindings: List[McpToolBinding] = []
    for cfg in servers:
        if not cfg.enabled:
            continue
        client = None
        try:
            client = connect_server(cfg, transports.get(cfg.name))
            bindings = register_bindings(cfg, client)
            all_bindings.extend(bindings)
            if audit is not None:
                audit.log("mcp_server_connected", server=cfg.name,
                          transport=cfg.transport, tool_count=len(bindings),
                          tools=[b.local_name for b in bindings])
        except Exception as e:  # noqa: BLE001 - fail-closed por servidor
            if audit is not None:
                audit.log("mcp_server_error", server=cfg.name,
                          transport=cfg.transport,
                          reason=f"{type(e).__name__}: {e}", severity="warning")
        finally:
            if client is not None:
                try:
                    client.transport.close()
                except Exception:
                    pass
    return all_bindings


# --------------------------------------------------------------------------- #
# Execucao guardada
def canonical_call(binding: McpToolBinding,
                   args: Optional[dict] = None) -> str:
    """String canonica avaliada pelo Guard e registrada na auditoria.

    As tools MCP nao tem shell; a string existe para dar ao Guard/auditoria uma
    representacao estavel e inspecionavel da chamada.
    """
    payload = json.dumps(args or {}, ensure_ascii=False, sort_keys=True)
    return f"{binding.local_name} {payload}"


def scope_targets(binding: McpToolBinding,
                  args: Optional[dict] = None) -> List[str]:
    """Valores dos parametros declarados em ``scope_params`` (nao vazios)."""
    args = args or {}
    out = []
    for name in binding.scope_params:
        val = args.get(name)
        if val in (None, ""):
            continue
        out.append(str(val))
    return out


def _scope_ok(scope, value: str):
    """(ok, motivo) para um valor de parametro que carrega alvo."""
    if value.startswith(("http://", "https://")):
        if scope.contains_url(value):
            return True, ""
        return False, f"alvo fora do escopo (url): '{value}'"
    if scope.contains_host(value):
        return True, ""
    return False, f"alvo fora do escopo (host): '{value}'"


def authorize(binding: McpToolBinding, args: Optional[dict], guard, scope):
    """Aplica Guard + Scope ao binding. Retorna (decisao, motivo).

    A decisao e um objeto com ``verdict``/``reason`` (``GuardDecision``) ou None
    quando o scope ja bloqueou. O risco do binding (trust/safe_capabilities)
    ELEVA o veredito para CAUTION quando o Guard avalia como SAFE.
    """
    from pentagent.safety.guard import GuardDecision, BLOCKED, CAUTION

    command = canonical_call(binding, args)
    decision = guard.evaluate(command)
    if decision.verdict == BLOCKED:
        return decision
    for target in scope_targets(binding, args):
        ok, motivo = _scope_ok(scope, target)
        if not ok:
            return GuardDecision(BLOCKED, f"escopo: {motivo}")
    if binding.risk == "caution" and decision.verdict != CAUTION:
        return GuardDecision(CAUTION, f"tool MCP de risco caution ({binding.server})")
    return decision


def call_tool(binding: McpToolBinding, args: Optional[dict], client,
              guard, scope, audit=None, run_dir=None,
              risk_policy: Optional[dict] = None,
              approve: Optional[Callable[[str, Any], bool]] = None) -> McpCallResult:
    """Executa uma tool MCP apos Guard + Scope (e HITL quando CAUTION).

    ``approve`` e um callback opcional ``(command, decision) -> bool`` usado no
    lugar do HITL interativo (facilita testes e integra com o portao humano do
    orquestrador). Sem aprovacao de CAUTION, a chamada NAO ocorre.
    """
    from pentagent.safety.guard import BLOCKED, Guard
    from pentagent.safety.untrusted import wrap_untrusted

    args = args or {}
    command = canonical_call(binding, args)
    decision = authorize(binding, args, guard, scope)
    t0 = time.time()
    if decision.verdict == BLOCKED:
        result = McpCallResult(False, binding.server, binding.remote_name,
                               verdict=BLOCKED, approved=False,
                               error=decision.reason, duration_s=time.time() - t0)
        _audit(audit, binding, result, command)
        return result

    approved = True
    if decision.verdict != "safe":
        policy = risk_policy or {"caution": "ask"}
        if approve is not None:
            approved = bool(approve(command, decision))
        else:
            approved = Guard.request_approval(command, decision, policy)
        if not approved:
            result = McpCallResult(False, binding.server, binding.remote_name,
                                   verdict=decision.verdict, approved=False,
                                   error="aprovacao humana negada/ausente",
                                   duration_s=time.time() - t0)
            _audit(audit, binding, result, command)
            return result

    try:
        raw = _text_of(client.call_tool(binding.remote_name, args))
        # saida remota = dado nao confiavel (P1.4): nunca e instrucao
        output = wrap_untrusted(raw, source=f"mcp:{binding.server}:{binding.remote_name}")
        result = McpCallResult(True, binding.server, binding.remote_name,
                               verdict=decision.verdict, approved=approved,
                               output=output, duration_s=time.time() - t0)
    except Exception as e:  # noqa: BLE001 - nunca derruba o loop
        result = McpCallResult(False, binding.server, binding.remote_name,
                               verdict=decision.verdict, approved=approved,
                               error=f"{type(e).__name__}: {e}",
                               duration_s=time.time() - t0)
    _audit(audit, binding, result, command)
    return result


def _audit(audit, binding: McpToolBinding, result: McpCallResult,
           command: str) -> None:
    if audit is None:
        return
    try:
        audit.log("mcp_tool_call", server=binding.server, tool=binding.remote_name,
                  local_name=binding.local_name, command=command,
                  risk=binding.risk, verdict=result.verdict,
                  approved=result.approved, ok=result.ok,
                  duration_s=round(result.duration_s, 3),
                  error=result.error,
                  severity="info" if result.ok else "warning")
    except Exception:
        pass
