"""
pentagent.tools.burp_mcp - Cliente MCP para o Burp Suite (Fase 14 / P4.3).

Objetivo: deixar o agente consumir um **servidor MCP do Burp Suite** (extensao
MCP do Burp / PortSwigger) como mais uma ferramenta - lendo o historico do
Proxy e os *issues* do Scanner e, quando autorizado, enviando requisicoes ou
gerando payloads de Collaborator. O Burp continua sendo o "cockpit" do
pentester humano; o agente passa a enxergar o que ele ja observou.

Como funciona (sem dependencia externa):
  - o projeto e OFFLINE-first e nao depende do SDK `mcp` (so httpx/rich/pytest);
    este modulo fala o mesmo **JSON-RPC 2.0** por stdio que o servidor MCP do
    Burp expoe;
  - o cliente e CARREGADO SOB DEMANDA: nada roda se
    ``PENTAGENT_BURP_MCP_CMD`` nao estiver definido (fail-closed). Ex.:
      ``PENTAGENT_BURP_MCP_CMD="npx -y burp-mcp-server"``
      ``PENTAGENT_BURP_MCP_CMD="python -m burp_mcp --stdio"``

Seguranca (as mesmas regras do resto do agente):
  - **Acoes de leitura** (``issues``, ``history``, ``tools``) sao SAFE: nao
    geram trafego novo contra o alvo.
  - **Acoes que enviam trafego** (``request``, ``repeater``, ``collaborator``,
    ``scan``) sao CAUTION: o Guard exige aprovacao humana antes de executar
    (padrao adicionado em ``guard._CAUTION_PATTERNS``).
  - A saida do Burp e **dado nao confiavel** (P1.4): vira *lead*/candidato a
    achado e passa pelo caminho independente de evidencia (P2.3) antes de ser
    promovido. O modulo NUNCA marca um issue do Burp como ``confirmado``.

Limitacao assumida: a resolucao do nome exato das tools do servidor MCP e por
aliases (``CAPABILITY_TOOLS``), porque diferentes builds do servidor do Burp
nomeiam as tools de forma distinta; a resolucao e auditavel e falha em claro
quando nenhuma tool casa.
"""
from __future__ import annotations

import json
import os
import shlex
import subprocess
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

ENV_CMD = "PENTAGENT_BURP_MCP_CMD"
ENV_TIMEOUT = "PENTAGENT_BURP_MCP_TIMEOUT"
PROTOCOL_VERSION = "2024-11-05"
CLIENT_NAME = "pentagent-burp-bridge"

# Capacidade -> nomes candidatos de tool no servidor MCP do Burp. A ordem e a
# preferencia de resolucao; o primeiro nome presente em ``tools/list`` vence.
CAPABILITY_TOOLS: Dict[str, tuple] = {
    "proxy_history": ("get_proxy_http_history", "get_proxy_history",
                      "proxy_http_history", "get_http_history"),
    "scanner_issues": ("get_scanner_issues", "scanner_issues", "get_issues",
                       "issue_list"),
    "http_request": ("send_http1_request", "send_http_request",
                     "send_request", "http_request"),
    "repeater": ("send_to_repeater", "create_repeater_tab", "repeater_send"),
    "collaborator": ("generate_collaborator_payload", "create_collaborator_"
                     "payload", "get_collaborator_interactions"),
    "active_scan": ("start_active_scan", "scan_url", "active_scan"),
}
# Capacidades que ENVIAM trafego novo (exigem aprovacao humana).
CAUTION_CAPABILITIES = {"http_request", "repeater", "collaborator", "active_scan"}

# Acao do CLI nativo -> capacidade.
ACTION_TO_CAPABILITY = {
    "issues": "scanner_issues",
    "history": "proxy_history",
    "request": "http_request",
    "repeater": "repeater",
    "collaborator": "collaborator",
    "scan": "active_scan",
}

# Burp severity -> severidade do pentagent.
_SEV_MAP = {
    "high": "High", "medium": "Medium", "low": "Low",
    "information": "Info", "info": "Info", "informational": "Info",
}


class BurpMCPError(RuntimeError):
    """Falha de configuracao/protocolo ao falar com o servidor MCP do Burp."""


# --------------------------------------------------------------------------- #
# Transportes
class StdioTransport:
    """Transporte JSON-RPC 2.0 por stdio (line-delimited) para um subprocesso."""

    def __init__(self, command, timeout: float = 30.0):
        if isinstance(command, str):
            command = shlex.split(command)
        if not command:
            raise BurpMCPError("comando do servidor MCP do Burp vazio")
        self.command = list(command)
        self.timeout = timeout
        self.proc: Optional[subprocess.Popen] = None
        self._lock = threading.Lock()

    def start(self) -> None:
        if self.proc is not None:
            return
        try:
            self.proc = subprocess.Popen(
                self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, text=True, bufsize=1)
        except OSError as e:
            raise BurpMCPError(f"nao foi possivel iniciar '{self.command[0]}': {e}")

    def close(self) -> None:
        if self.proc is None:
            return
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
            self.proc.terminate()
            self.proc.wait(timeout=3)
        except Exception:
            try:
                self.proc.kill()
            except Exception:
                pass
        finally:
            self.proc = None

    def request(self, payload: dict) -> dict:
        self.start()
        with self._lock:
            assert self.proc and self.proc.stdin and self.proc.stdout
            self.proc.stdin.write(json.dumps(payload) + "\n")
            self.proc.stdin.flush()
            deadline = time.time() + self.timeout
            while time.time() < deadline:
                line = self.proc.stdout.readline()
                if not line:
                    break
                line = line.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError:
                    continue
                # ignora notificacoes (sem id) e respostas de outros ids
                if isinstance(msg, dict) and msg.get("id") == payload.get("id"):
                    return msg
        raise BurpMCPError("timeout/EOF aguardando resposta do servidor MCP")


class CallableTransport:
    """Transporte injetavel para testes: ``fn(method, params) -> result``."""

    def __init__(self, fn: Callable[[str, dict], Any]):
        self.fn = fn

    def start(self) -> None:  # compat
        return

    def close(self) -> None:
        return

    def request(self, payload: dict) -> dict:
        method = payload.get("method", "")
        params = payload.get("params") or {}
        try:
            result = self.fn(method, params)
        except Exception as e:  # noqa: BLE001 - vira erro JSON-RPC
            return {"jsonrpc": "2.0", "id": payload.get("id"),
                    "error": {"code": -32000, "message": str(e)}}
        return {"jsonrpc": "2.0", "id": payload.get("id"), "result": result}


# --------------------------------------------------------------------------- #
# Cliente MCP
class MCPClient:
    def __init__(self, transport, name: str = "burp"):
        self.transport = transport
        self.name = name
        self._id = 0
        self._initialized = False

    def _call(self, method: str, params: Optional[dict] = None) -> Any:
        self._id += 1
        payload = {"jsonrpc": "2.0", "id": self._id, "method": method,
                   "params": params or {}}
        msg = self.transport.request(payload)
        if "error" in msg:
            err = msg["error"] or {}
            raise BurpMCPError(
                f"{method}: {err.get('message') or 'erro JSON-RPC'} "
                f"(code {err.get('code')})")
        return msg.get("result")

    def initialize(self) -> dict:
        if self._initialized:
            return {"ok": True, "cached": True}
        res = self._call("initialize", {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": CLIENT_NAME, "version": "0.1.0"},
        })
        self._initialized = True
        return res or {}

    def list_tools(self) -> List[dict]:
        self.initialize()
        res = self._call("tools/list", {})
        tools = (res or {}).get("tools") or []
        return [t for t in tools if isinstance(t, dict)]

    def call_tool(self, name: str, arguments: Optional[dict] = None) -> Any:
        self.initialize()
        return self._call("tools/call", {"name": name,
                                         "arguments": arguments or {}})


def _text_of(result) -> str:
    """Extrai o texto de um resultado ``tools/call`` (content[] de MCP)."""
    if not isinstance(result, dict):
        return "" if result is None else str(result)
    if result.get("isError"):
        return "[erro da tool] " + _text_of(result.get("content"))
    content = result.get("content")
    if isinstance(content, list):
        out = []
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text":
                out.append(str(item.get("text", "")))
            elif isinstance(item, str):
                out.append(item)
        if out:
            return "\n".join(out)
    return json.dumps(result, ensure_ascii=False)


# --------------------------------------------------------------------------- #
# Fachada de alto nivel
@dataclass
class BurpMCP:
    client: MCPClient
    tools: List[dict] = field(default_factory=list)

    # -- descoberta/resolucao ------------------------------------------- #
    def refresh(self) -> List[dict]:
        self.tools = self.client.list_tools()
        return self.tools

    def tool_names(self) -> List[str]:
        if not self.tools:
            self.refresh()
        return [str(t.get("name", "")) for t in self.tools if t.get("name")]

    def resolve(self, capability: str) -> str:
        """Resolve o nome real da tool para uma capacidade (ou '' se nao houver)."""
        names = self.tool_names()
        lower = {n.lower(): n for n in names}
        for cand in CAPABILITY_TOOLS.get(capability, ()):
            if cand.lower() in lower:
                return lower[cand.lower()]
        # busca tolerante por substring quando o build usa nomes variantes
        for cand in CAPABILITY_TOOLS.get(capability, ()):
            stem = cand.lower().split("_")[0]
            for n in names:
                if stem and stem in n.lower():
                    return n
        return ""

    # -- acoes ---------------------------------------------------------- #
    def scanner_issues(self) -> str:
        tool = self.resolve("scanner_issues")
        if not tool:
            raise BurpMCPError("servidor nao expoe tool de issues do Scanner")
        return _text_of(self.client.call_tool(tool, {}))

    def proxy_history(self, regex: str = "", limit: int = 20) -> str:
        tool = self.resolve("proxy_history")
        if not tool:
            raise BurpMCPError("servidor nao expoe tool de historico do Proxy")
        args: Dict[str, Any] = {}
        if regex:
            args["regex"] = regex
        if limit:
            args["count"] = int(limit)
        return _text_of(self.client.call_tool(tool, args))

    def send_http_request(self, target: str, port: int, content: str,
                          https: bool = False, http2: bool = False) -> str:
        cap = "http_request"
        tool = self.resolve(cap)
        if not tool:
            raise BurpMCPError("servidor nao expoe tool de envio de requisicao")
        args = {"targetHostname": target, "targetPort": int(port),
                "usesHttps": bool(https), "content": content}
        return _text_of(self.client.call_tool(tool, args))

    def collaborator_payload(self) -> str:
        tool = self.resolve("collaborator")
        if not tool:
            raise BurpMCPError("servidor nao expoe tool de Collaborator")
        return _text_of(self.client.call_tool(tool, {}))

    def close(self) -> None:
        try:
            self.client.transport.close()
        except Exception:
            pass


def connect(command: Optional[str] = None,
            transport=None) -> BurpMCP:
    """Cria a fachada BurpMCP a partir do env ou de um transporte injetado."""
    if transport is None:
        cmd = command or os.getenv(ENV_CMD, "")
        if not cmd:
            raise BurpMCPError(
                f"servidor MCP do Burp nao configurado (defina {ENV_CMD}, "
                "ex.: 'npx -y burp-mcp-server')")
        tmo = float(os.getenv(ENV_TIMEOUT, "30") or 30)
        transport = StdioTransport(cmd, timeout=tmo)
    client = MCPClient(transport)
    return BurpMCP(client=client)


# --------------------------------------------------------------------------- #
# Integracao com o agente: issues do Burp viram LEADS (nunca confirmados)
def _slug(text: str) -> str:
    import re
    return re.sub(r"[^a-zA-Z0-9]+", "-", str(text or "").strip().lower()).strip("-")


def parse_issues(text: str) -> List[dict]:
    """Extrai issues do texto/JSON devolvido pela tool do Scanner do Burp.

    Aceita JSON (array ou ``{"issues": [...]}``) e degrada para lista vazia
    quando o formato e desconhecido - nunca inventa achados.
    """
    if not text:
        return []
    raw = text.strip()
    # o texto pode vir com um prefixo humano antes do JSON
    start = min([i for i in (raw.find("["), raw.find("{")) if i >= 0] or [-1])
    if start < 0:
        return []
    try:
        data = json.loads(raw[start:])
    except json.JSONDecodeError:
        return []
    if isinstance(data, dict):
        for key in ("issues", "items", "results", "data"):
            if isinstance(data.get(key), list):
                data = data[key]
                break
        else:
            data = [data]
    if not isinstance(data, list):
        return []
    out = []
    for it in data:
        if not isinstance(it, dict):
            continue
        name = (it.get("name") or it.get("title") or it.get("issueType")
                or it.get("type") or "")
        sev = _SEV_MAP.get(str(it.get("severity", "")).strip().lower(), "Info")
        host = it.get("host") or it.get("target") or ""
        if not host and it.get("url"):
            parts = str(it.get("url")).split("/")
            host = parts[2] if len(parts) > 2 else ""
        out.append({
            "name": str(name), "severity": sev,
            "host": str(host),
            "path": str(it.get("path") or it.get("url") or ""),
            "detail": str(it.get("detail") or it.get("description") or ""),
            "confidence": str(it.get("confidence") or ""),
            "source": "burp-scanner",
        })
    return out


def leads_as_findings(issues: List[dict], run_id: str = "",
                      prefix: str = "BURP") -> List[Any]:
    """Converte issues do Burp em ``Finding`` CANDIDATOS (nao confirmados).

    A severidade do Burp e PRESERVADA como rotulo, mas o ``status`` fica
    ``candidato`` e ``verification`` registra a origem: a promocao exige a
    evidencia independente do agente (P2.3). Isso evita herdar um falso
    positivo do Scanner para dentro do laudo.
    """
    from pentagent.memory import Finding  # import tardio (evita ciclo)

    findings = []
    for i, iss in enumerate(issues, start=1):
        fid = f"{prefix}-{i:03d}"
        target = iss.get("host") or iss.get("path") or ""
        findings.append(Finding(
            id=fid,
            title=str(iss.get("name") or "Issue do Burp Scanner"),
            severity=str(iss.get("severity") or "Info"),
            target=str(target),
            phase="enumerate",
            description=str(iss.get("detail") or ""),
            category=_slug(iss.get("name") or "burp-issue"),
            status="candidato",
            verification=("origem=burp-scanner; aguarda evidencia independente "
                          "do agente (P2.3) antes de confirmar"),
        ))
    return findings


def ingest_issues(state, issues: List[dict]) -> Dict[str, int]:
    """Adiciona os leads do Burp ao estado e ao grafo (sem duplicar).

    Retorna as contagens adicionadas. Idempotente por (nome, host/path).
    """
    added = {"findings": 0, "graph_vulns": 0}
    run_id = str(getattr(state, "run_id", "") or "")
    existing = {(f.title, f.target) for f in state.findings}
    leads = leads_as_findings(issues, run_id=run_id)
    for f in leads:
        if (f.title, f.target) in existing:
            continue
        state.findings.append(f)
        existing.add((f.title, f.target))
        added["findings"] += 1
        graph = getattr(state, "graph", None)
        if graph is None:
            continue
        key = (f.title, f.target, f.category)
        have = {(v.get("title"), v.get("target"), v.get("category"))
                for v in graph.vulns}
        if key in have:
            continue
        graph.vulns.append({"id": f.id, "target": f.target,
                            "category": f.category, "parameter": "",
                            "title": f.title, "technique": "",
                            "source": "burp-scanner"})
        graph._link(f.target or "burp", f.id, "exposes")
        added["graph_vulns"] += 1
    return added


# --------------------------------------------------------------------------- #
# Entrada da ferramenta NATIVA (dispatch shell-free)
def _parse_kv(args: str) -> Dict[str, str]:
    params: Dict[str, str] = {}
    try:
        tokens = shlex.split(args or "")
    except ValueError:
        tokens = (args or "").split()
    for tok in tokens:
        if "=" in tok:
            k, v = tok.split("=", 1)
            params[k.strip().lower()] = v
    return params


def available() -> bool:
    return bool(os.getenv(ENV_CMD, ""))


def burp_mcp_cli(args: str, timeout: float = 30) -> str:
    """Executa uma acao contra o servidor MCP do Burp e devolve texto.

    Formato: ``action=<issues|history|request|repeater|collaborator|scan|tools>
    [chave=valor...]``. Fail-closed: sem ``PENTAGENT_BURP_MCP_CMD`` devolve
    ``[erro]`` explicando a configuracao - nunca tenta adivinhar um servidor.
    """
    p = _parse_kv(args)
    action = (p.get("action") or "issues").strip().lower()
    try:
        bridge = connect()
    except BurpMCPError as e:
        return f"[erro] {e}"
    try:
        if action in ("tools", "list"):
            names = bridge.tool_names()
            return ("tools do servidor MCP do Burp (%d): %s\njson:%s"
                    % (len(names), ", ".join(names),
                       json.dumps({"tools": names}, ensure_ascii=False)))
        capability = ACTION_TO_CAPABILITY.get(action)
        if capability is None:
            return (f"[erro] acao desconhecida: {action} "
                    f"(validas: tools, {', '.join(ACTION_TO_CAPABILITY)})")
        if action == "issues":
            text = bridge.scanner_issues()
        elif action == "history":
            text = bridge.proxy_history(regex=p.get("regex", ""),
                                        limit=int(p.get("limit", "20") or 20))
        elif action == "collaborator":
            text = bridge.collaborator_payload()
        elif action in ("request", "repeater", "scan"):
            target = p.get("target") or p.get("host") or ""
            port = int(p.get("port", "443" if p.get("https") in ("1", "true")
                           else "80") or 0)
            content = p.get("content") or ""
            if action == "scan":
                tool = bridge.resolve("active_scan")
                if not tool:
                    return "[erro] servidor nao expoe tool de active scan"
                text = _text_of(bridge.client.call_tool(
                    tool, {"url": target} if target else {}))
            elif not target or not content:
                return ("[erro] 'request' exige target=<host> e content=<req cru> "
                        "(e port/usesHttps quando aplicavel)")
            else:
                text = bridge.send_http_request(
                    target, port, content,
                    https=p.get("https") in ("1", "true", "yes"))
        else:  # pragma: no cover - guardado pelo mapa acima
            return f"[erro] acao nao implementada: {action}"

        # A saida do alvo/Burp e DADO NAO CONFIAVEL (P1.4): nao a injetamos no
        # prompt como instrucao; apenas devolvemos como observacao.
        issues = parse_issues(text) if capability == "scanner_issues" else []
        structured = {"action": action, "capability": capability,
                      "issues": issues, "chars": len(text or "")}
        return (f"[burp] action={action} capability={capability} "
                f"({len(text or '')} bytes)\n{text}\n"
                f"json:{json.dumps(structured, ensure_ascii=False)}")
    except BurpMCPError as e:
        return f"[erro] {e}"
    except Exception as e:  # noqa: BLE001 - nunca derruba o loop do agente
        return f"[erro] falha inesperada no Burp MCP: {type(e).__name__}: {e}"
    finally:
        bridge.close()


def parse_burp_mcp(output: str) -> Dict[str, Any]:
    """Parser estruturado da saida de ``burp_mcp`` (linha ``json:``)."""
    text = output or ""
    for line in reversed(text.splitlines()):
        line = line.strip()
        if line.startswith("json:"):
            try:
                data = json.loads(line[5:])
                if isinstance(data, dict):
                    return {**data, "ok": True}
            except json.JSONDecodeError:
                break
    return {"ok": False, "reason": "sem bloco json na saida",
            "error": text.strip().splitlines()[-1] if text.strip() else ""}
