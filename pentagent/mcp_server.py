"""
pentagent.mcp_server - Servidor MCP (Model Context Protocol) para o PentAgent.

Expoe o agente como um servidor MCP consumivel por IDEs e clientes agenticos
(Claude Code, Cursor, etc.), permitindo disparar runs, ler relatorios/achados e
encerrar execucoes - tudo pela mesma trilha de guardrails, escopo e auditoria.

Por que MCP proprio (sem o SDK oficial `mcp`)?
  O projeto e OFFLINE-first e roda em VPS enxuta: as dependencias sao apenas
  httpx/rich/pytest. Este modulo implementa o subconjunto do protocolo em
  JSON-RPC 2.0 sobre **stdio** e **HTTP**, sem dependencia externa. Se o SDK
  `mcp` estiver instalado, nada muda (o transporte e o mesmo JSON-RPC).

Tools expostas (ver ``TOOL_DEFS``):
  - ``start_run``     inicia um pentest agente (sync ou background)
  - ``get_report``    devolve o relatorio Markdown de um run
  - ``list_findings`` lista os achados estruturados de um run
  - ``kill_run``      aciona o kill switch gracioso (arquivo ``kill.flag``)
  - ``list_runs``     lista runs conhecidos em ``runs/``

Transports:
  - stdio: ``python -m pentagent.mcp_server --transport stdio``
  - http : ``python -m pentagent.mcp_server --transport http --port 8765``
           (bind 127.0.0.1 por padrao)

Seguranca: o servidor NAO amplia escopo. Ele apenas reusa ``RunConfig``/
``Orchestrator`` (Guard + Scope + AuditLog) - ou seja, as mesmas regras do CLI.
``auto_yes`` continua sendo opt-in explicito por chamada.

Autenticacao do transporte HTTP (Fase 23-E/F - resposta direta ao FBI FLASH
sobre o ARTEX, que achou >1600 consoles expostos sem autenticacao): ao
contrario do viewer (so leitura), este servidor expoe ``start_run``/
``kill_run`` - EXECUCAO real. Por isso a autenticacao e o PADRAO, nunca
opt-in:
  - sem ``--token``/``PENTAGENT_MCP_TOKEN``, ``serve_http``/``build_server``
    GERAM um token aleatorio (``secrets.token_hex``) e o imprimem no stderr -
    o servidor nunca sobe sem auth silenciosamente;
  - bind fora de loopback SEM um token EXPLICITO (``--token``/env - nunca o
    gerado automaticamente) e recusado (``McpServerError``, fail-closed),
    igual ao viewer (C4);
  - ``--no-auth`` desliga a autenticacao explicitamente (nunca por omissao) -
    e mesmo assim so e aceito em bind loopback.
"""
from __future__ import annotations

import argparse
import contextlib
import datetime
import io
import json
import os
import secrets
import sys
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from pentagent import __version__
from pentagent.memory import RunState
from pentagent.reporting.viewer import is_loopback

SERVER_NAME = "pentagent"
SERVER_VERSION = __version__
DEFAULT_PROTOCOL = "2024-11-05"
PROJECT_ROOT = Path(__file__).resolve().parent.parent

MODE_CHOICES = ["interactive", "auto", "dry"]
PROVIDER_CHOICES = ["ollama", "openai", "openrouter", "groq", "anthropic",
                    "lmstudio", "mock"]
FOCUS_CHOICES = ["", "recon", "enumerate", "test", "exploit", "verify"]


# --------------------------------------------------------------------------- #
# Definicao das tools (JSON Schema)
def _start_run_schema() -> dict:
    return {
        "type": "object",
        "properties": {
            "target": {"type": "string",
                       "description": "alvo autorizado (host, host:porta ou URL)"},
            "scope": {"type": "array", "items": {"type": "string"},
                      "description": "allowlist adicional (IP/CIDR/dominio)"},
            "provider": {"type": "string", "enum": PROVIDER_CHOICES,
                         "default": "ollama"},
            "model": {"type": "string", "default": "llama3.2"},
            "base_url": {"type": "string",
                         "description": "endpoint compativel OpenAI (opcional)"},
            "api_key": {"type": "string", "description": "chave de API (opcional)"},
            "mode": {"type": "string", "enum": MODE_CHOICES, "default": "auto"},
            "max_steps": {"type": "integer", "minimum": 1, "default": 25},
            "auto_yes": {"type": "boolean", "default": False,
                         "description": "aprova CAUTION automaticamente "
                                        "(usar com criterio; opt-in explicito)"},
            "focus_phase": {"type": "string", "enum": FOCUS_CHOICES,
                            "default": ""},
            "run_id": {"type": "string", "default": ""},
            "pentest_type": {"type": "string", "default": "",
                             "description": "tipo de pentest: web|api|mobile|ai|infra "
                                            "(define o checklist modelo)"},
            "out_of_scope": {"type": "array", "items": {"type": "string"},
                             "description": "alvos NAO autorizados (denylist)"},
            "hitl_steps": {"type": "string", "enum": ["off", "phase", "item"],
                           "default": "off",
                           "description": "validacao humana por fase/item; em "
                                          "background o padrao e 'off'"},
            "wait": {"type": "boolean", "default": False,
                     "description": "esperar o run concluir antes de responder"},
        },
        "required": ["target"],
        "additionalProperties": False,
    }


TOOL_DEFS: List[dict] = [
    {
        "name": "start_run",
        "description": ("Inicia um pentest agente contra um alvo autorizado "
                        "(Guard+Escopo+Auditoria). Retorna o run_id; consuma o "
                        "resultado com get_report/list_findings. Use "
                        "wait=true para aguardar a conclusao."),
        "inputSchema": _start_run_schema(),
    },
    {
        "name": "get_report",
        "description": "Devolve o relatorio Markdown (re)gerado de um run.",
        "inputSchema": {
            "type": "object",
            "properties": {"run_id": {"type": "string",
                                      "description": "id do run (ex: demo-mock)"}},
            "required": ["run_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "list_findings",
        "description": ("Lista os achados estruturados de um run "
                        "(id, titulo, severidade, alvo, status, fase)."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "run_id": {"type": "string",
                           "description": "id do run (default: ultimo run)"},
                "status": {"type": "string",
                           "enum": ["candidato", "confirmado", "falso_positivo"],
                           "description": "filtra por status (opcional)"},
                "severity": {"type": "string",
                             "enum": ["Critical", "High", "Medium", "Low", "Info"],
                             "description": "filtra por severidade (opcional)"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "kill_run",
        "description": ("Aciona o kill switch gracioso: cria `kill.flag` no "
                        "diretorio do run; o orquestrador encerra no proximo "
                        "limite de passo e gera o relatorio parcial."),
        "inputSchema": {
            "type": "object",
            "properties": {"run_id": {"type": "string"}},
            "required": ["run_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "list_runs",
        "description": "Lista os runs conhecidos (id, alvo, achados, status).",
        "inputSchema": {"type": "object", "properties": {},
                        "additionalProperties": False},
    },
]

TOOL_NAMES = [t["name"] for t in TOOL_DEFS]


def _mock_playbook(target: str) -> List[dict]:
    """Playbook deterministico minimo para runs offline (``provider=mock``).

    Executa recon (http_probe) e registra um achado informativo no alvo, sem
    nenhuma chamada a modelo externo - suficiente para validar o pipeline do
    agente (Guard+Escopo+Auditoria) em ambientes sem rede os em CI.
    """
    t = target.rstrip("/")
    return [
        {"role": "supervisor", "response":
            '{"action":"task","phase":"recon","objective":"Identificar o '
            f'servico web e o conteudo inicial em {t}"}}'},
        {"role": "executor", "response":
            f'{{"tool":"http_probe","command":"http_probe {t} {t}/robots.txt",'
            '"rationale":"banner e diretrizes robots",'
            '"expected_evidence":"status code e caminhos restritos"}}'},
        {"role": "supervisor", "response": '{"action":"update_findings"}'},
        {"role": "executor", "response":
            '[{"title":"Resposta HTTP sem cabecalhos de seguranca",'
            '"severity":"Info",'
            f'"target":"{t}",'
            '"phase":"recon",'
            '"description":"Resposta HTTP sem cabecalhos de seguranca '
            'recomendados (HSTS, X-Content-Type-Options).",'
            '"evidence":"GET -> 200 sem cabecalhos de seguranca",'
            '"remediation":"Adicionar os cabecalhos de seguranca recomendados.",'
            '"status":"candidato"}]'},
        {"role": "supervisor", "response": '{"action":"done"}'},
        {"role": "executor", "response": "[]"},
    ]


class McpError(Exception):
    """Erro de protocolo JSON-RPC (nao e erro de tool)."""

    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


# --------------------------------------------------------------------------- #
@contextlib.contextmanager
def _orchestrator_console_to_stderr():
    """Desvia o console do orquestrador para stderr (stdio: nao corromper RPC).

    Reversivel: restaura o Console original ao sair (mesmo em excecao).
    """
    import pentagent.orchestrator as orch_mod
    from rich.console import Console

    original = orch_mod.console
    orch_mod.console = Console(stderr=True)
    try:
        yield
    finally:
        orch_mod.console = original


class McpServer:
    """Implementacao das tools MCP sobre o Orchestrator existente."""

    def __init__(self, runs_dir: Optional[Path] = None,
                 project_root: Optional[Path] = None):
        self.runs_dir = Path(runs_dir) if runs_dir else (PROJECT_ROOT / "runs")
        self.project_root = Path(project_root) if project_root else PROJECT_ROOT
        self._lock = threading.Lock()
        # run_id -> {"thread": Thread, "state": RunState|None, "config": RunConfig}
        self._active: Dict[str, dict] = {}

    # ------------------------------------------------------------------ #
    # JSON-RPC / MCP
    def handle(self, method: str, params: Optional[dict]) -> Optional[dict]:
        """Despacha um metodo JSON-RPC. Notificacoes retornam ``None``."""
        params = params or {}
        if method in ("notifications/initialized", "notifications/cancelled",
                      "initialized", "exit"):
            return None
        if method == "initialize":
            return {
                "protocolVersion": params.get("protocolVersion", DEFAULT_PROTOCOL),
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                "instructions": ("Servidor MCP do AI-Driven PentAgent. Use "
                                 "start_run para executar um pentest autorizado; "
                                 "get_report/list_findings para consumir."),
            }
        if method == "ping":
            return {}
        if method == "tools/list":
            return {"tools": TOOL_DEFS}
        if method == "tools/call":
            name = params.get("name") or ""
            args = params.get("arguments") or {}
            if name not in TOOL_NAMES:
                raise McpError(-32602, f"tool desconhecida: {name}")
            text, is_error = self.call_tool(name, args)
            return {"content": [{"type": "text", "text": text}],
                    "isError": is_error}
        if method == "resources/list":
            return {"resources": []}
        if method == "prompts/list":
            return {"prompts": []}
        raise McpError(-32601, f"metodo nao encontrado: {method}")

    # ------------------------------------------------------------------ #
    # Tools
    def call_tool(self, name: str, args: dict) -> tuple:
        """Executa uma tool; retorna ``(texto, is_error)``.

        Erros de tool viram texto com ``isError=True`` (conforme o protocolo),
        nunca excecao de protocolo.
        """
        try:
            if name == "start_run":
                return self._start_run(args), False
            if name == "get_report":
                return self._get_report(args), False
            if name == "list_findings":
                return self._list_findings(args), False
            if name == "kill_run":
                return self._kill_run(args), False
            if name == "list_runs":
                return self._list_runs(args), False
        except _ToolError as e:
            return f"[erro] {e}", True
        except Exception as e:  # nunca derruba o servidor por erro de tool
            return f"[erro interno] {type(e).__name__}: {e}", True
        return f"[erro] tool desconhecida: {name}", True

    # ------------------------------------------------------------------ #
    def _start_run(self, args: dict) -> str:
        target = str(args.get("target") or "").strip()
        if not target:
            raise _ToolError("'target' e obrigatorio")
        scope = args.get("scope") or []
        if isinstance(scope, str):
            scope = [s.strip() for s in scope.split(",") if s.strip()]
        scope_entries = list(dict.fromkeys([target] + [str(s) for s in scope]))

        # Fase 10: tipo de pentest (checklist modelo) + denylist + HITL
        pentest_type = str(args.get("pentest_type") or "").strip()
        standard = ""
        if pentest_type:
            from pentagent.engagements.profiles import load_type
            try:
                eng = load_type(pentest_type)
            except ValueError as e:
                raise _ToolError(f"'pentest_type' invalido: {e}")
            pentest_type, standard = eng.id, eng.standard
        out_of_scope = args.get("out_of_scope") or []
        if isinstance(out_of_scope, str):
            out_of_scope = [s.strip() for s in out_of_scope.split(",") if s.strip()]
        scope_deny = [str(s) for s in out_of_scope]
        hitl_steps = str(args.get("hitl_steps") or "off")
        if hitl_steps not in ("off", "phase", "item"):
            hitl_steps = "off"

        from pentagent.llm import MockClient
        from pentagent.orchestrator import Orchestrator, RunConfig

        cfg = RunConfig(
            targets=[target], scope_entries=scope_entries,
            provider=str(args.get("provider") or "ollama"),
            model=str(args.get("model") or "llama3.2"),
            base_url=args.get("base_url"), api_key=args.get("api_key"),
            mode=str(args.get("mode") or "auto"),
            max_steps=int(args.get("max_steps") or 25),
            auto_yes=bool(args.get("auto_yes") or False),
            focus_phase=str(args.get("focus_phase") or ""),
            runs_dir=self.runs_dir,
            run_id=str(args.get("run_id") or ""),
            pentest_type=pentest_type, standard=standard,
            scope_deny=scope_deny, hitl_steps=hitl_steps,
        )
        wait = bool(args.get("wait") or False)

        # provider=mock: injeta um cliente deterministico offline (sem rede).
        llm = None
        if cfg.provider == "mock":
            llm = MockClient(playbook=_mock_playbook(target))

        if wait:
            with _orchestrator_console_to_stderr():
                orch = Orchestrator(cfg, llm=llm)
                state = orch.run()
                self._ensure_report(orch, state)
            return self._summary_text(state)

        # background: nao bloqueia o cliente MCP
        holder: Dict[str, Any] = {}

        def _work():
            try:
                with _orchestrator_console_to_stderr():
                    orch = Orchestrator(cfg, llm=llm)
                    holder["orch"] = orch
                    state = orch.run()
                    holder["state"] = state
                    self._ensure_report(orch, state)
            except Exception as e:  # registra e nao propaga em thread
                holder["error"] = f"{type(e).__name__}: {e}"

        th = threading.Thread(target=_work, name=f"pentagent-{cfg.run_id}",
                              daemon=True)
        with self._lock:
            self._active[cfg.run_id] = {"thread": th, "holder": holder,
                                        "config": cfg}
        th.start()
        return (f"run iniciado em background: {cfg.run_id}\n"
                f"alvo: {target} | tipo: {cfg.pentest_type or '-'} "
                f"| provider/model: {cfg.provider}/{cfg.model} "
                f"| modo: {cfg.mode} | passos max: {cfg.max_steps}\n"
                f"use get_report/list_findings com run_id={cfg.run_id} "
                f"(ou kill_run para encerrar).")

    # ------------------------------------------------------------------ #
    def _run_dir(self, run_id: str) -> Path:
        return self.runs_dir / run_id

    def _known_runs(self) -> List[str]:
        if not self.runs_dir.exists():
            return []
        ids = [p.name for p in self.runs_dir.iterdir()
               if p.is_dir() and (p / "state.json").exists()]
        ids.sort(key=lambda r: (self._run_dir(r) / "state.json").stat().st_mtime,
                 reverse=True)
        return ids

    def _resolve_run_id(self, args: dict) -> str:
        run_id = str(args.get("run_id") or "").strip()
        if run_id:
            return run_id
        known = self._known_runs()
        if not known:
            raise _ToolError("nenhum run conhecido em runs/; informe run_id")
        return known[0]

    def _load_state(self, run_id: str) -> RunState:
        st = self._run_dir(run_id) / "state.json"
        if not st.exists():
            raise _ToolError(f"run_id desconhecido ou sem state.json: {run_id}")
        return RunState.load(st)

    def _ensure_report(self, orch, state: RunState) -> Optional[Path]:
        try:
            from pentagent.reporting.report import generate_report
            return generate_report(state, orch.run_dir, orch.audit,
                                   reporter_client=orch.clients.get("reporter"))
        except Exception:
            return None

    def _summary_text(self, state: RunState) -> str:
        counts: Dict[str, int] = {}
        for f in state.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        parts = ", ".join(f"{v} {k}" for k, v in counts.items()) or "0"
        report = self._run_dir(state.run_id) / "report.md"
        return (f"run concluido: {state.run_id}\n"
                f"alvo(s): {', '.join(state.targets)}\n"
                f"passos: {state.steps_done} | encerramento: "
                f"{state.stop_reason or 'conclusao'}\n"
                f"achados: {len(state.findings)} ({parts})\n"
                f"relatorio: {report}\n"
                f"estado: {self._run_dir(state.run_id) / 'state.json'}")

    # ------------------------------------------------------------------ #
    def _get_report(self, args: dict) -> str:
        run_id = self._resolve_run_id(args)
        state = self._load_state(run_id)
        run_dir = self._run_dir(run_id)
        from pentagent.reporting.report import generate_report
        from pentagent.safety.audit import AuditLog
        out = generate_report(state, run_dir, AuditLog(run_dir))
        try:
            return Path(out).read_text(encoding="utf-8")
        except OSError as e:
            raise _ToolError(f"falha ao ler relatorio: {e}")

    def _list_findings(self, args: dict) -> str:
        run_id = self._resolve_run_id(args)
        state = self._load_state(run_id)
        status = str(args.get("status") or "")
        severity = str(args.get("severity") or "")
        items = [f for f in state.findings
                 if (not status or f.status == status)
                 and (not severity or f.severity == severity)]
        payload = {
            "run_id": run_id,
            "count": len(items),
            "findings": [{"id": f.id, "title": f.title, "severity": f.severity,
                          "target": f.target, "phase": f.phase, "status": f.status,
                          "category": f.category} for f in items],
        }
        return json.dumps(payload, ensure_ascii=False, indent=2)

    def _kill_run(self, args: dict) -> str:
        run_id = str(args.get("run_id") or "").strip()
        if not run_id:
            raise _ToolError("'run_id' e obrigatorio para kill_run")
        run_dir = self._run_dir(run_id)
        if not run_dir.exists():
            raise _ToolError(f"run_id desconhecido: {run_id}")
        flag = run_dir / "kill.flag"
        stamp = datetime.datetime.now().isoformat(timespec="seconds")
        flag.write_text(f"kill switch acionado via MCP em {stamp}\n",
                        encoding="utf-8")
        with self._lock:
            entry = self._active.get(run_id)
        note = ("run ativo (thread): o orquestrador encerra no proximo limite "
                "de passo e gera o relatorio parcial"
                if entry and entry["thread"].is_alive() else
                "run nao esta ativo nesta sessao; flag registrada para "
                "encerramento caso seja retomado")
        return f"kill switch acionado: {flag}\n{note}"

    def _list_runs(self, _args: dict) -> str:
        rows = []
        for run_id in self._known_runs():
            try:
                state = self._load_state(run_id)
                rows.append({"run_id": run_id, "targets": state.targets,
                             "findings": len(state.findings),
                             "steps_done": state.steps_done, "done": state.done,
                             "stop_reason": state.stop_reason})
            except Exception:
                rows.append({"run_id": run_id, "error": "state.json invalido"})
        with self._lock:
            active = [r for r, e in self._active.items() if e["thread"].is_alive()]
        return json.dumps({"runs": rows, "active": active},
                          ensure_ascii=False, indent=2)


class _ToolError(Exception):
    """Erro de uso de uma tool (vira isError=true, nao erro de protocolo)."""


# --------------------------------------------------------------------------- #
# Transporte stdio
def serve_stdio(server: McpServer, stdin=None, stdout=None) -> int:
    """Loop JSON-RPC linha-a-linha em stdin/stdout (1 resposta por linha)."""
    fin = stdin or sys.stdin
    fout = stdout or sys.stdout
    for line in fin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except ValueError:
            _write(fout, {"jsonrpc": "2.0", "id": None,
                          "error": {"code": -32700, "message": "parse error"}})
            continue
        _dispatch_and_write(server, req, fout)
    return 0


def _dispatch_and_write(server: McpServer, req: Any, fout) -> None:
    if isinstance(req, list):  # nao suporta batch: trata como invalido
        _write(fout, {"jsonrpc": "2.0", "id": None,
                      "error": {"code": -32600,
                                "message": "batch nao suportado"}})
        return
    if not isinstance(req, dict):
        _write(fout, {"jsonrpc": "2.0", "id": None,
                      "error": {"code": -32600, "message": "invalid request"}})
        return
    rid = req.get("id")
    method = req.get("method") or ""
    try:
        result = server.handle(method, req.get("params"))
    except McpError as e:
        if rid is not None:
            _write(fout, {"jsonrpc": "2.0", "id": rid,
                          "error": {"code": e.code, "message": e.message}})
        return
    except Exception as e:  # noqa: BLE001
        if rid is not None:
            _write(fout, {"jsonrpc": "2.0", "id": rid,
                          "error": {"code": -32603,
                                    "message": f"internal error: {e}"}})
        return
    if rid is None:
        return  # notificacao: sem resposta
    _write(fout, {"jsonrpc": "2.0", "id": rid, "result": result})


def _write(fout, obj: dict) -> None:
    fout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    fout.flush()


# --------------------------------------------------------------------------- #
# Transporte HTTP (JSON-RPC sobre POST /mcp)
def build_http_handler(server: McpServer, token: Optional[str]):
    from http.server import BaseHTTPRequestHandler

    class Handler(BaseHTTPRequestHandler):
        server_version = f"pentagent-mcp/{SERVER_VERSION}"

        def log_message(self, *_a):  # silencia o log padrao
            pass

        def _authorized(self) -> bool:
            if not token:
                return True
            return (self.headers.get("Authorization") or "") == f"Bearer {token}"

        def _json(self, code: int, obj: dict) -> None:
            body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):  # noqa: N802
            if self.path.rstrip("/") in ("/healthz", "/health", ""):
                self._json(200, {"status": "ok", "server": SERVER_NAME,
                                 "version": SERVER_VERSION,
                                 "tools": TOOL_NAMES})
            else:
                self._json(404, {"error": "not found"})

        def do_POST(self):  # noqa: N802
            # Le o corpo ANTES de responder (inclusive em 401/404): evita que o
            # cliente receba RST quando ainda esta enviando o payload.
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length).decode("utf-8", "replace")
            if not self._authorized():
                self._json(401, {"error": "unauthorized"})
                return
            if self.path.rstrip("/") not in ("/mcp", ""):
                self._json(404, {"error": "not found"})
                return
            try:
                req = json.loads(raw or "{}")
            except ValueError:
                self._json(200, {"jsonrpc": "2.0", "id": None,
                                 "error": {"code": -32700,
                                           "message": "parse error"}})
                return
            buf = io.StringIO()
            _dispatch_and_write(server, req, buf)
            text = buf.getvalue().strip()
            if not text:  # notificacao
                self._json(202, {"status": "accepted"})
                return
            self._json(200, json.loads(text))

    return Handler


class McpServerError(ValueError):
    """Erro de configuracao do servidor MCP HTTP (fail-closed)."""


def build_server(server: McpServer, host: str = "127.0.0.1", port: int = 8765,
                 token: Optional[str] = None, no_auth: bool = False
                 ) -> Tuple["Any", str, bool]:
    """Monta o ``ThreadingHTTPServer`` HTTP com a POLITICA de autenticacao
    (Fase 23-E/F). Devolve ``(httpd, effective_token, auto_generated)``.

    ``build_http_handler`` (acima) continua o nivel MECANICO sem politica -
    usado diretamente pelos testes que querem um servidor sem token. Aqui e
    onde a autenticacao vira o PADRAO:

      - ``token`` explicito (``--token``/``PENTAGENT_MCP_TOKEN``) e sempre
        respeitado;
      - sem ``token`` e sem ``no_auth``: um token aleatorio e GERADO
        (``auto_generated=True`` no retorno - quem chama decide como
        anunciar, ``serve_http`` imprime no stderr);
      - bind fora de loopback EXIGE um token EXPLICITO - nunca o gerado
        automaticamente, nunca ``no_auth`` (fail-closed, mesma politica C4
        do viewer) - licao direta do FBI FLASH sobre o ARTEX;
      - ``no_auth=True`` so e aceito em loopback, e nunca e o default.
    """
    from http.server import ThreadingHTTPServer

    if no_auth and token:
        raise McpServerError(
            "--no-auth e --token sao mutuamente exclusivos")
    if not is_loopback(host) and not token:
        raise McpServerError(
            f"bind em {host!r} nao e loopback: exige --token/"
            "PENTAGENT_MCP_TOKEN explicito (fail-closed) - este servidor "
            "executa acoes reais (start_run/kill_run); ver o alerta do FBI "
            "sobre o ARTEX (consoles expostos sem autenticacao)")

    auto_generated = False
    effective_token = token or ""
    if not effective_token and not no_auth:
        effective_token = secrets.token_hex(24)
        auto_generated = True

    handler = build_http_handler(server, effective_token or None)
    httpd = ThreadingHTTPServer((host, port), handler)
    httpd.daemon_threads = True
    return httpd, effective_token, auto_generated


def serve_http(server: McpServer, host: str = "127.0.0.1", port: int = 8765,
               token: Optional[str] = None, no_auth: bool = False) -> int:
    httpd, effective_token, auto_generated = build_server(
        server, host, port, token, no_auth)
    print(f"[mcp] HTTP em http://{host}:{port}/mcp", file=sys.stderr, flush=True)
    if no_auth:
        print("[mcp] AVISO: autenticacao DESLIGADA explicitamente "
              "(--no-auth) - use so em loopback confiavel",
              file=sys.stderr, flush=True)
    elif auto_generated:
        print("[mcp] nenhum --token/PENTAGENT_MCP_TOKEN informado - "
              "autenticacao e o padrao (nunca opt-in), token gerado "
              f"automaticamente: {effective_token}", file=sys.stderr, flush=True)
        print(f"[mcp] use no header: Authorization: Bearer {effective_token}",
              file=sys.stderr, flush=True)
    else:
        print("[mcp] autenticacao: token configurado", file=sys.stderr, flush=True)
    try:
        httpd.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="pentagent-mcp",
        description="Servidor MCP do AI-Driven PentAgent (stdio ou HTTP).",
    )
    p.add_argument("--transport", choices=["stdio", "http"], default="stdio")
    p.add_argument("--host", default="127.0.0.1",
                   help="host do transporte HTTP (default: 127.0.0.1)")
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--runs-dir", default=None,
                   help="diretorio de runs (default: <projeto>/runs)")
    p.add_argument("--token", default=None,
                   help="token de autenticacao HTTP (default: env "
                        "PENTAGENT_MCP_TOKEN; sem nenhum dos dois, um token "
                        "e GERADO automaticamente - autenticacao e o padrao, "
                        "nunca opt-in)")
    p.add_argument("--no-auth", action="store_true",
                   help="desliga a autenticacao HTTP explicitamente (nunca "
                        "o default) - so aceito em bind loopback")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    server = McpServer(runs_dir=args.runs_dir)
    if args.transport == "http":
        token = args.token or os.environ.get("PENTAGENT_MCP_TOKEN")
        try:
            return serve_http(server, args.host, args.port, token,
                              no_auth=bool(args.no_auth))
        except McpServerError as e:
            print(f"[mcp] erro de configuracao: {e}", file=sys.stderr)
            return 2
    return serve_stdio(server)


if __name__ == "__main__":
    sys.exit(main())
