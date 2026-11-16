"""
pentagent.reporting.viewer - WEB VIEWER LOCAL, read-only (Fase 14 / P2.3).

Objetivo: visualizar o que JA existe em `runs/` (audit.jsonl, state.json) sem
nuvem, sem CDN e sem websockets - apenas HTML/SVG/CSS embutidos, servidos em
loopback. Nenhum schema novo e persistido: tudo aqui e uma VIEW derivada.

Guardrails (todos verificados em tests/test_p2_viewer.py):

  * C1 - nada de credencial na UI: todo dado passa por `redact_obj` (P1.1) antes
    de ser renderizado ou serializado.
  * C2 - estritamente READ-ONLY: so responde GET. Nao existe start_run, kill nem
    aprovacao aqui (isso vive no MCP server, com auth por token). Metodo != GET
    -> 405.
  * C3 - sem path traversal: `run_id` e validado contra a lista de runs
    conhecidos; nunca e concatenado direto no caminho. Desconhecido -> 404.
  * C4 - exposicao de rede: bind em 127.0.0.1 por padrao. Bind externo exige
    `--token` explicito (fail-closed, nunca silencioso).

Custo: o projeto nao tem tabela de precos configurada, entao NAO inventamos um
valor em BRL - `cost.brl` fica `None` com o motivo explicito (`basis`), e apenas
`llm_calls` (contagem real do audit.jsonl) e reportado.
"""
from __future__ import annotations

import ipaddress
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import parse_qs, unquote, urlparse

from pentagent.reporting import timing as _timing
from pentagent.safety import confidence as _confidence
from pentagent.safety.redact import redact_obj

_HTML_ESCAPE = {"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}
_RUN_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8787


class ViewerError(ValueError):
    """Erro de configuracao do viewer (fail-closed)."""


# --------------------------------------------------------------------------- #
# Helpers
def _esc(text) -> str:
    """Escapa texto para HTML (defesa em profundidade contra XSS de dado cru)."""
    s = "" if text is None else str(text)
    return "".join(_HTML_ESCAPE.get(c, c) for c in s)


def is_loopback(host: str) -> bool:
    """True se o host de bind e loopback (nao expoe na rede)."""
    h = (host or "").strip().lower()
    if h in ("localhost", ""):
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _runs_dir(runs_dir) -> Path:
    return Path(runs_dir if runs_dir else Path(__file__).resolve().parent.parent.parent / "runs")


def known_runs(runs_dir=None) -> List[str]:
    """Ids de runs que existem em disco (dirs com state.json). Ordenado."""
    base = _runs_dir(runs_dir)
    if not base.exists():
        return []
    out = [p.name for p in base.iterdir()
           if p.is_dir() and not p.name.startswith(".")
           and (p / "state.json").exists()]
    return sorted(out)


def resolve_run_id(run_id: str, runs_dir=None) -> Optional[str]:
    """Valida `run_id` contra a lista conhecida (C3). None = nao encontrado.

    Nunca montamos caminho com o valor cru do pedido: so ids que existem na
    listagem de disco passam.
    """
    rid = unquote(run_id or "").strip()
    if not _RUN_ID_RE.match(rid):
        return None
    return rid if rid in set(known_runs(runs_dir)) else None


def _read_events(run_path: Path) -> List[dict]:
    p = run_path / "audit.jsonl"
    if not p.exists():
        return []
    out: List[dict] = []
    for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return out


def _load_state(run_path: Path):
    from pentagent.memory import RunState
    p = run_path / "state.json"
    if not p.exists():
        return None
    try:
        return RunState.load(p)
    except Exception:
        return None


# --------------------------------------------------------------------------- #
# View derivada (em memoria, read-only)
def run_summary(run_id: str, runs_dir=None) -> Optional[dict]:
    """Monta o JSON derivado do run. None se o run nao existir (ou id invalido)."""
    rid = resolve_run_id(run_id, runs_dir)
    if rid is None:
        return None
    base = _runs_dir(runs_dir)
    run_path = base / rid
    state = _load_state(run_path)
    events = _read_events(run_path)

    findings = list(getattr(state, "findings", []) or [])
    by_sev: Dict[str, int] = {}
    for f in findings:
        sev = getattr(f, "severity", "Info") or "Info"
        by_sev[sev] = by_sev.get(sev, 0) + 1

    t = _timing.audit_timing(events)
    eff = _timing.efficiency(t, _timing.load_baseline())

    llm_calls = sum(1 for e in events if e.get("event") == "llm_call")

    summary = {
        "run_id": rid,
        "mode": getattr(state, "mode", "") if state else "",
        "created": getattr(state, "created", "") if state else "",
        "targets": list(getattr(state, "targets", []) or []) if state else [],
        "done": bool(getattr(state, "done", False)) if state else False,
        "phase_status": dict(getattr(state, "phase_status", {}) or {}) if state else {},
        "findings": {
            "total": len(findings),
            "by_severity": by_sev,
            "by_confidence": _confidence.bands_summary(findings),
            "items": [
                {
                    "id": getattr(f, "id", ""),
                    "title": getattr(f, "title", ""),
                    "severity": getattr(f, "severity", ""),
                    "status": getattr(f, "status", ""),
                    "target": getattr(f, "target", ""),
                    "confidence": getattr(f, "confidence", 0.0),
                    "confidence_band": getattr(f, "confidence_band", ""),
                    "verified": bool(getattr(f, "evidence_verified", False)),
                }
                for f in findings
            ],
        },
        # Custo: sem tabela de precos configurada -> nao inventamos BRL.
        "cost": {
            "brl": None,
            "llm_calls": llm_calls,
            "basis": "sem tabela de preco configurada (apenas contagem de chamadas)",
        },
        "timing": {
            "total_s": t["total_s"],
            "tool_s": t["tool_s"],
            "decision_s": t["decision_s"],
            "phase_tool_s": dict(t["phase_tool_s"]),
            "executed": t["executed"],
            "speedup": eff["factor"],
            "manual_hours": eff["manual_hours"],
        },
        "events": len(events),
    }
    # C1: redacao P1.1 em TODO o payload derivado antes de sair para a UI.
    return redact_obj(summary)


def run_timing(run_id: str, runs_dir=None) -> Optional[dict]:
    """Bloco de tempo do P4 para a UI (`GET /api/run/<id>/timing`)."""
    s = run_summary(run_id, runs_dir)
    return s["timing"] if s else None


# --------------------------------------------------------------------------- #
# Render (HTML + SVG inline, CSS embutido - sem CDN)
_CSS = (
    "body{font-family:system-ui,Segoe UI,Arial,sans-serif;margin:2rem;"
    "background:#0f1419;color:#e6e6e6}"
    "h1{font-size:1.4rem} h2{font-size:1.1rem;margin-top:1.6rem}"
    "table{border-collapse:collapse;width:100%;margin:.6rem 0}"
    "th,td{border:1px solid #2a3540;padding:.35rem .6rem;text-align:left;"
    "font-size:.9rem} th{background:#1b2733}"
    "a{color:#5cc8ff;text-decoration:none} a:hover{text-decoration:underline}"
    ".muted{color:#8b98a5;font-size:.85rem}"
    ".pill{display:inline-block;padding:.1rem .5rem;border-radius:9px;"
    "background:#1b2733;border:1px solid #2a3540;font-size:.8rem;margin-right:.3rem}"
    "code{background:#1b2733;padding:.1rem .3rem;border-radius:4px}"
)


def _bar(frac: float, width: int = 220) -> str:
    """SVG inline simples para a barra de progresso (sem bibliotecas)."""
    f = max(0.0, min(1.0, float(frac)))
    filled = int(f * width)
    return (
        f'<svg width="{width}" height="12" role="img" '
        f'aria-label="progresso">'
        f'<rect width="{width}" height="12" fill="#1b2733" rx="6"/>'
        f'<rect width="{filled}" height="12" fill="#5cc8ff" rx="6"/></svg>')


def render_index(runs_dir=None) -> str:
    """Pagina `/` - indice de runs conhecidos."""
    ids = known_runs(runs_dir)
    rows = []
    for rid in ids:
        s = run_summary(rid, runs_dir) or {}
        n = s.get("findings", {}).get("total", 0)
        mode = s.get("mode", "")
        created = s.get("created", "")
        rows.append(
            f'<tr><td><a href="/run/{_esc(rid)}">{_esc(rid)}</a></td>'
            f'<td>{_esc(mode)}</td><td>{_esc(created)}</td>'
            f'<td>{_esc(n)}</td></tr>')
    body = ("<p class='muted'>Viewer local read-only. Nenhum dado e enviado "
            "para fora desta maquina.</p>"
            "<table><tr><th>Run</th><th>Modo</th><th>Criado</th>"
            "<th>Achados</th></tr>" + "".join(rows) + "</table>")
    if not rows:
        body += "<p class='muted'>Nenhum run encontrado nesta pasta.</p>"
    return _page("Runs", body)


def render_run(summary: dict) -> str:
    """Pagina `/run/<id>` - detalhe do run (fases, achados, tempo)."""
    if not summary:
        return _page("Nao encontrado", "<p>Run nao encontrado.</p>")
    rid = summary.get("run_id", "")
    phases = summary.get("phase_status", {}) or {}
    done = sum(1 for v in phases.values() if str(v) in ("concluida", "done", "ok"))
    total = len(phases) or 1

    parts: List[str] = []
    parts.append(f"<h1>Run <code>{_esc(rid)}</code></h1>")
    parts.append(
        f"<p class='muted'>modo={_esc(summary.get('mode',''))} | "
        f"criado={_esc(summary.get('created',''))} | "
        f"eventos={_esc(summary.get('events',0))} | "
        f"terminado={'sim' if summary.get('done') else 'nao'}</p>")

    # fases ---------------------------------------------------------------- #
    parts.append("<h2>Progresso por fase</h2>")
    parts.append(_bar(done / total))
    rows = "".join(
        f"<tr><td>{_esc(p)}</td><td>{_esc(st)}</td></tr>"
        for p, st in phases.items())
    parts.append("<table><tr><th>Fase</th><th>Status</th></tr>"
                 + (rows or "<tr><td colspan=2 class='muted'>sem fases "
                           "registradas</td></tr>") + "</table>")

    # achados -------------------------------------------------------------- #
    f = summary.get("findings", {})
    parts.append("<h2>Achados</h2>")
    parts.append(f"<p>total=<b>{_esc(f.get('total',0))}</b> "
                 + "".join(f"<span class='pill'>{_esc(k)}={_esc(v)}</span>"
                           for k, v in (f.get("by_severity") or {}).items())
                 + "".join(f"<span class='pill'>{_esc(k)}={_esc(v)}</span>"
                           for k, v in (f.get("by_confidence") or {}).items())
                 + "</p>")
    items = f.get("items") or []
    rows = "".join(
        f"<tr><td>{_esc(i.get('id'))}</td><td>{_esc(i.get('title'))}</td>"
        f"<td>{_esc(i.get('severity'))}</td><td>{_esc(i.get('status'))}</td>"
        f"<td>{_esc(i.get('confidence_band'))}</td>"
        f"<td>{'sim' if i.get('verified') else 'nao'}</td></tr>"
        for i in items)
    parts.append("<table><tr><th>ID</th><th>Titulo</th><th>Sev</th>"
                 "<th>Status</th><th>Confianca</th><th>Verificado</th></tr>"
                 + (rows or "<tr><td colspan=6 class='muted'>sem achados</td>"
                           "</tr>") + "</table>")

    # tempo (P4) ----------------------------------------------------------- #
    t = summary.get("timing", {})
    parts.append("<h2>Ganho de eficiencia (tempo)</h2>")
    speedup = t.get("speedup")
    parts.append(
        f"<p>tempo total=<b>{_esc(t.get('total_s'))}</b> s | "
        f"ferramenta={_esc(t.get('tool_s'))} s | "
        f"decisao={_esc(t.get('decision_s'))} s | "
        f"manual={_esc(t.get('manual_hours'))} h | "
        f"speedup={_esc(speedup) if speedup is not None else 'nao calculavel'}</p>")
    parts.append("<p class='muted'>Os tempos vem do <code>audit.jsonl</code>; a "
                 "baseline manual e declarada pelo operador, nao estimada pelo "
                 "LLM.</p>")

    # custo ---------------------------------------------------------------- #
    c = summary.get("cost", {})
    parts.append("<h2>Custo</h2>")
    brl = c.get("brl")
    parts.append(f"<p>chamadas LLM=<b>{_esc(c.get('llm_calls'))}</b> | "
                 f"BRL={_esc(brl) if brl is not None else 'nao calculado'}</p>")
    parts.append(f"<p class='muted'>{_esc(c.get('basis',''))}</p>")

    refresh = None if summary.get("done") else 5
    return _page(f"Run {rid}", "".join(parts), auto_refresh_s=refresh)


def _page(title: str, body: str, auto_refresh_s: Optional[int] = None) -> str:
    # Fase 22: auto-refresh so para runs EM ANDAMENTO (meta refresh simples,
    # sem JS/websocket - o viewer so re-le os arquivos que ja existem em
    # disco a cada carga). None/0 = sem refresh (pagina estatica).
    refresh_tag = (f"<meta http-equiv='refresh' content='{int(auto_refresh_s)}'>"
                  if auto_refresh_s else "")
    return (
        "<!doctype html><html lang='pt-br'><head><meta charset='utf-8'>"
        f"{refresh_tag}"
        f"<title>PentAgent Viewer - {_esc(title)}</title>"
        f"<style>{_CSS}</style></head><body>"
        "<p class='muted'><a href='/'>&larr; runs</a></p>"
        f"{body}"
        "<p class='muted'>read-only | loopback | dados redigidos (P1.1)"
        + (" | atualiza a cada "
           f"{int(auto_refresh_s)}s (run em andamento)" if auto_refresh_s else "")
        + "</p>"
        "</body></html>")


# --------------------------------------------------------------------------- #
# HTTP (read-only)
def _json_bytes(obj) -> bytes:
    return json.dumps(obj, ensure_ascii=False).encode("utf-8")


class ViewerHandler(BaseHTTPRequestHandler):
    """Handler read-only. `runs_dir`/`token` sao atributos de classe."""

    runs_dir = None
    token = ""
    server_version = "PentAgentViewer/1.0"

    # -- infra ---------------------------------------------------------- #
    def log_message(self, fmt, *args):  # silencia o log padrao no stderr
        return

    def _send(self, code: int, body: bytes, ctype: str = "text/html; charset=utf-8"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _authorized(self, query: dict) -> bool:
        if not self.token:
            return True
        given = self.headers.get("X-Pentagent-Token") or ""
        if not given:
            vals = query.get("token") or []
            given = vals[0] if vals else ""
        return given == self.token

    # -- rotas ---------------------------------------------------------- #
    def do_GET(self):  # noqa: N802 (API do BaseHTTPRequestHandler)
        u = urlparse(self.path)
        path = u.path.rstrip("/") or "/"
        query = parse_qs(u.query)

        if not self._authorized(query):
            self._send(401, b"unauthorized", "text/plain; charset=utf-8")
            return

        if path == "/":
            self._send(200, render_index(self.runs_dir).encode("utf-8"))
            return

        m_run = re.fullmatch(r"/run/([^/]+)", path)
        if m_run:
            s = run_summary(m_run.group(1), self.runs_dir)
            if s is None:
                self._send(404, b"run nao encontrado",
                           "text/plain; charset=utf-8")
                return
            self._send(200, render_run(s).encode("utf-8"))
            return

        m_api_t = re.fullmatch(r"/api/run/([^/]+)/timing", path)
        if m_api_t:
            d = run_timing(m_api_t.group(1), self.runs_dir)
            if d is None:
                self._send(404, b'{"error":"run nao encontrado"}',
                           "application/json")
                return
            self._send(200, _json_bytes(d), "application/json")
            return

        m_api = re.fullmatch(r"/api/run/([^/]+)", path)
        if m_api:
            d = run_summary(m_api.group(1), self.runs_dir)
            if d is None:
                self._send(404, b'{"error":"run nao encontrado"}',
                           "application/json")
                return
            self._send(200, _json_bytes(d), "application/json")
            return

        self._send(404, b"nao encontrado", "text/plain; charset=utf-8")

    def _readonly(self):
        self._send(405, b"viewer e read-only (apenas GET)",
                   "text/plain; charset=utf-8")

    do_POST = do_PUT = do_DELETE = do_PATCH = _readonly


def build_server(runs_dir=None, host: str = DEFAULT_HOST, port: int = DEFAULT_PORT,
                 token: str = "") -> Tuple[ThreadingHTTPServer, str]:
    """Cria o servidor HTTP local. Retorna (server, host).

    C4: bind fora do loopback EXIGE token explicito - nunca expomos a rede em
    silencio.
    """
    if not is_loopback(host) and not token:
        raise ViewerError(
            f"bind em {host!r} nao e loopback: exige --token explicito "
            "(fail-closed)")
    token = token or ""

    handler = type("_BoundViewerHandler", (ViewerHandler,), {
        "runs_dir": _runs_dir(runs_dir),
        "token": token,
    })
    server = ThreadingHTTPServer((host, port), handler)
    server.daemon_threads = True
    return server, host


def serve(runs_dir=None, host: str = DEFAULT_HOST, port: int = DEFAULT_PORT,
          token: str = "") -> int:
    """Sobe o viewer (bloqueante). Retorna 0 ao encerrar."""
    server, bound = build_server(runs_dir=runs_dir, host=host, port=port,
                                 token=token)
    print(f"PentAgent viewer (read-only) em http://{bound}:{port}  "
          f"[runs-dir={_runs_dir(runs_dir)}]")
    if not is_loopback(host):
        print("AVISO: bind nao-loopback; protegido por token.")
    print("Ctrl+C para encerrar.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0
