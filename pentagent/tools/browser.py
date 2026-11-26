"""
pentagent.tools.browser - Renderizacao de SPAs + login por navegador (Fase 6).

Backend selecionado pela variavel de ambiente ``PENTAGENT_BROWSER``:

  - ``playwright``: Chromium HEADLESS (opcional). Requer no host/VPS:
        pip install playwright
        python -m playwright install --with-deps chromium
    (o navegador NAO e instalado automaticamente por este projeto);
  - ``static`` (fallback deterministico, SEM navegador): baixa a casca HTML
    da SPA e extrai as ROTAS DE API embutidas no JavaScript
    (``fetch``/``axios``/``XMLHttpRequest``/constantes de URL). Isso permite
    testar o backend de uma SPA offline com ``auth_login``/``browser_login``
    + ``http_request``, sem depender de Chromium.

Valor ausente/invalido -> ``auto``: usa ``playwright`` quando importavel,
caso contrario degrada para ``static`` (informando no proprio resultado).

Headless e o padrao; ``PENTAGENT_BROWSER_HEADLESS=0`` habilita modo com
janela (util em desktop, nunca em VPS sem display).

Seguranca: ``browser_login`` submete credenciais -> risco CAUTION no Guard
(passa pela porta de aprovacao humana), igual a ``auth_login``.
"""
from __future__ import annotations

import importlib.util
import os
import re
import shlex
from typing import Dict, List, Optional
from urllib.parse import urljoin, urlparse

import httpx

from pentagent.tools.auth import auth_login_cli
from pentagent.tools.session import SESSION
from pentagent.tools.useragent import user_agent

# --------------------------------------------------------------------------- #
# Descoberta de rotas de API em codigo JavaScript/HTML (heuristica de SPA)
_ROUTE_PATTERNS = [
    r"""fetch\s*\(\s*['"`]([^'"`]+)['"`]""",
    r"""axios\s*\.\s*\w+\s*\(\s*['"`]([^'"`]+)['"`]""",
    r"""\.open\s*\(\s*['"`]\w+['"`]\s*,\s*['"`]([^'"`]+)['"`]""",
    r"""(?:url|endpoint|action|host|API_[A-Za-z_]*)\s*[:=]\s*['"`]([^'"`]+)['"`]""",
    r"""['"`](/(?:api|rest|graphql|v\d)[^'"`\s]*)['"`]""",
]
_SCRIPT_RE = re.compile(r"""<script[^>]*\bsrc\s*=\s*["']([^"']+)["']""", re.I)
_INLINE_JS_RE = re.compile(r"<script[^>]*>(.*?)</script>", re.I | re.S)
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_JSON_TYPE = ("application/json", "text/json", "application/problem+json")

_LOGIN_ROUTE_HINTS = ("login", "signin", "sign-in", "auth", "session", "token")


def backend_requested() -> str:
    """Backend pedido por ``PENTAGENT_BROWSER`` (default ``auto``)."""
    val = (os.environ.get("PENTAGENT_BROWSER") or "auto").strip().lower()
    return val if val in ("playwright", "static", "auto") else "auto"


def headless() -> bool:
    return (os.environ.get("PENTAGENT_BROWSER_HEADLESS") or "1").strip() not in (
        "0", "false", "no", "nao")


def playwright_available() -> bool:
    """True se o pacote playwright estiver instalado (sem abrir navegador)."""
    try:
        return importlib.util.find_spec("playwright") is not None
    except (ImportError, ValueError):
        return False


def resolve_backend() -> str:
    """Backend efetivamente usado: ``playwright`` ou ``static``."""
    req = backend_requested()
    if req == "static":
        return "static"
    if playwright_available():
        return "playwright"
    return "static"


def backend_note() -> str:
    """Nota de degradacao quando playwright foi pedido mas nao existe."""
    if backend_requested() == "playwright" and not playwright_available():
        return ("(playwright nao instalado neste host: usando backend 'static' "
                "- instale com 'pip install playwright && python -m playwright "
                "install --with-deps chromium')")
    return ""


# --------------------------------------------------------------------------- #
# Extracao de rotas de API (funciona com ou sem navegador)
def extract_api_routes(text: str, base: str = "") -> List[str]:
    """Extrai rotas de API/back-end citadas no HTML/JS de uma SPA."""
    base_origin = ""
    if base:
        p = urlparse(base)
        base_origin = f"{p.scheme}://{p.netloc}" if p.scheme and p.netloc else ""

    found: List[str] = []
    for pat in _ROUTE_PATTERNS:
        for raw in re.findall(pat, text or "", re.I):
            candidate = raw.strip().strip("'\"`")
            if not candidate or candidate.startswith(("data:", "javascript:",
                                                      "#", "mailto:")):
                continue
            url = urljoin(base, candidate) if base else candidate
            if base_origin and urlparse(url).netloc and \
                    f"{urlparse(url).scheme}://{urlparse(url).netloc}" != base_origin:
                continue  # ignora chamadas para terceiros
            if url not in found:
                found.append(url)
    return found


def _script_srcs(html: str, base: str) -> List[str]:
    out = []
    for src in _SCRIPT_RE.findall(html or ""):
        url = urljoin(base, src.strip())
        if url not in out:
            out.append(url)
    return out


def login_routes(routes: List[str]) -> List[str]:
    """Rotas candidatas a endpoint de autenticacao (heuristica de nome)."""
    return [r for r in routes
            if any(h in r.lower() for h in _LOGIN_ROUTE_HINTS)]


def _http_get(url: str, timeout: float, headers: Optional[dict] = None):
    hdrs = {"User-Agent": user_agent(), **SESSION.headers_for(url)}
    if headers:
        hdrs.update({str(k): str(v) for k, v in headers.items()})
    with httpx.Client(timeout=timeout, follow_redirects=True, verify=False,
                      headers=hdrs) as c:
        return c.get(url)


# --------------------------------------------------------------------------- #
# Renderizacao estatica (fallback sem Chromium)
def static_render(url: str, timeout: float = 15.0) -> Dict[str, object]:
    """Baixa a SPA e extrai titulo, scripts, rotas de API e cookies."""
    r = _http_get(url, timeout)
    html = r.text or ""
    scripts = _script_srcs(html, url)
    js_blobs = [html] + [_http_get(s, timeout).text for s in scripts[:5]
                         if s.endswith(".js")]
    routes: List[str] = []
    for blob in js_blobs:
        for route in extract_api_routes(blob, url):
            if route not in routes:
                routes.append(route)
    title = (_TITLE_RE.search(html).group(1).strip()
             if _TITLE_RE.search(html) else "")
    return {"status": r.status_code, "title": title, "scripts": scripts,
            "routes": routes, "html": html,
            "cookies": {str(k): str(v) for k, v in r.cookies.items()}}


# --------------------------------------------------------------------------- #
# Renderizacao com Chromium headless (playwright, opcional)
def playwright_render(url: str, wait_ms: int = 800, click: str = "",
                      fill: str = "", timeout: float = 20.0) -> Dict[str, object]:
    """Renderiza com Chromium headless; levanta RuntimeError se indisponivel."""
    from playwright.sync_api import sync_playwright  # import tardio (opcional)

    info: Dict[str, object] = {"status": None, "title": "", "scripts": [],
                               "routes": [], "html": "", "cookies": {},
                               "backend": "playwright"}
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=headless())
        ctx = browser.new_context(ignore_https_errors=True)
        page = ctx.new_page()
        resp = page.goto(url, wait_until="networkidle",
                         timeout=int(timeout * 1000))
        info["status"] = resp.status if resp else None
        if fill:
            sel, _, val = fill.partition("=")
            if sel and val:
                page.fill(sel, val)
        if click:
            page.click(click)
            page.wait_for_load_state("networkidle", timeout=int(timeout * 1000))
        if wait_ms:
            page.wait_for_timeout(wait_ms)
        html = page.content()
        info["html"] = html
        info["title"] = (page.title() or "").strip()
        info["routes"] = extract_api_routes(html, url)
        info["cookies"] = {c["name"]: c["value"]
                           for c in ctx.cookies() if c.get("name")}
        browser.close()
    return info


def render(url: str, wait_ms: int = 800, timeout: float = 15.0) -> Dict[str, object]:
    """Renderiza a pagina com o backend resolvido (playwright -> static)."""
    if resolve_backend() == "playwright":
        try:
            return playwright_render(url, wait_ms=wait_ms, timeout=timeout)
        except Exception as e:  # navegador ausente/quebrado -> degrada
            data = static_render(url, timeout)
            data["backend"] = "static"
            data["note"] = f"(playwright falhou: {type(e).__name__}: {e})"
            return data
    data = static_render(url, timeout)
    data["backend"] = "static"
    if backend_note():
        data["note"] = backend_note()
    return data


# --------------------------------------------------------------------------- #
# Tools nativas (texto citavel, formato estavel para parse_output)
def browser_cli(args: str, timeout: float = 20.0) -> str:
    """``browser <url> [--wait ms]`` (render de SPA; somente leitura)."""
    toks = shlex.split((args or "").strip())
    if not toks:
        return "[erro] uso: browser <url> [--wait ms]"
    url = toks[0]
    if not url.startswith(("http://", "https://")):
        return f"[erro] URL sem esquema: {url}"
    wait_ms = 800
    if "--wait" in toks:
        i = toks.index("--wait")
        if i + 1 < len(toks) and toks[i + 1].isdigit():
            wait_ms = int(toks[i + 1])
    try:
        data = render(url, wait_ms=wait_ms, timeout=timeout)
    except httpx.HTTPError as e:
        return f"[erro nativo] browser: {type(e).__name__}: {e}"

    routes = list(data.get("routes") or [])
    lines = [
        f"browser: url={url} backend={data.get('backend', 'static')}",
        f"  status: HTTP {data.get('status')}",
        f"  titulo: {data.get('title') or '-'}",
        f"  rotas_api: {', '.join(routes) or '-'}",
        f"  scripts: {', '.join(list(data.get('scripts') or [])) or '-'}",
        f"  cookies: {'; '.join(f'{k}={v}' for k, v in (data.get('cookies') or {}).items()) or '-'}",
    ]
    for key in ("note",):
        if data.get(key):
            lines.append(f"  aviso: {data[key]}")
    return "\n".join(lines)


def _api_login(url: str, user: str, password: str, route: str,
               timeout: float = 15.0) -> Dict[str, object]:
    """Fallback SPA: POST JSON nas rotas candidatas de login."""
    payloads = [{"username": user, "password": password},
                {"user": user, "pass": password},
                {"email": user, "password": password}]
    last: Dict[str, object] = {"status": None, "cookies": {}, "route": route}
    with httpx.Client(timeout=timeout, follow_redirects=True, verify=False,
                      headers={"User-Agent": user_agent()}) as client:
        for body in payloads:
            r = client.post(route, json=body)
            last = {"status": r.status_code, "route": route,
                    "cookies": {str(k): str(v) for k, v in client.cookies.items()}}
            if r.status_code < 400 and client.cookies:
                return last
    return last


def browser_login_cli(args: str, timeout: float = 20.0) -> str:
    """``browser_login <url> --user U --pass P [--user-selector S]
       [--pass-selector S] [--submit-selector S] [--check URL]``.

    Com playwright: preenche e submete o formulario no navegador headless.
    Sem playwright (static): usa o formulario HTML (mesma logica de
    ``auth_login``) e, se nao houver form, tenta o endpoint de API de login
    detectado no JavaScript da SPA (POST JSON).
    """
    toks = shlex.split((args or "").strip())
    if not toks:
        return "[erro] uso: browser_login <url> --user U --pass P"
    url = toks[0]
    if not url.startswith(("http://", "https://")):
        return f"[erro] URL sem esquema: {url}"
    opts: Dict[str, str] = {}
    i = 1
    while i < len(toks):
        if toks[i].startswith("--") and i + 1 < len(toks):
            opts[toks[i][2:].replace("-", "_").lower()] = toks[i + 1]
            i += 2
            continue
        i += 1
    user = opts.get("user") or opts.get("username") or ""
    password = opts.get("pass") or opts.get("password") or ""
    if not user or not password:
        return "[erro] informe --user e --pass (credenciais do alvo autorizado)"

    note = backend_note()
    routes: List[str] = []
    cookies: Dict[str, str] = {}
    status: Optional[int] = None
    mode = "form"
    title = ""

    if resolve_backend() == "playwright":
        try:
            cur = auth_login_cli(
                f"{url} --user {shlex.quote(user)} --pass {shlex.quote(password)}"
                + (f" --check {shlex.quote(opts['check'])}" if opts.get("check") else ""),
                timeout=timeout)
            page = playwright_render(url, timeout=timeout)
            cookies = dict(SESSION.cookies_for(url) or page.get("cookies") or {})
            status = page.get("status")
            routes = list(page.get("routes") or [])
            title = str(page.get("title") or "")
            mode = "playwright+form" if cookies else "playwright"
            if not cookies and "login: OK" not in cur:
                return ("browser_login: url=" + url + f" usuario={user} "
                        f"backend=playwright login=FALHOU\n"
                        f"  status: HTTP {status}\n"
                        f"  cookies: {'; '.join(f'{k}={v}' for k, v in cookies.items()) or '-'}\n"
                        "  login: FALHOU")
        except Exception as e:
            note = note or f"(playwright falhou: {type(e).__name__}: {e})"
            mode = "static"

    if mode.startswith("static") or not cookies:
        # 1) tentativa por formulario HTML (compativel com auth_login)
        cur = auth_login_cli(
            f"{url} --user {shlex.quote(user)} --pass {shlex.quote(password)}",
            timeout=timeout)
        cookies = dict(SESSION.cookies_for(url))
        m = re.search(r"^\s*status:\s*HTTP\s*(\d+)", cur, re.M)
        status = int(m.group(1)) if m else None
        if cookies:
            mode = "static-form"
        else:
            # 2) tentativa por API de login detectada no JS da SPA
            try:
                page = static_render(url, timeout)
            except httpx.HTTPError as e:
                return f"[erro nativo] browser_login: {type(e).__name__}: {e}"
            routes = list(page.get("routes") or [])
            status = int(page.get("status") or 0) or status
            title = str(page.get("title") or "")
            candidates = login_routes(routes) or [r for r in routes
                                                 if "login" in r.lower()]
            for route in candidates:
                res = _api_login(url, user, password, str(route), timeout=timeout)
                if res.get("cookies"):
                    cookies = dict(res.get("cookies") or {})
                    status = res.get("status")
                    mode = f"static-api ({route})"
                    break

    check_status: Optional[int] = None
    if opts.get("check") and cookies:
        try:
            r = _http_get(opts["check"], timeout, headers={
                "Cookie": "; ".join(f"{k}={v}" for k, v in cookies.items())})
            check_status = r.status_code
        except httpx.HTTPError:
            check_status = None

    if cookies:
        SESSION.add(url, cookies=cookies, headers={})

    ok = bool(cookies) and (check_status or 0) != 401 and (status or 0) < 400
    lines = [
        f"browser_login: url={url} usuario={user} backend={resolve_backend()} "
        f"modo={mode}",
        f"  titulo: {title or '-'}",
        f"  rotas_api: {', '.join(routes) or '-'}",
        f"  status: HTTP {status}",
        f"  cookies: {'; '.join(f'{k}={v}' for k, v in cookies.items()) or '-'}",
        f"  login: {'OK' if ok else 'FALHOU'}",
    ]
    if opts.get("check"):
        lines.append(f"  check: {opts['check']} -> HTTP {check_status}")
    if note:
        lines.append(f"  aviso: {note}")
    return "\n".join(lines)


def parse_browser(text: str) -> Dict[str, object]:
    """Parser de ``browser`` (rotas de API, status, titulo) para o grafo."""
    out: Dict[str, object] = {"url": "", "status": None, "title": "",
                              "routes": [], "backend": ""}
    m = re.search(r"browser:\s*url=(\S+)\s+backend=(\S+)", text or "")
    if m:
        out["url"] = m.group(1)
        out["backend"] = m.group(2)
    m = re.search(r"^\s*status:\s*HTTP\s*(\d+)", text or "", re.M)
    if m:
        out["status"] = int(m.group(1))
    m = re.search(r"^\s*titulo:\s*(.+)$", text or "", re.M)
    if m and m.group(1).strip() != "-":
        out["title"] = m.group(1).strip()
    m = re.search(r"^\s*rotas_api:\s*(.+)$", text or "", re.M)
    if m and m.group(1).strip() != "-":
        out["routes"] = [r.strip() for r in m.group(1).split(",") if r.strip()]
    return out


def parse_browser_login(text: str) -> Dict[str, object]:
    """Parser de ``browser_login`` (mesmo formato de ``auth_login``)."""
    out: Dict[str, object] = {"url": "", "username": "", "cookies": {},
                              "login": "", "status": None, "backend": "",
                              "routes": []}
    m = re.search(r"browser_login:\s*url=(\S+)\s+usuario=(\S+)\s+backend=(\S+)",
                  text or "")
    if m:
        out["url"], out["username"], out["backend"] = m.group(1), m.group(2), m.group(3)
    m = re.search(r"^\s*status:\s*HTTP\s*(\d+)", text or "", re.M)
    if m:
        out["status"] = int(m.group(1))
    m = re.search(r"^\s*cookies:\s*(.+)$", text or "", re.M)
    if m and m.group(1).strip() != "-":
        cookies = {}
        for pair in m.group(1).split(";"):
            if "=" in pair:
                k, v = pair.split("=", 1)
                cookies[k.strip()] = v.strip()
        out["cookies"] = cookies
    m = re.search(r"^\s*login:\s*(OK|FALHOU)", text or "", re.M)
    if m:
        out["login"] = m.group(1)
    m = re.search(r"^\s*rotas_api:\s*(.+)$", text or "", re.M)
    if m and m.group(1).strip() != "-":
        out["routes"] = [r.strip() for r in m.group(1).split(",") if r.strip()]
    return out
