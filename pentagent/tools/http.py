"""
pentagent.tools.http - Probe HTTP e descoberta de conteudo (nativos python).

Implementados com httpx para funcionar em qualquer plataforma (Windows/macOS/
Linux) sem depender de binarios externos. Seguros por design: apenas GET.
"""
from __future__ import annotations

import concurrent.futures as cf
import re
import secrets
from html.parser import HTMLParser as _HTMLParser
from typing import List, Optional
from urllib.parse import urlparse, urljoin

from pentagent.tools.session import SESSION
from pentagent.tools.httpclient import HttpClient, HttpClientError
from pentagent.safety.throttle import THROTTLE

# Fase 13: teto de entradas vindas de uma wordlist externa (bounding)
MAX_WORDLIST_PATHS = 5000

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.S)

COMMON_PATHS = [
    "robots.txt", "admin", "admin/", "administrator", "api", "api/v1",
    "api/users", "backup.zip", "backup.tar.gz", "backup", "backups",
    "config", "config.php", "console", "dashboard", "db", "debug",
    "downloads", "download", ".env", ".git", ".git/config", "htaccess",
    ".htaccess", "images", "img", "index.html", "index.php", "info.php",
    "install", "jenkins", "login", "logout", "manager", "panel",
    "phpinfo.php", "phpmyadmin", "readme.txt", "secret", "secrets",
    "server-status", "setup", "sitemap.xml", "src", "static", "swagger",
    "swagger.json", "test", "tmp", "uploads", "users", "wp-admin",
    "wp-login.php", ".well-known/security.txt", "security.txt",
    "actuator", "actuator/health", "cgi-bin", "web.xml", "errors",
    "error_log", "logs", "notes.txt", "users.json", "flag", "flag.txt",
]


# --------------------------------------------------------------------------- #
def http_probe(urls: List[str], timeout: float = 10.0,
               headers: Optional[dict] = None) -> str:
    """Probe de uma ou mais URLs. Retorna tabela: status/server/title/len.

    Fase 6: cookies/headers de sessao ja obtidos (auth_login) sao injetados
    automaticamente por origem; ``headers`` explicito tem prioridade.
    """
    results = []
    with HttpClient(timeout=timeout, follow_redirects=False, verify=False) as client:
        for url in urls:
            url = url.strip()
            if not url:
                continue
            req_headers = dict(SESSION.headers_for(url))
            if headers:
                req_headers.update({str(k): str(v) for k, v in headers.items()})
            try:
                THROTTLE.wait(url)
                r = client.get(url, headers=req_headers or None)
                THROTTLE.observe(url, r.status_code)
                title = ""
                m = TITLE_RE.search(r.text[:50_000])
                if m:
                    title = " ".join(m.group(1).split())[:100]
                server = r.headers.get("server", "-")
                location = r.headers.get("location", "")
                results.append(
                    f"{url} -> HTTP {r.status_code} | server={server} | "
                    f"len={len(r.content)} | title={title!r}"
                    + (f" | redirect-> {location}" if location else "")
                )
                if r.status_code in (301, 302, 307, 308):
                    target = urljoin(url, location)
                    results.append(f"  seguindo: {target}")
            except HttpClientError as e:
                results.append(f"{url} -> ERRO: {type(e).__name__}: {e}")
    return "\n".join(results) if results else "nenhuma URL validada"


# --------------------------------------------------------------------------- #
def dirfuzz(base_url: str, timeout: float = 8.0, threads: int = 12,
            extra_paths: Optional[List[str]] = None,
            wordlist: Optional[str] = None) -> str:
    """Descoberta de diretorios/arquivos com wordlist embutida (somente GET).

    Fase 13: ``wordlist`` aceita o nome/caminho de uma wordlist externa
    (ex: SecLists ``common.txt``, resolvida por ``PENTAGENT_WORDLISTS_DIR``).
    As entradas sao somadas a lista embutida e deduplicadas; o total e limitado
    por ``MAX_WORDLIST_PATHS`` para manter a pegada de rede previsivel.
    """
    base_url = base_url.strip().rstrip("/")
    if not base_url.startswith(("http://", "https://")):
        return "[erro] informe a base com esquema, ex: dirfuzz http://127.0.0.1:8008"
    parsed = urlparse(base_url)
    if not parsed.hostname:
        return "[erro] URL invalida"

    paths = list(COMMON_PATHS) + (extra_paths or [])
    if wordlist:
        from pentagent.tools.spec import ToolValidationError, load_wordlist
        try:
            extra = load_wordlist(wordlist)
        except ToolValidationError as e:
            return f"[erro] wordlist: {e}"
        paths += extra[:MAX_WORDLIST_PATHS]
    # dedup preservando ordem (evita repetir caminhos ja presentes)
    seen: set = set()
    paths = [p for p in paths if not (p in seen or seen.add(p))]
    found, erro = [], 0
    # Fase 6: reusa a sessao (cookies) da base, se houver autenticacao ativa
    sess_headers = SESSION.headers_for(base_url)

    def check(p: str):
        url = f"{base_url}/{p}"
        THROTTLE.wait(url)
        with HttpClient(timeout=timeout, follow_redirects=False, verify=False,
                        headers=sess_headers or None) as c:
            r = c.get(url)
        THROTTLE.observe(url, r.status_code)
        return p, r

    with cf.ThreadPoolExecutor(max_workers=threads) as pool:
        futs = {pool.submit(check, p): p for p in paths}
        for fut in cf.as_completed(futs):
            try:
                p, r = fut.result()
                if r.status_code == 404:
                    continue
                if r.status_code in (401, 403):
                    found.append(f"/{p}  (HTTP {r.status_code} - protegido)")
                else:
                    size = len(r.content)
                    found.append(f"/{p}  (HTTP {r.status_code}, {size} bytes)")
            except HttpClientError:
                erro += 1

    lines = [f"dirfuzz em {base_url}: {len(paths)} caminhos testados"]
    if found:
        lines.append("ENCONTRADOS:")
        lines += [f"  {f}" for f in sorted(found)]
    else:
        lines.append("nenhum caminho encontrado (404 para todos)")
    if erro:
        lines.append(f"({erro} erros de rede)")
    return "\n".join(lines)

# --------------------------------------------------------------------------- #
def http_request(method: str, url: str, headers: Optional[dict] = None,
                 body: Optional[str] = None, follow: bool = False,
                 timeout: float = 10.0) -> str:
    """Requisicao HTTP nativa tipada (Fase 3).

    Suporta GET/HEAD/POST/PUT/DELETE. Retorna texto com a linha de status,
    cabecalhos relevantes e um recorte do corpo (para a sintese/verificacao).
    """
    method = (method or "GET").upper().strip()
    if method not in ("GET", "HEAD", "POST", "PUT", "DELETE"):
        return f"[erro] metodo nao suportado: {method}"
    if not url.startswith(("http://", "https://")):
        return f"[erro] URL sem esquema: {url}"
    hdrs = {}
    # Fase 6: injeta cookies/headers de sessao da origem (explicito prevalece)
    hdrs.update(SESSION.headers_for(url))
    if headers:
        hdrs.update({str(k): str(v) for k, v in headers.items()})
    with HttpClient(timeout=timeout, follow_redirects=follow, verify=False,
                    headers=hdrs or None) as client:
        THROTTLE.wait(url)
        r = client.request(method, url, data=(body.encode() if body else None))
        THROTTLE.observe(url, r.status_code)
    interesting = {k: v for k, v in r.headers.items()
                   if k.lower() in ("server", "content-type", "location",
                                    "set-cookie", "x-powered-by", "allow")}
    snippet = r.text[:2000] if method != "HEAD" else ""
    lines = [f"{method} {url} -> HTTP {r.status_code}",
             f"  len={len(r.content)} content-type={r.headers.get('content-type','-')}"]
    for k, v in interesting.items():
        lines.append(f"  {k}: {v}")
    if snippet:
        lines.append("--- corpo (2000B) ---")
        lines.append(snippet)
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Fase 21: probe DEDICADO de cabecalhos de seguranca HTTP.
#
# http_probe/http_request ja reportam alguns cabecalhos avulsos, mas nenhum
# dos dois avalia DETERMINISTICAMENTE quais cabecalhos de seguranca estao
# ausentes (HSTS/CSP/X-Frame-Options/etc) nem as flags de Set-Cookie
# (Secure/HttpOnly/SameSite) - isso ficava por conta do LLM ler o texto cru
# e inferir, sem uma lista fixa de criterios. header_probe fecha essa lacuna
# com um relatorio SEMPRE no mesmo formato (chave: valor).
_SECURITY_HEADERS = [
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
]


def _cookie_flags(set_cookie_values: List[str]) -> List[str]:
    """Para cada Set-Cookie, lista as flags Secure/HttpOnly/SameSite ausentes."""
    out = []
    for raw in set_cookie_values:
        name = raw.split("=", 1)[0].strip() or "(sem nome)"
        low = raw.lower()
        faltando = []
        if "secure" not in low:
            faltando.append("Secure")
        if "httponly" not in low:
            faltando.append("HttpOnly")
        if "samesite" not in low:
            faltando.append("SameSite")
        if faltando:
            out.append(f"{name}: faltam {', '.join(faltando)}")
        else:
            out.append(f"{name}: Secure+HttpOnly+SameSite presentes")
    return out


def header_probe(url: str, timeout: float = 10.0) -> str:
    """Probe dedicado de cabecalhos de seguranca HTTP (somente GET).

    Relata TODOS os cabecalhos da resposta e, separadamente, quais dos
    cabecalhos de seguranca conhecidos (HSTS/CSP/X-Frame-Options/
    X-Content-Type-Options/Referrer-Policy/Permissions-Policy) estao
    PRESENTES vs AUSENTES, alem das flags de cada Set-Cookie (Secure/
    HttpOnly/SameSite). Determinismo: a mesma resposta sempre produz o
    mesmo relatorio, sem inferencia do LLM sobre o texto cru.
    """
    url = (url or "").strip()
    if not url.startswith(("http://", "https://")):
        return f"[erro] URL sem esquema: {url}"
    req_headers = SESSION.headers_for(url)
    try:
        with HttpClient(timeout=timeout, follow_redirects=False, verify=False,
                        headers=req_headers or None) as client:
            THROTTLE.wait(url)
            r = client.get(url)
            THROTTLE.observe(url, r.status_code)
    except HttpClientError as e:
        return f"[erro] {type(e).__name__}: {e}"

    lines = [f"{url} -> HTTP {r.status_code}", "", "cabecalhos recebidos:"]
    for k, v in r.headers.items():
        lines.append(f"  {k}: {v}")

    lines.append("")
    lines.append("cabecalhos de seguranca:")
    present = {k.lower() for k in r.headers.keys()}
    for h in _SECURITY_HEADERS:
        if h in present:
            lines.append(f"  presente: {h} = {r.headers.get(h)}")
        else:
            lines.append(f"  AUSENTE: {h}")

    set_cookie = r.headers.get_list("set-cookie") if hasattr(r.headers, "get_list") \
        else ([r.headers["set-cookie"]] if "set-cookie" in r.headers else [])
    if set_cookie:
        lines.append("")
        lines.append("flags de Set-Cookie:")
        for c in _cookie_flags(set_cookie):
            lines.append(f"  {c}")
    return "\n".join(lines)


def parse_header_probe(text: str) -> dict:
    """Extrai {url, status, ausentes: [...], presentes: [...]} do relatorio."""
    out = {"url": "", "status": 0, "ausentes": [], "presentes": []}
    for line in (text or "").splitlines():
        line = line.strip()
        m = re.match(r"^(\S+) -> HTTP (\d+)$", line)
        if m:
            out["url"] = m.group(1)
            out["status"] = int(m.group(2))
            continue
        if line.startswith("AUSENTE:"):
            out["ausentes"].append(line.split(":", 1)[1].strip())
        elif line.startswith("presente:"):
            out["presentes"].append(line.split(":", 1)[1].split("=")[0].strip())
    return out


# --------------------------------------------------------------------------- #
# Fase 21: probe DEDICADO de formularios HTML - mapeia superficie de ataque
# (CSRF, mass assignment, upload de arquivo) sem depender de uma lib externa
# de parsing HTML (html.parser e stdlib, consistente com o restante do
# projeto que evita dependencias pesadas quando regex/stdlib bastam).
class _FormParser(_HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms: List[dict] = []
        self._current: Optional[dict] = None

    def handle_starttag(self, tag, attrs):
        d = dict(attrs)
        if tag == "form":
            self._current = {
                "action": d.get("action", ""),
                "method": (d.get("method") or "GET").upper(),
                "fields": [],
            }
            self.forms.append(self._current)
        elif tag in ("input", "select", "textarea") and self._current is not None:
            self._current["fields"].append({
                "tag": tag,
                "name": d.get("name", ""),
                "type": d.get("type", "text" if tag == "input" else tag),
            })

    def handle_endtag(self, tag):
        if tag == "form":
            self._current = None


def form_probe(url: str, timeout: float = 10.0) -> str:
    """Extrai formularios HTML (action/method/campos) de uma pagina (GET).

    Util para mapear superficie de CSRF (token anti-CSRF presente entre os
    campos?), mass assignment (campos ocultos que o cliente nao deveria
    controlar) e upload de arquivo (``type="file"``) ANTES de testar - sem
    isso, essas analises dependiam do LLM ler o HTML cru inteiro.
    """
    url = (url or "").strip()
    if not url.startswith(("http://", "https://")):
        return f"[erro] URL sem esquema: {url}"
    req_headers = SESSION.headers_for(url)
    try:
        with HttpClient(timeout=timeout, follow_redirects=True, verify=False,
                        headers=req_headers or None) as client:
            THROTTLE.wait(url)
            r = client.get(url)
            THROTTLE.observe(url, r.status_code)
    except HttpClientError as e:
        return f"[erro] {type(e).__name__}: {e}"

    parser = _FormParser()
    try:
        parser.feed(r.text[:200_000])
    except Exception:  # HTML malformado nunca derruba o probe
        pass

    if not parser.forms:
        return f"{url} -> HTTP {r.status_code} | nenhum formulario encontrado"

    lines = [f"{url} -> HTTP {r.status_code} | {len(parser.forms)} formulario(s)"]
    for i, f in enumerate(parser.forms, 1):
        action = urljoin(url, f["action"]) if f["action"] else url
        lines.append(f"formulario {i}: method={f['method']} action={action}")
        if not f["fields"]:
            lines.append("  (sem campos)")
        for field in f["fields"]:
            marcas = []
            nome_low = (field["name"] or "").lower()
            if "csrf" in nome_low or "token" in nome_low:
                marcas.append("possivel token anti-CSRF")
            if field["type"] == "hidden":
                marcas.append("campo oculto (possivel mass assignment)")
            elif field["type"] == "file":
                marcas.append("upload de arquivo")
            marca = f"  <- {'; '.join(marcas)}" if marcas else ""
            lines.append(f"  campo: name={field['name']!r} type={field['type']}{marca}")
    return "\n".join(lines)


def parse_form_probe(text: str) -> dict:
    """Extrai {url, status, forms, hidden_fields, file_fields, csrf_tokens}."""
    out = {"url": "", "status": 0, "forms": 0, "hidden_fields": 0,
           "file_fields": 0, "csrf_tokens": 0}
    m = re.search(r"^(\S+) -> HTTP (\d+)", text or "")
    if m:
        out["url"] = m.group(1)
        out["status"] = int(m.group(2))
    out["forms"] = len(re.findall(r"^formulario \d+:", text or "", re.MULTILINE))
    out["hidden_fields"] = (text or "").count("possivel mass assignment")
    out["file_fields"] = (text or "").count("upload de arquivo")
    out["csrf_tokens"] = (text or "").count("possivel token anti-CSRF")
    return out


# --------------------------------------------------------------------------- #
# Fase 46: probe dedicado de CORS (Cross-Origin Resource Sharing) mal
# configurado. Puramente de leitura (GET), mesma filosofia do header_probe:
# nao envia payload nenhum, so observa como o servidor reage a um cabecalho
# Origin de teste - exatamente o que um navegador faria numa chamada
# fetch()/XHR cross-origin real. Nao e um "exploit": e uma leitura de
# politica que QUALQUER cliente HTTP pode fazer sem autenticacao previa.
def cors_probe(url: str, timeout: float = 10.0) -> str:
    """Testa a politica CORS do alvo com dois cabecalhos Origin de controle:

    - um dominio arbitrario (nunca listado em nenhum allowlist real do
      alvo, gerado com um sufixo aleatorio para garantir isso);
    - o valor especial ``null`` (origem forjavel via iframe sandboxed,
      redirecionamento de arquivo local, ou alguns contextos de worker).

    Relata se o servidor REFLETE o Origin recebido em
    ``Access-Control-Allow-Origin`` (em vez de validar contra uma lista
    fixa de dominios confiaveis) e se ``Access-Control-Allow-Credentials``
    esta simultaneamente ``true`` - essa combinacao especifica permite que
    QUALQUER site na internet leia respostas autenticadas da vitima via
    ``fetch(..., {credentials: "include"})``, um dos achados de CORS de
    maior impacto pratico. Determinismo: mesma resposta sempre produz o
    mesmo relatorio, sem inferencia do LLM sobre o cabecalho cru.
    """
    url = (url or "").strip()
    if not url.startswith(("http://", "https://")):
        return f"[erro] URL sem esquema: {url}"

    test_origins = [
        f"https://pentagent-cors-check-{secrets.token_hex(4)}.example",
        "null",
    ]
    base_headers = SESSION.headers_for(url)
    resultados = []
    try:
        with HttpClient(timeout=timeout, follow_redirects=False,
                        verify=False) as client:
            for origin in test_origins:
                req_headers = dict(base_headers)
                req_headers["Origin"] = origin
                THROTTLE.wait(url)
                r = client.get(url, headers=req_headers or None)
                THROTTLE.observe(url, r.status_code)
                resultados.append({
                    "origin_enviado": origin,
                    "status": r.status_code,
                    "acao": r.headers.get("access-control-allow-origin"),
                    "acac": (r.headers.get("access-control-allow-credentials")
                            or "").strip().lower(),
                })
    except HttpClientError as e:
        return f"[erro] {type(e).__name__}: {e}"

    lines = [f"cors_probe: url={url}"]
    achados = []
    for res in resultados:
        reflete = res["acao"] is not None and res["acao"] == res["origin_enviado"]
        credenciais = res["acac"] == "true"
        lines.append(
            f"  origin_enviado={res['origin_enviado']!r} -> HTTP {res['status']} "
            f"Access-Control-Allow-Origin={res['acao']!r} "
            f"Access-Control-Allow-Credentials="
            f"{res['acac'] or '(ausente)'}")
        if reflete and credenciais:
            achados.append(
                f"REFLETE Origin arbitrario ({res['origin_enviado']!r}) E "
                "Access-Control-Allow-Credentials: true - qualquer site pode "
                "ler respostas autenticadas da vitima via fetch com "
                "credentials (CORS misconfig de alto impacto)")
        elif reflete:
            achados.append(
                f"REFLETE Origin arbitrario ({res['origin_enviado']!r}) sem "
                "credentials - impacto menor (sem cookies/sessao), mas ainda "
                "expoe a resposta a qualquer origem")

    lines.append("")
    if achados:
        lines.append("achados:")
        for a in achados:
            lines.append(f"  [CORS] {a}")
    else:
        lines.append("nenhum indicio de CORS mal configurado (Origin nao refletido)")
    lines.append(
        "  nota: HEURISTICO - confirmar manualmente / via Verifier antes de "
        "reportar como vulnerabilidade confirmada (ex.: o endpoint pode nao "
        "expor dados sensiveis mesmo com a politica fraca).")
    return "\n".join(lines)


def parse_cors_probe(text: str) -> dict:
    """Extrai {url, achados: [...], count, ok} do relatorio do cors_probe."""
    out = {"url": "", "achados": [], "count": 0, "ok": False}
    m = re.search(r"^cors_probe:\s*url=(\S+)", text or "", re.M)
    if m:
        out["url"] = m.group(1)
    for line in (text or "").splitlines():
        line = line.strip()
        if line.startswith("[CORS]"):
            out["achados"].append(line[len("[CORS]"):].strip())
    out["count"] = len(out["achados"])
    out["ok"] = out["count"] > 0
    return out
