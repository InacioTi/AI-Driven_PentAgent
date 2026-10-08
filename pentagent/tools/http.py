"""
pentagent.tools.http - Probe HTTP e descoberta de conteudo (nativos python).

Implementados com httpx para funcionar em qualquer plataforma (Windows/macOS/
Linux) sem depender de binarios externos. Seguros por design: apenas GET.
"""
from __future__ import annotations

import concurrent.futures as cf
import re
from typing import List, Optional
from urllib.parse import urlparse, urljoin

import httpx

from pentagent.tools.session import SESSION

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
    with httpx.Client(
        timeout=timeout, follow_redirects=False,
        verify=False, headers={"User-Agent": "pentagent-lab-probe/0.1"},
    ) as client:
        for url in urls:
            url = url.strip()
            if not url:
                continue
            req_headers = dict(SESSION.headers_for(url))
            if headers:
                req_headers.update({str(k): str(v) for k, v in headers.items()})
            try:
                r = client.get(url, headers=req_headers or None)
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
            except httpx.HTTPError as e:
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
    if sess_headers:
        auth_headers = {"User-Agent": "pentagent-lab-dirfuzz/0.1", **sess_headers}
    else:
        auth_headers = {"User-Agent": "pentagent-lab-dirfuzz/0.1"}

    def check(p: str):
        url = f"{base_url}/{p}"
        with httpx.Client(timeout=timeout, follow_redirects=False, verify=False,
                          headers=auth_headers) as c:
            r = c.get(url)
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
            except httpx.HTTPError:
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
    hdrs = {"User-Agent": "pentagent-http_request/0.1"}
    # Fase 6: injeta cookies/headers de sessao da origem (explicito prevalece)
    hdrs.update(SESSION.headers_for(url))
    if headers:
        hdrs.update({str(k): str(v) for k, v in headers.items()})
    with httpx.Client(timeout=timeout, follow_redirects=follow, verify=False,
                      headers=hdrs) as client:
        r = client.request(method, url, content=(body.encode() if body else None))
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
