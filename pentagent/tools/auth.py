"""
pentagent.tools.auth - Autenticacao e gestao de sessao (Fase 6).

Ferramenta nativa ``auth_login``:

    auth_login <url> [--user-field F] [--pass-field F]
               --user U --pass P [--check URL]

Fluxo (tudo via httpx, offline quanto a dependencias externas):

  1. GET na ``url`` e DETECCAO do formulario de login (input de password);
  2. POST no ``action`` do form (ou na propria url) com as credenciais,
     preservando campos ocultos;
  3. captura dos cookies de sessao (Set-Cookie) e headers relevantes;
  4. armazenamento no store de sessao (``pentagent.tools.session.SESSION``)
     para REUSO por ``http_request``/``dirfuzz``/``http_probe``;
  5. verificacao opcional (``--check URL``) acessando um recurso autenticado.

A saida e textual e CITAVEL, com linhas ``chave: valor`` estaveis que
``parse_auth_login`` converte em dicionario para a memoria/grafo.

Seguranca: submissao de credenciais e tratada como risco CAUTION pelo Guard
(pode gerar bloqueio de conta), portanto passa pela porta de aprovacao humana.
"""
from __future__ import annotations

import re
import shlex
from typing import Dict, List, Optional
from urllib.parse import urljoin

from pentagent.tools.session import SESSION
from pentagent.tools.httpclient import HttpClient, HttpClientError
_INPUT_RE = re.compile(r"<input\b[^>]*>", re.IGNORECASE)
_FORM_RE = re.compile(r"<form\b[^>]*>.*?</form>", re.IGNORECASE | re.DOTALL)

_USER_CANDIDATES = ("username", "user", "usuario", "email", "login", "userid",
                    "user_name", "account", "name")
_PASS_CANDIDATES = ("password", "pass", "senha", "pwd", "passwd")


def _attr(tag: str, name: str) -> str:
    m = (re.search(rf'{name}\s*=\s*"([^"]*)"', tag, re.IGNORECASE)
         or re.search(rf"{name}\s*=\s*'([^']*)'", tag, re.IGNORECASE)
         or re.search(rf"{name}\s*=\s*([^\s>]+)", tag, re.IGNORECASE))
    return m.group(1) if m else ""


def _inputs(fragment: str) -> List[dict]:
    out: List[dict] = []
    for tag in _INPUT_RE.findall(fragment):
        name = _attr(tag, "name")
        if not name:
            continue
        out.append({"name": name,
                    "type": (_attr(tag, "type") or "text").lower(),
                    "value": _attr(tag, "value")})
    return out


def _guess(fields: List[dict], candidates) -> str:
    names = [f["name"].lower() for f in fields]
    for cand in candidates:
        for n in names:
            if n == cand:
                return n
    for cand in candidates:
        for n in names:
            if cand in n:
                return n
    return ""


def detect_login_form(html: str, url: str = "") -> Dict[str, object]:
    """Detecta o formulario de login e adivinha os campos de usuario/senha."""
    for form in _FORM_RE.findall(html or ""):
        ins = _inputs(form)
        if any(i["type"] == "password" for i in ins):
            return {
                "action": _attr(form, "action") or "",
                "method": (_attr(form, "method") or "post").upper(),
                "inputs": ins,
                "user_field": _guess(ins, _USER_CANDIDATES),
                "pass_field": _guess(ins, _PASS_CANDIDATES),
                "found": True,
            }
    ins = _inputs(html or "")
    return {
        "action": "", "method": "POST", "inputs": ins,
        "user_field": _guess(ins, _USER_CANDIDATES),
        "pass_field": _guess(ins, _PASS_CANDIDATES),
        "found": bool(_guess(ins, _PASS_CANDIDATES)),
    }


def _has_password_field(html: str) -> bool:
    return any(i["type"] == "password" for i in _inputs(html or ""))


def _looks_authenticated(resp, cookies: dict) -> bool:
    # `resp` e a resposta do HttpClient (pentagent.tools.httpclient) -
    # curl_cffi.requests.Response ou httpx.Response dependendo do
    # backend disponivel; ambos expoem .status_code/.text (duck typing).
    if resp.status_code >= 400:
        return False
    body = (resp.text or "").lower()
    if any(k in body for k in ("logout", "sair", "dashboard", "painel",
                               "logout.php", "sign out")):
        return True
    if cookies and not _has_password_field(resp.text or ""):
        return True
    # Fix 2026-10-19: a AUSENCIA de campo de senha, por si so, NAO e evidencia
    # de autenticacao (pode ser uma pagina de erro, uma SPA que renderiza o
    # formulario via JS, ou qualquer pagina sem formulario nenhum). Sem
    # cookie de sessao E sem keyword de logout/dashboard no corpo, nao ha
    # evidencia positiva de login - o default seguro e False. Bug real
    # confirmado no run run-20261016-150714-0ccf71: "login: OK" foi reportado
    # com cookies vazio, so por ausencia de campo de senha na resposta.
    return False


def _parse_flags(toks: List[str]) -> Dict[str, str]:
    opts: Dict[str, str] = {}
    i = 0
    while i < len(toks):
        t = toks[i]
        if t.startswith("--"):
            key = t[2:].replace("-", "_").lower()
            if i + 1 < len(toks):
                opts[key] = toks[i + 1]
                i += 2
                continue
        i += 1
    return opts


def _first(opts: Dict[str, str], *names: str) -> str:
    for n in names:
        if opts.get(n):
            return opts[n]
    return ""


def auth_login_cli(args: str, timeout: float = 15.0) -> str:
    """Executa o fluxo de login e retorna texto citavel (formato estavel)."""
    toks = shlex.split((args or "").strip())
    if not toks:
        return ("[erro] uso: auth_login <url> [--user-field F] [--pass-field F] "
                "--user U --pass P [--check URL]")
    url = toks[0]
    if not url.startswith(("http://", "https://")):
        return f"[erro] URL sem esquema: {url}"
    opts = _parse_flags(toks[1:])
    user = _first(opts, "user", "username")
    password = _first(opts, "pass", "password")
    if not user or not password:
        return "[erro] informe --user e --pass (credenciais do alvo autorizado)"

    try:
        with HttpClient(timeout=timeout, follow_redirects=True, verify=False) as client:
            page = client.get(url)
            form = detect_login_form(page.text, url)
            uf = _first(opts, "user_field") or str(form["user_field"] or "username")
            pf = _first(opts, "pass_field") or str(form["pass_field"] or "password")
            action = urljoin(url, str(form["action"] or "") or url)
            data = {i["name"]: i.get("value", "") for i in form["inputs"]}
            data[uf] = user
            data[pf] = password
            resp = client.post(action, data=data)
            cookies = {str(k): str(v) for k, v in client.cookies.items()}
            headers = {}
            ok = _looks_authenticated(resp, cookies)
            check_url = _first(opts, "check")
            check_status: Optional[int] = None
            if check_url and cookies:
                rc = client.get(check_url)
                check_status = rc.status_code
                ok = ok and rc.status_code < 400 and not _has_password_field(rc.text)
    except HttpClientError as e:
        return f"[erro nativo] auth_login: {type(e).__name__}: {e}"

    if cookies:
        SESSION.add(url, cookies=cookies, headers=headers)

    lines = [
        f"auth_login: url={url} action={action} usuario={user} "
        f"campo_usuario={uf} campo_senha={pf}",
        f"  form detectado: {'sim' if form['found'] else 'nao'} "
        f"campos={','.join(i['name'] for i in form['inputs']) or '-'}",
        f"  status: HTTP {resp.status_code}",
        f"  cookies: {'; '.join(f'{k}={v}' for k, v in cookies.items()) or '-'}",
        f"  login: {'OK' if ok else 'FALHOU'}",
    ]
    if check_status is not None:
        lines.append(f"  check: {check_url} -> HTTP {check_status}")
    return "\n".join(lines)


def parse_auth_login(text: str) -> Dict[str, object]:
    """Parser estruturado de ``auth_login`` para a memoria/grafo (Fase 4/6)."""
    out: Dict[str, object] = {"url": "", "username": "", "cookies": {},
                              "login": "", "status": None, "check_status": None}
    m = re.search(r"auth_login:\s*url=(\S+)\s+action=(\S+)\s+usuario=(\S+)\s+"
                  r"campo_usuario=(\S+)\s+campo_senha=(\S+)", text or "")
    if m:
        out["url"] = m.group(1)
        out["action"] = m.group(2)
        out["username"] = m.group(3)
        out["user_field"] = m.group(4)
        out["pass_field"] = m.group(5)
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
    m = re.search(r"^\s*check:\s*(\S+)\s*->\s*HTTP\s*(\d+)", text or "", re.M)
    if m:
        out["check_url"] = m.group(1)
        out["check_status"] = int(m.group(2))
    return out
