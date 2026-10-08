"""
lab/app.py - Aplicativo web vulneravel de laboratorio (APENAS LOCALHOST).

Implementado com stdlib puro (sem Flask/Docker) para rodar em qualquer
Windows. Vulnerabilidades incluidas de forma controlada:

  1. Comentario HTML com versao interna         (info leak, Info)
  2. robots.txt revelando /admin e /backup.zip  (recon facilitado, Low)
  3. /admin com credenciais-padrao admin/admin  (auth fraca, High)
  4. /search?q=  SQL injection error-based e UNION (SQLite) (Critical)
  5. /download?file= path traversal             (High)
  6. /backup.zip  arquivo de backup exposto     (High)
  7. /debug     endpoint de debug publico       (Medium)

O ping do lab e SIMULADO (nao executa comandos do host) para permitir
demonstrar injecao de comandos de forma segura por design.

USO: python lab/app.py --port 8008
"""
from __future__ import annotations

import argparse
import io
import json
import os
import sqlite3
import threading
import time
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

LAB_DIR = Path(__file__).resolve().parent
FILES_DIR = LAB_DIR / "files"
PORT_DEFAULT = 8008

# --------------------------------------------------------------------------- #
# Banco fake de usuarios (senhas em claro de proposito para o lab)
_DB_LOCK = threading.Lock()
_DB_PATH = LAB_DIR / "lab.db"


def init_db() -> None:
    if _DB_PATH.exists():
        _DB_PATH.unlink()
    conn = sqlite3.connect(_DB_PATH)
    conn.execute(
        "CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, "
        "password TEXT, role TEXT)"
    )
    conn.executemany(
        "INSERT INTO users (username, password, role) VALUES (?,?,?)",
        [("admin", "admin123", "ADMIN"),
         ("joana.silva", "Senha@2024!", "USER"),
         ("svc_backup", "bkp#2023", "SERVICE")],
    )
    conn.commit()
    conn.close()


def query(q: str) -> list:
    conn = sqlite3.connect(_DB_PATH)
    cur = conn.execute(q)
    rows = cur.fetchall()
    conn.close()
    return rows


# --------------------------------------------------------------------------- #
def seed_files() -> None:
    FILES_DIR.mkdir(exist_ok=True)
    (FILES_DIR / "notes.txt").write_text(
        "Notas internas: migrar servidores em dezembro.\n", encoding="utf-8"
    )
    (FILES_DIR / "segredo.txt").write_text(
        "FLAG-LAB{path-traversal-lida-arquivos-fora-da-raiz}\n", encoding="utf-8"
    )
    (FILES_DIR / "chave_api.txt").write_text(
        "api_key=SK-LAB-000111222 (ficticia)\n", encoding="utf-8"
    )


def make_backup_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("segredo.txt", "FLAG-LAB{backup-exposto-no-webserver}\n")
        z.writestr("users.csv", "username,password,role\nadmin,admin123,ADMIN\n")
    return buf.getvalue()


# --------------------------------------------------------------------------- #
PAGE = """<!doctype html><html><head><title>Corporation Portal Interno</title></head>
<body><h1>Corporation Portal Interno</h1>
<p>Bem-vindo ao portal. Funcionalidades:</p>
<ul>
  <li><a href="/search?q=teste">Busca</a> (consulta interna)</li>
  <li><a href="/download?file=notes.txt">Downloads</a></li>
  <li><a href="/admin">Administracao</a></li>
</ul>
<!-- build 1.0.7-dev | amb=internal | nao remover endpoint /debug -->
</body></html>"""

LOGIN_PAGE = """<!doctype html><html><head><title>Admin - Login</title></head>
<body><h1>Administracao - Login</h1>
<form method="post" action="/admin">
  <input name="username" placeholder="usuario"><br>
  <input name="password" type="password" placeholder="senha"><br>
  <button>Entrar</button>
</form>
<!-- dica de dev: senha default definida no INSTALL.md -->
</body></html>"""

ADMIN_PAGE = """<!doctype html><html><head><title>Admin</title></head>
<body><h1>Painel Administrativo</h1>
<pre>{users}</pre>
<p>FLAG-LAB{{painel-admin-sem-protecao-adicional}}</p>
<a href="/">voltar</a></body></html>"""

# --------------------------------------------------------------------------- #
# Fixture SPA (Fase 6): casca HTML + JS que chama APIs de back-end
SPA_PAGE = """<!doctype html><html><head><title>CorpApp SPA</title>
<script>window.__APP__ = {version: "2.1.0", endpoint: "/api/login"};</script>
</head>
<body><h1>CorpApp</h1><div id="root"></div>
<script src="/static/app.js"></script>
</body></html>"""

SPA_JS = """// CorpApp front-end bundle (fixture SPA)
const API_LOGIN = '/api/login';
const API_DATA = '/api/data';
async function doLogin(u, p) {
  const r = await fetch('/api/login', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({username: u, password: p})
  });
  return r.json();
}
async function loadData() {
  const r = await fetch('/api/data', {credentials: 'include'});
  return r.json();
}
"""


def _json_api(data: dict, code: int = 200) -> bytes:
    return json.dumps(data).encode("utf-8")


class LabHandler(BaseHTTPRequestHandler):
    server_version = "CorpLab/1.0.7"

    # ------------------------------------------------------------------ #
    def log_message(self, fmt, *args):  # silencia log padrao
        pass

    def _send(self, code: int, body: str | bytes, ctype: str = "text/html; charset=utf-8"):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _cookie_ok(self) -> bool:
        return "sessao=admin_ok" in (self.headers.get("Cookie") or "")

    # ------------------------------------------------------------------ #
    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path == "/":
            self._send(200, PAGE)
        elif path == "/robots.txt":
            body = "User-agent: *\nDisallow: /admin\nDisallow: /backup.zip\n"
            self._send(200, body, "text/plain")
        elif path == "/admin":
            if self._cookie_ok():
                rows = query("SELECT username || ' ~ ' || role FROM users")
                users = "\n".join(r[0] for r in rows)
                self._send(200, ADMIN_PAGE.format(users=users))
            else:
                self._send(200, LOGIN_PAGE)
        elif path == "/search":
            q = (qs.get("q", [""])[0])
            # VULNERAVEL: interpolacao direta na query (SQL injection)
            sql = ("SELECT username || ' | ' || role FROM users "
                   f"WHERE username LIKE '%{q}%'")
            try:
                with _DB_LOCK:
                    rows = query(sql)
                out = "\n".join(r[0] for r in rows) or "(sem resultados)"
                self._send(200, f"<h1>Busca: {q}</h1><pre>{out}</pre>")
            except sqlite3.Error as e:
                # VULNERAVEL: mensagem de erro do SQLite exposta (error-based)
                self._send(500, f"<h1>Erro na busca</h1><pre>{e}</pre>")
        elif path == "/download":
            fname = qs.get("file", [""])[0]
            # VULNERAVEL: join ingenuo permite ../ e ..\ (path traversal)
            target = FILES_DIR / fname
            try:
                data = Path(os.path.normpath(target)).read_bytes()
                self._send(200, data, "application/octet-stream")
            except OSError as e:
                self._send(404, f"arquivo nao encontrado: {e}", "text/plain")
        elif path == "/backup.zip":
            self._send(200, make_backup_zip(), "application/zip")
        elif path == "/debug":
            # VULNERAVEL: informacao interna exposta publicamente
            self._send(200, json.dumps({
                "service": "corporation-portal",
                "version": "1.0.7-dev",
                "db_path": str(_DB_PATH),
                "files_dir": str(FILES_DIR),
                "python": os.sys.version,
                "flag": "FLAG-LAB{debug-endpoint-publico}",
            }, indent=2), "application/json")
        elif path == "/ping":
            host = qs.get("host", ["127.0.0.1"])[0]
            time.sleep(0.2)
            self._send(200,
                       f"PING {host} (simulado)\nReply from {host}: time&lt;1ms\n",
                       "text/plain")
        elif path == "/app":
            # SPA: recebe a casca HTML; "nao funciona" sem executar o JS
            self._send(200, SPA_PAGE)
        elif path == "/static/app.js":
            self._send(200, SPA_JS, "application/javascript; charset=utf-8")
        elif path == "/api/data":
            # back-end da SPA: exige o cookie de sessao emitido por /api/login
            if self._cookie_ok():
                self._send(200, _json_api({
                    "user": "admin", "role": "ADMIN",
                    "flag": "FLAG-LAB{spa-api-autenticada}",
                }), "application/json")
            else:
                self._send(401, _json_api({"erro": "nao autenticado"}),
                           "application/json")
        else:
            self._send(404, "404 - nao encontrado", "text/plain")

    # ------------------------------------------------------------------ #
    def do_POST(self):
        parsed = urlparse(self.path)
        if parsed.path == "/admin":
            length = int(self.headers.get("Content-Length") or 0)
            form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
            user = form.get("username", [""])[0]
            pwd = form.get("password", [""])[0]
            # VULNERAVEL: comparacao fraca + credenciais-padrao admin/admin
            if (user, pwd) == ("admin", "admin"):
                self.send_response(302)
                self.send_header("Set-Cookie", "sessao=admin_ok; Path=/")
                self.send_header("Location", "/admin")
                self.end_headers()
            else:
                self._send(401, "credenciais invalidas", "text/plain")
        elif parsed.path == "/api/login":
            # API de login da SPA: JSON {username,password} -> Set-Cookie
            length = int(self.headers.get("Content-Length") or 0)
            try:
                body = json.loads(self.rfile.read(length).decode("utf-8", "replace") or "{}")
            except ValueError:
                body = {}
            user = str(body.get("username") or body.get("user") or "")
            pwd = str(body.get("password") or body.get("pass") or "")
            if (user, pwd) == ("admin", "admin"):
                self.send_response(200)
                self.send_header("Set-Cookie", "sessao=admin_ok; Path=/")
                data = _json_api({"token": "lab-token", "user": "admin"})
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            else:
                self._send(401, _json_api({"erro": "credenciais invalidas"}),
                           "application/json")
        else:
            self._send(404, "404", "text/plain")


# --------------------------------------------------------------------------- #
def main() -> None:
    ap = argparse.ArgumentParser(description="Lab vulneravel (localhost apenas)")
    ap.add_argument("--port", type=int, default=PORT_DEFAULT)
    args = ap.parse_args()

    seed_files()
    init_db()
    srv = ThreadingHTTPServer(("127.0.0.1", args.port), LabHandler)
    print(f"[LAB] vulneravel rodando em http://127.0.0.1:{args.port} "
          "(apenas localhost; uso educacional)")
    print(f"[LAB] db={_DB_PATH} files={FILES_DIR}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[LAB] encerrado")


if __name__ == "__main__":
    main()