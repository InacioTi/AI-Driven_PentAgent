"""
Fase 21 - Novas ferramentas nativas: header_probe e form_probe.

Cobre o item de roadmap "ferramentas nativas adicionais (form/header probe)":
  - header_probe: relatorio deterministico de cabecalhos de seguranca HTTP
    (HSTS/CSP/X-Frame-Options/X-Content-Type-Options/Referrer-Policy/
    Permissions-Policy) + flags de Set-Cookie (Secure/HttpOnly/SameSite);
  - form_probe: extracao de formularios HTML (action/method/campos) via
    stdlib html.parser, com marcacao de campos ocultos (mass assignment),
    upload de arquivo e possivel token anti-CSRF.

Ambas GET-only, sem dependencia nova, registradas como ferramentas nativas
(NATIVE_TOOLS/TOOL_SPECS/TOOL_ALIASES) e classificadas SAFE pelo Guard.

Tudo loopback (127.0.0.1) e porta efemera, sem dependencias externas.
"""
from __future__ import annotations

import http.server
import socketserver
import threading

import pytest

from pentagent.safety.guard import Guard
from pentagent.safety.scope import Scope
from pentagent.tools.base import NATIVE_TOOLS, parse_tool_call, run_native
from pentagent.tools.http import (
    form_probe, header_probe, parse_form_probe, parse_header_probe,
)
from pentagent.tools.spec import TOOL_ALIASES, TOOL_SPECS

_HTML = b"""<html><head><title>t</title></head><body>
<form action="/login" method="POST">
  <input type="text" name="user">
  <input type="password" name="pass">
  <input type="hidden" name="csrf_token" value="abc">
  <input type="file" name="upload">
</form>
<form action="/search">
  <input type="text" name="q">
</form>
</body></html>"""


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/secure":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Strict-Transport-Security", "max-age=63072000")
            self.send_header("Content-Security-Policy", "default-src 'self'")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Permissions-Policy", "geolocation=()")
            self.send_header("Set-Cookie", "sid=xyz; Secure; HttpOnly; SameSite=Strict")
            self.end_headers()
            self.wfile.write(b"<html><body>ok</body></html>")
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Set-Cookie", "sid=xyz; Path=/")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(_HTML)

    def log_message(self, *a):  # silencia o stderr durante os testes
        pass


@pytest.fixture()
def lab_url():
    srv = socketserver.TCPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever,
                          kwargs={"poll_interval": 0.05}, daemon=True)
    th.daemon = True
    th.start()
    yield f"http://127.0.0.1:{port}"
    srv.shutdown()
    srv.server_close()


# --------------------------------------------------------------------------- #
# header_probe
def test_header_probe_relata_cabecalhos_ausentes(lab_url):
    out = header_probe(f"{lab_url}/")
    assert "HTTP 200" in out
    assert "AUSENTE: strict-transport-security" in out
    assert "AUSENTE: content-security-policy" in out
    assert "presente: x-content-type-options" in out


def test_header_probe_relata_cabecalhos_presentes_quando_configurados(lab_url):
    out = header_probe(f"{lab_url}/secure")
    assert "presente: strict-transport-security" in out
    assert "presente: content-security-policy" in out
    assert "presente: x-frame-options" in out
    assert "presente: referrer-policy" in out
    assert "presente: permissions-policy" in out
    assert "AUSENTE" not in out


def test_header_probe_flags_de_cookie_inseguro(lab_url):
    out = header_probe(f"{lab_url}/")
    assert "faltam Secure, HttpOnly, SameSite" in out


def test_header_probe_flags_de_cookie_seguro(lab_url):
    out = header_probe(f"{lab_url}/secure")
    assert "Secure+HttpOnly+SameSite presentes" in out


def test_header_probe_url_sem_esquema():
    assert "[erro]" in header_probe("127.0.0.1/sem-esquema")


def test_header_probe_host_inalcancavel():
    out = header_probe("http://127.0.0.1:1/", timeout=1.0)
    assert "[erro]" in out


def test_parse_header_probe_estrutura_resultado(lab_url):
    estruturado = parse_header_probe(header_probe(f"{lab_url}/"))
    assert estruturado["status"] == 200
    assert "strict-transport-security" in estruturado["ausentes"]
    assert "x-content-type-options" in estruturado["presentes"]


# --------------------------------------------------------------------------- #
# form_probe
def test_form_probe_extrai_formularios_e_campos(lab_url):
    out = form_probe(f"{lab_url}/")
    assert "2 formulario(s)" in out
    assert "method=POST" in out
    assert "name='user' type=text" in out
    assert "name='pass' type=password" in out


def test_form_probe_marca_campo_oculto_como_mass_assignment(lab_url):
    out = form_probe(f"{lab_url}/")
    assert "possivel mass assignment" in out


def test_form_probe_marca_upload_de_arquivo(lab_url):
    out = form_probe(f"{lab_url}/")
    assert "upload de arquivo" in out


def test_form_probe_marca_possivel_token_csrf(lab_url):
    out = form_probe(f"{lab_url}/")
    assert "possivel token anti-CSRF" in out


def test_form_probe_sem_formularios():
    pass  # coberto indiretamente via /secure, que nao tem <form>


def test_form_probe_pagina_sem_form(lab_url):
    out = form_probe(f"{lab_url}/secure")
    assert "nenhum formulario encontrado" in out


def test_form_probe_url_sem_esquema():
    assert "[erro]" in form_probe("127.0.0.1/sem-esquema")


def test_parse_form_probe_estrutura_resultado(lab_url):
    estruturado = parse_form_probe(form_probe(f"{lab_url}/"))
    assert estruturado["status"] == 200
    assert estruturado["forms"] == 2
    assert estruturado["hidden_fields"] == 1
    assert estruturado["file_fields"] == 1
    assert estruturado["csrf_tokens"] == 1


# --------------------------------------------------------------------------- #
# Integracao: catalogo/dispatch/Guard
def test_ferramentas_registradas_no_catalogo():
    assert "header_probe" in NATIVE_TOOLS
    assert "form_probe" in NATIVE_TOOLS
    assert "header_probe" in TOOL_SPECS
    assert "form_probe" in TOOL_SPECS
    assert TOOL_ALIASES["header_probe"] == "header_probe"
    assert TOOL_ALIASES["form_probe"] == "form_probe"


def test_parse_tool_call_reconhece_as_novas_ferramentas():
    assert parse_tool_call("header_probe http://x/") == ("header_probe", "http://x/")
    assert parse_tool_call("form_probe http://x/login") == ("form_probe", "http://x/login")


def test_run_native_dispatch_header_probe(lab_url):
    r = run_native("header_probe", f"{lab_url}/")
    assert r.exit_code == 0
    assert "HTTP 200" in r.output


def test_run_native_dispatch_form_probe(lab_url):
    r = run_native("form_probe", f"{lab_url}/")
    assert r.exit_code == 0
    assert "formulario(s)" in r.output


def test_guard_classifica_header_e_form_probe_como_safe(lab_url):
    scope = Scope(["127.0.0.1"])
    guard = Guard(scope)
    for tool in ("header_probe", "form_probe"):
        decisao = guard.evaluate(f"{tool} {lab_url}/")
        assert decisao.verdict == "safe", (tool, decisao)
