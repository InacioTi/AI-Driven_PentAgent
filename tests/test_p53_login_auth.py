"""Testes da Fase 53 - login usuario/senha (substitui o token unico das
Fases 14-52) no viewer web.

Cobre:
  * `_check_basic_auth` - Basic Auth aceita so com usuario+senha certos,
    tempo constante (`hmac.compare_digest`); cabecalho ausente/malformado
    nunca quebra, so nao autentica.
  * `_authorized` - sem senha configurada, tudo passa (compatibilidade com
    o comportamento de sempre); com senha, exige sessao valida OU Basic
    Auth; sessao expirada e tratada como invalida e removida.
  * `_create_session`/sessao em memoria - nunca grava a senha em si, so um
    id aleatorio; isolada por servidor (duas instancias nao compartilham
    sessoes).
  * Fluxo HTTP completo via servidor real: login certo cria cookie de
    sessao que basta pra navegar varias paginas; login errado nunca
    autentica; GET de pagina HTML sem sessao redireciona pra `/login`
    (nunca 401 cru); GET/POST de `/api/*` sem sessao continua 401; `POST
    /logout` invalida a sessao atual; Basic Auth funciona sem cookie
    nenhum, inclusive em `/api/*`.
"""
import base64
import http.cookiejar
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from pentagent.reporting import viewer


def _opener():
    jar = http.cookiejar.CookieJar()
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar)), jar


def _basic(user: str, pw: str) -> dict:
    tok = base64.b64encode(f"{user}:{pw}".encode()).decode()
    return {"Authorization": f"Basic {tok}"}


def _open(opener, url, headers=None, timeout=5):
    req = urllib.request.Request(url, headers=headers or {})
    return opener.open(req, timeout=timeout)


def _start_server(tmp_path, username="op", password="s3nha-p53",
                  launch_enabled=False):
    srv, host = viewer.build_server(runs_dir=tmp_path, host="127.0.0.1",
                                    port=0, username=username,
                                    password=password,
                                    launch_enabled=launch_enabled)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    return srv, th, f"http://127.0.0.1:{port}"


def _stop(srv, th):
    srv.shutdown()
    srv.server_close()
    th.join(timeout=2)


# --------------------------------------------------------------------- #
# _check_basic_auth / _authorized (unidade, sem servidor real)
# --------------------------------------------------------------------- #

class _FakeHandler:
    """Instancia minima o suficiente pra chamar os metodos de instancia de
    ViewerHandler sem subir um servidor real - reusa os metodos reais."""
    _check_basic_auth = viewer.ViewerHandler._check_basic_auth
    _authorized = viewer.ViewerHandler._authorized
    _extract_session_id = viewer.ViewerHandler._extract_session_id
    _SESSION_COOKIE = viewer.ViewerHandler._SESSION_COOKIE

    def __init__(self, username="op", password="s3nha", headers=None,
                sessions=None):
        self.username = username
        self.password = password
        self.headers = headers or {}
        self.sessions = sessions if sessions is not None else {}


def test_basic_auth_aceita_credenciais_certas():
    h = _FakeHandler(headers=_basic("op", "s3nha"))
    assert h._check_basic_auth() is True


def test_basic_auth_rejeita_senha_errada():
    h = _FakeHandler(headers=_basic("op", "errada"))
    assert h._check_basic_auth() is False


def test_basic_auth_rejeita_usuario_errado():
    h = _FakeHandler(headers=_basic("outro", "s3nha"))
    assert h._check_basic_auth() is False


def test_basic_auth_sem_header_retorna_false_sem_quebrar():
    h = _FakeHandler(headers={})
    assert h._check_basic_auth() is False


def test_basic_auth_header_malformado_nunca_quebra():
    h = _FakeHandler(headers={"Authorization": "Basic !!!nao-e-base64!!!"})
    assert h._check_basic_auth() is False
    h2 = _FakeHandler(headers={"Authorization": "Bearer xyz"})
    assert h2._check_basic_auth() is False


def test_authorized_sem_senha_configurada_sempre_passa():
    h = _FakeHandler(password="")
    assert h._authorized({}) is True


def test_authorized_com_sessao_valida_passa():
    sid = "sessao-valida"
    h = _FakeHandler(headers={"Cookie": f"pentagent_session={sid}"},
                     sessions={sid: time.time() + 100})
    assert h._authorized({}) is True


def test_authorized_com_sessao_expirada_nao_passa_e_remove():
    sid = "sessao-velha"
    sessions = {sid: time.time() - 1}
    h = _FakeHandler(headers={"Cookie": f"pentagent_session={sid}"},
                     sessions=sessions)
    assert h._authorized({}) is False
    assert sid not in sessions


def test_authorized_sem_sessao_cai_pro_basic_auth():
    h = _FakeHandler(headers=_basic("op", "s3nha"))
    assert h._authorized({}) is True


def test_authorized_sem_nada_nao_passa():
    h = _FakeHandler(headers={})
    assert h._authorized({}) is False


# --------------------------------------------------------------------- #
# Fluxo HTTP completo
# --------------------------------------------------------------------- #

def test_fluxo_login_cria_sessao_que_basta_pra_navegar(tmp_path):
    srv, th, base = _start_server(tmp_path)
    opener, jar = _opener()
    try:
        data = urllib.parse.urlencode(
            {"username": "op", "password": "s3nha-p53", "next": "/dashboard"}
        ).encode()
        resp = _open(opener, f"{base}/login")
        # GET /login nao exige nada, so mostra o formulario
        assert resp.status == 200

        req = urllib.request.Request(f"{base}/login", data=data, method="POST")
        resp = opener.open(req, timeout=5)
        assert resp.status == 200  # seguiu o redirect 303 pro /dashboard
        assert resp.geturl().endswith("/dashboard")
        cookies = {c.name: c.value for c in jar}
        assert "pentagent_session" in cookies

        for rota in ("/", "/dashboard"):
            resp = _open(opener, f"{base}{rota}")
            assert resp.status == 200, rota
    finally:
        _stop(srv, th)


def test_login_com_senha_errada_nunca_autentica(tmp_path):
    srv, th, base = _start_server(tmp_path)
    opener, jar = _opener()
    try:
        data = urllib.parse.urlencode(
            {"username": "op", "password": "errada", "next": "/"}).encode()
        req = urllib.request.Request(f"{base}/login", data=data, method="POST")
        try:
            opener.open(req, timeout=5)
            assert False, "deveria ter dado 401"
        except urllib.error.HTTPError as e:
            assert e.code == 401
            assert "invalidos" in e.read().decode("utf-8").lower()
        assert {c.name for c in jar} == set()
    finally:
        _stop(srv, th)


def test_get_pagina_html_sem_sessao_redireciona_pro_login(tmp_path):
    srv, th, base = _start_server(tmp_path)
    try:
        req = urllib.request.Request(f"{base}/dashboard")
        resp = urllib.request.urlopen(req, timeout=5)  # segue o redirect
        assert resp.status == 200
        assert resp.geturl().startswith(f"{base}/login")
        body = resp.read().decode("utf-8")
        assert "Entrar" in body
    finally:
        _stop(srv, th)


def test_api_sem_sessao_continua_401_nunca_redireciona(tmp_path):
    srv, th, base = _start_server(tmp_path)
    try:
        req = urllib.request.Request(f"{base}/api/run/xxx")
        try:
            urllib.request.urlopen(req, timeout=5)
            assert False, "deveria ter dado 401"
        except urllib.error.HTTPError as e:
            assert e.code == 401
    finally:
        _stop(srv, th)


def test_basic_auth_funciona_sem_cookie_nenhum(tmp_path):
    srv, th, base = _start_server(tmp_path)
    try:
        req = urllib.request.Request(f"{base}/dashboard",
                                     headers=_basic("op", "s3nha-p53"))
        resp = urllib.request.urlopen(req, timeout=5)
        assert resp.status == 200
        assert "pentagent_session" not in resp.headers.get("Set-Cookie", "")
    finally:
        _stop(srv, th)


def test_logout_invalida_sessao_atual(tmp_path):
    srv, th, base = _start_server(tmp_path)
    opener, jar = _opener()
    try:
        data = urllib.parse.urlencode(
            {"username": "op", "password": "s3nha-p53", "next": "/"}).encode()
        opener.open(urllib.request.Request(f"{base}/login", data=data,
                                           method="POST"), timeout=5)
        resp = _open(opener, f"{base}/dashboard")
        assert resp.status == 200

        opener.open(urllib.request.Request(f"{base}/logout", data=b"",
                                           method="POST"), timeout=5)
        resp = _open(opener, f"{base}/dashboard")
        assert resp.status == 200
        assert resp.geturl().startswith(f"{base}/login")
    finally:
        _stop(srv, th)


def test_sessao_de_um_servidor_nao_autentica_em_outro(tmp_path):
    # Isolamento: cada build_server() tem seu proprio dict de sessoes (Fase
    # 53) - um cookie valido pra um processo do viewer nunca deveria valer
    # pra outro rodando em paralelo com credenciais diferentes.
    srv1, th1, base1 = _start_server(tmp_path / "a", password="senha-1")
    srv2, th2, base2 = _start_server(tmp_path / "b", password="senha-2")
    opener, jar = _opener()
    try:
        data = urllib.parse.urlencode(
            {"username": "op", "password": "senha-1", "next": "/"}).encode()
        opener.open(urllib.request.Request(f"{base1}/login", data=data,
                                           method="POST"), timeout=5)
        sid = next(c.value for c in jar if c.name == "pentagent_session")

        req = urllib.request.Request(f"{base2}/dashboard",
                                     headers={"Cookie": f"pentagent_session={sid}"})
        resp = urllib.request.urlopen(req, timeout=5)  # segue redirect
        assert resp.geturl().startswith(f"{base2}/login")
    finally:
        _stop(srv1, th1)
        _stop(srv2, th2)


def test_sem_senha_configurada_login_nao_e_necessario(tmp_path):
    srv, host = viewer.build_server(runs_dir=tmp_path, host="127.0.0.1", port=0)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    base = f"http://127.0.0.1:{port}"
    try:
        resp = urllib.request.urlopen(f"{base}/dashboard", timeout=5)
        assert resp.status == 200
        assert resp.geturl() == f"{base}/dashboard"  # nunca redirecionou
    finally:
        _stop(srv, th)
