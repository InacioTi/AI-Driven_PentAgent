"""Testes da Fase 51 - cookie de sessao (`pentagent_token`) para o viewer
web, pra navegar pela sidebar/formularios sem repetir `?token=` em toda
URL depois de autenticar uma vez.

Cobre:
  * `_extract_token` - precedencia header > query > cookie; cookie
    malformado nunca derruba a requisicao.
  * `_authorized` - cookie valido autentica; cookie com valor errado nao;
    sem token configurado no servidor, tudo passa (comportamento antigo
    preservado).
  * `_maybe_set_token_cookie` - so emite o cookie numa resposta JA
    autenticada; nunca emite sem token configurado; nunca emite numa
    resposta 401.
  * Fluxo HTTP completo via servidor real: autenticar uma vez por
    `?token=`, depois navegar por `/`, `/dashboard`, `/settings`, `/launch`
    SO com o cookie (sem `?token=` na URL); token errado nunca autentica
    mesmo com cookie presente de uma sessao anterior de outro operador.
"""
import http.cookiejar
import threading
import time
import urllib.error
import urllib.request

from pentagent.reporting import viewer


def _opener():
    jar = http.cookiejar.CookieJar()
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar)), jar


def _open(opener, url, timeout=5):
    req = urllib.request.Request(url, headers={"Connection": "close"})
    return opener.open(req, timeout=timeout)


def _start_server(tmp_path, token="tok-p51", launch_enabled=True):
    srv, host = viewer.build_server(runs_dir=tmp_path, host="127.0.0.1", port=0,
                                    token=token, launch_enabled=launch_enabled)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    time.sleep(0.05)
    return srv, th, f"http://127.0.0.1:{port}"


def _stop(srv, th):
    srv.shutdown()
    srv.server_close()
    th.join(timeout=2)


# --------------------------------------------------------------------- #
# _extract_token
# --------------------------------------------------------------------- #

class _FakeHandler:
    """Instancia minima o suficiente pra chamar os metodos de instancia de
    ViewerHandler sem subir um servidor real."""
    def __init__(self, headers=None):
        self.headers = headers or {}


def test_extract_token_prioriza_header_sobre_query_e_cookie():
    h = _FakeHandler(headers={
        "X-Pentagent-Token": "do-header",
        "Cookie": "pentagent_token=do-cookie",
    })
    got = viewer.ViewerHandler._extract_token(h, {"token": ["da-query"]})
    assert got == "do-header"


def test_extract_token_prioriza_query_sobre_cookie():
    h = _FakeHandler(headers={"Cookie": "pentagent_token=do-cookie"})
    got = viewer.ViewerHandler._extract_token(h, {"token": ["da-query"]})
    assert got == "da-query"


def test_extract_token_usa_cookie_quando_nao_ha_header_nem_query():
    h = _FakeHandler(headers={"Cookie": "pentagent_token=do-cookie"})
    got = viewer.ViewerHandler._extract_token(h, {})
    assert got == "do-cookie"


def test_extract_token_sem_nada_retorna_vazio():
    h = _FakeHandler(headers={})
    assert viewer.ViewerHandler._extract_token(h, {}) == ""


def test_extract_token_cookie_malformado_nunca_quebra():
    h = _FakeHandler(headers={"Cookie": ";;; isso nao e um cookie valido ;;;"})
    # nunca lanca excecao - na pior hipotese, nao autentica
    got = viewer.ViewerHandler._extract_token(h, {})
    assert got == ""


def test_extract_token_cookie_com_outros_cookies_junto():
    h = _FakeHandler(headers={
        "Cookie": "outro=1; pentagent_token=abc123; mais_um=xyz",
    })
    assert viewer.ViewerHandler._extract_token(h, {}) == "abc123"


# --------------------------------------------------------------------- #
# _authorized / _maybe_set_token_cookie
# --------------------------------------------------------------------- #

class _FakeHandlerAuth(_FakeHandler):
    # reusa o metodo real de extracao de token do handler de verdade -
    # so o estado (headers/token) e falso aqui.
    _extract_token = viewer.ViewerHandler._extract_token

    def __init__(self, token, headers=None):
        super().__init__(headers)
        self.token = token


def test_authorized_sem_token_configurado_sempre_passa_e_nunca_lembra_token():
    h = _FakeHandlerAuth(token="")
    assert viewer.ViewerHandler._authorized(h, {}) is True
    assert getattr(h, "_token_to_remember", None) is None


def test_authorized_com_cookie_certo_passa_e_marca_para_reemitir():
    h = _FakeHandlerAuth(token="s3creto",
                         headers={"Cookie": "pentagent_token=s3creto"})
    assert viewer.ViewerHandler._authorized(h, {}) is True
    assert h._token_to_remember == "s3creto"


def test_authorized_com_cookie_errado_nao_passa():
    h = _FakeHandlerAuth(token="s3creto",
                         headers={"Cookie": "pentagent_token=errado"})
    assert viewer.ViewerHandler._authorized(h, {}) is False
    assert getattr(h, "_token_to_remember", None) is None


class _FakeHandlerSend(_FakeHandlerAuth):
    def __init__(self, token, token_to_remember=None):
        super().__init__(token)
        if token_to_remember is not None:
            self._token_to_remember = token_to_remember
        self.sent_headers = []

    def send_header(self, k, v):
        self.sent_headers.append((k, v))


def test_maybe_set_cookie_so_emite_quando_ha_token_lembrado():
    h = _FakeHandlerSend(token="s3creto", token_to_remember="s3creto")
    viewer.ViewerHandler._maybe_set_token_cookie(h)
    set_cookie = [v for k, v in h.sent_headers if k == "Set-Cookie"]
    assert len(set_cookie) == 1
    assert "pentagent_token=s3creto" in set_cookie[0]
    assert "HttpOnly" in set_cookie[0]
    assert "SameSite=Lax" in set_cookie[0]


def test_maybe_set_cookie_nunca_emite_sem_token_lembrado():
    h = _FakeHandlerSend(token="s3creto", token_to_remember=None)
    viewer.ViewerHandler._maybe_set_token_cookie(h)
    assert h.sent_headers == []


def test_maybe_set_cookie_escapa_caracteres_especiais_do_token():
    h = _FakeHandlerSend(token="tok en;com=especiais",
                         token_to_remember="tok en;com=especiais")
    viewer.ViewerHandler._maybe_set_token_cookie(h)
    set_cookie = [v for k, v in h.sent_headers if k == "Set-Cookie"][0]
    # nao pode conter o ';' ou '=' cru do token dentro do VALOR do cookie
    # (iriam quebrar o parsing de atributos do proprio cookie)
    value_part = set_cookie.split(";", 1)[0]
    assert value_part == "pentagent_token=tok%20en%3Bcom%3Despeciais"


# --------------------------------------------------------------------- #
# Fluxo HTTP completo
# --------------------------------------------------------------------- #

def test_fluxo_completo_autentica_uma_vez_e_navega_so_com_cookie(tmp_path):
    srv, th, base = _start_server(tmp_path, token="tok-p51")
    opener, jar = _opener()
    try:
        # sem token nenhum -> 401
        try:
            _open(opener, f"{base}/")
            assert False, "deveria ter dado 401"
        except urllib.error.HTTPError as e:
            assert e.code == 401

        # autentica uma vez via query
        resp = _open(opener, f"{base}/?token=tok-p51")
        assert resp.status == 200
        cookies = {c.name: c.value for c in jar}
        assert cookies.get("pentagent_token") == "tok-p51"

        # navega por outras paginas SO com o cookie, sem ?token= na URL
        for rota in ("/dashboard", "/settings", "/launch", "/"):
            resp = _open(opener, f"{base}{rota}")
            assert resp.status == 200, rota
    finally:
        _stop(srv, th)


def test_fluxo_completo_formularios_ja_saem_com_token_correto_via_cookie(tmp_path):
    srv, th, base = _start_server(tmp_path, token="tok-p51")
    opener, jar = _opener()
    try:
        _open(opener, f"{base}/?token=tok-p51")  # autentica e pega cookie

        body_settings = _open(opener, f"{base}/settings").read().decode("utf-8")
        assert "token=tok-p51" in body_settings

        body_launch = _open(opener, f"{base}/launch").read().decode("utf-8")
        assert "token=tok-p51" in body_launch
    finally:
        _stop(srv, th)


def test_cookie_de_sessao_antiga_com_token_errado_nunca_autentica(tmp_path):
    # Simula um cookie antigo (de uma instancia anterior do viewer com OUTRO
    # token) - nao pode autenticar contra o token atual do servidor.
    srv, th, base = _start_server(tmp_path, token="tok-novo")
    opener, jar = _opener()
    try:
        req = urllib.request.Request(
            f"{base}/dashboard",
            headers={"Cookie": "pentagent_token=tok-velho", "Connection": "close"})
        try:
            opener.open(req, timeout=5)
            assert False, "deveria ter dado 401 com cookie de token antigo"
        except urllib.error.HTTPError as e:
            assert e.code == 401
    finally:
        _stop(srv, th)


def test_sem_token_configurado_no_servidor_nenhum_cookie_e_necessario(tmp_path):
    srv, th, base = _start_server(tmp_path, token="", launch_enabled=False)
    opener, jar = _opener()
    try:
        resp = _open(opener, f"{base}/")
        assert resp.status == 200
        assert {c.name for c in jar} == set()  # nenhum cookie emitido
    finally:
        _stop(srv, th)
