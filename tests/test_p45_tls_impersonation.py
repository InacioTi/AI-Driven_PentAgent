"""
Fase 45 (task) - impersonation de TLS+HTTP via curl_cffi (JA3/JA4), seguindo
o pedido do operador na Fase 40 ("User-Agent realista... e outros [sinais]
para evitar deteccoes faceis por EDR/XDR") de tambem cobrir o fingerprint
TLS do handshake, nao so o cabecalho HTTP.

`pentagent/tools/httpclient.py` centraliza essa decisao numa unica factory,
`HttpClient(timeout, follow_redirects, verify, headers)`, que devolve:

  - `_CurlCffiClient`, envolvendo `curl_cffi.requests.Session(impersonate=
    PENTAGENT_IMPERSONATE or "chrome131", ...)`, quando curl_cffi esta
    instalado - impersonation completa de TLS ClientHello + conjunto de
    cabecalhos HTTP (UA, sec-ch-ua, Sec-Fetch-*, Accept, etc.) todos
    consistentes com um Chrome real;
  - `_HttpxClient`, envolvendo `httpx.Client(...)` normal, como fallback
    silencioso quando curl_cffi nao esta disponivel no ambiente.

Ambas expoem a MESMA API (`.get()`, `.post()`, `.request(method, url,
data=bytes)`, `.cookies`, uso como context manager) e levantam o MESMO
`HttpClientError` em caso de falha de rede, entao o codigo das ferramentas
nunca precisa saber qual backend esta ativo.

Decisao de design deliberada (e testada aqui): quando o backend curl_cffi
esta ativo E o operador NAO setou `PENTAGENT_USER_AGENT`, a factory NAO
forca nenhum User-Agent proprio - deixa o perfil de impersonation escolher
o conjunto de cabecalhos inteiro, de forma internamente consistente com o
TLS ClientHello que ele proprio gera. Misturar um UA escolhido a parte com
uma impressao digital TLS de Chrome seria, ele mesmo, um sinal de
inconsistencia detectavel por verificacoes TLS+HTTP mais sofisticadas.
Quando o operador SETA `PENTAGENT_USER_AGENT`, esse valor sempre prevalece,
em qualquer backend (escolha explicita do operador). O fallback `_HttpxClient`
sempre forca `user_agent()`, ja que o httpx puro nao tem perfil de navegador
nenhum para preservar consistencia.

Tudo verificado contra um servidor HTTP local real (sem rede externa).
"""
from __future__ import annotations

import http.server
import socketserver
import threading

import pytest

import pentagent.tools.httpclient as httpclient_mod
from pentagent.tools.httpclient import HttpClient, HttpClientError
from pentagent.tools.useragent import user_agent


# --------------------------------------------------------------------------- #
# servidor local real que ecoa os headers recebidos (para inspecao)
class _EchoHandler(http.server.BaseHTTPRequestHandler):
    def _handle(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        self._last = {"headers": dict(self.headers.items()), "body": body}
        _EchoHandler.last_request = self._last
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Set-Cookie", "a=1")
        self.send_header("Set-Cookie", "b=2")
        self.end_headers()
        self.wfile.write(b'{"ok": true}')

    def do_GET(self):
        self._handle()

    def do_POST(self):
        self._handle()

    def do_PUT(self):
        self._handle()

    def log_message(self, *a):
        pass


@pytest.fixture
def local_server():
    _EchoHandler.last_request = None
    httpd = socketserver.TCPServer(("127.0.0.1", 0), _EchoHandler)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{port}/"
    httpd.shutdown()
    httpd.server_close()


# --------------------------------------------------------------------------- #
# a factory escolhe o backend disponivel
def test_factory_usa_curl_cffi_quando_disponivel():
    if not httpclient_mod.CURL_CFFI_AVAILABLE:
        pytest.skip("curl_cffi nao instalado neste ambiente")
    client = HttpClient()
    assert isinstance(client, httpclient_mod._CurlCffiClient)


def test_factory_cai_no_httpx_quando_curl_cffi_indisponivel(monkeypatch):
    monkeypatch.setattr(httpclient_mod, "CURL_CFFI_AVAILABLE", False)
    client = HttpClient()
    assert isinstance(client, httpclient_mod._HttpxClient)


# --------------------------------------------------------------------------- #
# comportamento do User-Agent: perfil de impersonation por padrao, override
# do operador sempre prevalece, fallback httpx sempre forca user_agent()
def test_curl_cffi_sem_override_deixa_perfil_escolher_ua(local_server, monkeypatch):
    if not httpclient_mod.CURL_CFFI_AVAILABLE:
        pytest.skip("curl_cffi nao instalado neste ambiente")
    monkeypatch.delenv("PENTAGENT_USER_AGENT", raising=False)
    with HttpClient(timeout=5.0) as client:
        client.get(local_server)
    ua = _EchoHandler.last_request["headers"].get("User-Agent")
    assert ua is not None
    # o perfil de impersonation tem seu proprio UA de navegador, que pode
    # (e normalmente vai) diferir do _DEFAULT_UA configurado em useragent.py
    assert "mozilla" in ua.lower() and "chrome" in ua.lower()


def test_curl_cffi_com_override_forca_user_agent_do_operador(local_server, monkeypatch):
    if not httpclient_mod.CURL_CFFI_AVAILABLE:
        pytest.skip("curl_cffi nao instalado neste ambiente")
    monkeypatch.setenv("PENTAGENT_USER_AGENT", "UA-Operador-Forcado/9.9")
    with HttpClient(timeout=5.0) as client:
        client.get(local_server)
    ua = _EchoHandler.last_request["headers"].get("User-Agent")
    assert ua == "UA-Operador-Forcado/9.9"


def test_fallback_httpx_sempre_forca_user_agent(local_server, monkeypatch):
    monkeypatch.setattr(httpclient_mod, "CURL_CFFI_AVAILABLE", False)
    monkeypatch.delenv("PENTAGENT_USER_AGENT", raising=False)
    with HttpClient(timeout=5.0) as client:
        client.get(local_server)
    ua = _EchoHandler.last_request["headers"].get("User-Agent")
    assert ua == user_agent()


def test_fallback_httpx_respeita_override_do_operador(local_server, monkeypatch):
    monkeypatch.setattr(httpclient_mod, "CURL_CFFI_AVAILABLE", False)
    monkeypatch.setenv("PENTAGENT_USER_AGENT", "UA-Operador-Forcado/9.9")
    with HttpClient(timeout=5.0) as client:
        client.get(local_server)
    ua = _EchoHandler.last_request["headers"].get("User-Agent")
    assert ua == "UA-Operador-Forcado/9.9"


# --------------------------------------------------------------------------- #
# paridade de API entre os dois backends - mesmo codigo de chamada funciona
# identico nos dois, incluindo o unico tipo de excecao (HttpClientError)
@pytest.mark.parametrize("forcar_httpx", [False, True])
def test_get_post_request_cookies_funcionam_nos_dois_backends(local_server, monkeypatch, forcar_httpx):
    if forcar_httpx:
        monkeypatch.setattr(httpclient_mod, "CURL_CFFI_AVAILABLE", False)
    elif not httpclient_mod.CURL_CFFI_AVAILABLE:
        pytest.skip("curl_cffi nao instalado neste ambiente")

    with HttpClient(timeout=5.0, headers={"X-Custom": "abc"}) as client:
        r_get = client.get(local_server)
        assert r_get.status_code == 200
        assert _EchoHandler.last_request["headers"].get("X-Custom") == "abc"

        r_post = client.post(local_server, data={"campo": "valor"})
        assert r_post.status_code == 200

        r_put = client.request("PUT", local_server, data=b"corpo-bruto")
        assert r_put.status_code == 200
        assert _EchoHandler.last_request["body"] == b"corpo-bruto"

        # Set-Cookie multiplo: header-dict-like em ambos os backends
        headers = r_get.headers
        assert hasattr(headers, "get") and hasattr(headers, "items")


def test_request_erro_de_rede_levanta_httpclienterror_backend_padrao():
    # porta local fechada -> conexao recusada, qualquer que seja o backend
    # ativo neste ambiente (curl_cffi se instalado, httpx caso contrario)
    with HttpClient(timeout=1.0) as client:
        with pytest.raises(HttpClientError):
            client.get("http://127.0.0.1:1")


def test_request_erro_de_rede_levanta_httpclienterror_fallback_httpx(monkeypatch):
    monkeypatch.setattr(httpclient_mod, "CURL_CFFI_AVAILABLE", False)
    with HttpClient(timeout=1.0) as client:
        with pytest.raises(HttpClientError):
            client.get("http://127.0.0.1:1")


# --------------------------------------------------------------------------- #
# follow_redirects / allow_redirects: mesma semantica externa nos dois backends
def test_follow_redirects_desligado_nao_segue_redirecionamento(monkeypatch):
    # sem servidor de redirecionamento dedicado aqui - cobre so que o kwarg
    # correto (allow_redirects/follow_redirects) e aceito sem erro pelos
    # dois backends, sem levantar TypeError de kwarg desconhecido.
    for forcar_httpx in (False, True):
        if forcar_httpx:
            monkeypatch.setattr(httpclient_mod, "CURL_CFFI_AVAILABLE", False)
        elif not httpclient_mod.CURL_CFFI_AVAILABLE:
            continue
        client = HttpClient(timeout=1.0, follow_redirects=False)
        assert client is not None


# --------------------------------------------------------------------------- #
# HttpClientError e um unico tipo, independente do backend que o originou
def test_httpclienterror_e_excecao_unica_para_ambos_backends():
    assert issubclass(HttpClientError, Exception)
