"""
Fase 40 (task) - User-Agent realista e consistente em todas as ferramentas,
para evitar deteccao trivial por EDR/XDR/WAF.

Ate aqui, cada ferramenta nativa HTTP anunciava a propria identidade no
cabecalho User-Agent (ex.: "pentagent-auth_login/0.1") e as ferramentas de
mercado chamadas via shell usavam o default de cada uma ("sqlmap/1.x
(http://sqlmap.org)", "Go-http-client/1.1" do Nuclei, "feroxbuster/x.y.z")
- um IOC trivial que qualquer regra de assinatura basica bloqueia/alerta no
primeiro request, antes mesmo do teste comecar. `pentagent/tools/useragent.py`
centraliza um UA generico (navegador comum) configuravel via
`PENTAGENT_USER_AGENT`.

Desde a Fase 41, as ferramentas nativas Python nao usam mais httpx
diretamente: passaram a usar `pentagent.tools.httpclient.HttpClient`, que
(quando curl_cffi esta instalado) faz impersonation completa de TLS+HTTP de
um navegador real (ex.: "chrome131"), deixando o proprio perfil de
impersonation decidir o User-Agent (e o resto do cabecalho consistente com
ele) - a MENOS que o operador force um valor via `PENTAGENT_USER_AGENT`,
caso em que esse valor sempre prevalece, em qualquer backend. Por isso os
testes abaixo nao comparam mais o UA capturado a `user_agent()` em todos os
casos (isso dependeria do backend disponivel no ambiente) - verificam, sim,
que (a) nunca vaza a assinatura literal da ferramenta/biblioteca e (b)
sempre parece um navegador real. O comportamento fino de qual backend
decide o UA, e a precedencia do override do operador, e coberto em
`tests/test_p41_tls_impersonation.py`.

Limitacao DELIBERADAMENTE documentada e nao escondida: sem curl_cffi
instalado (fallback httpx puro), o fingerprint TLS (JA3/JA4) continua sendo
o de uma biblioteca Python, nao o de um navegador - so o cabecalho HTTP fica
realista nesse caso.

Tudo mockado/offline - nenhum teste aqui faz rede real.
"""
from __future__ import annotations

import http.server
import socketserver
import threading

import pytest

from pentagent.tools import auth, browser, cloud, fuzz, http as http_tool, identity
from pentagent.tools.httpclient import HttpClientError
from pentagent.tools.spec import build_command, get_spec
from pentagent.tools.useragent import _DEFAULT_UA, apply_boto_user_agent, user_agent


def _parece_navegador_real(ua):
    """UA plausivel de navegador: tem 'Mozilla' e 'Chrome' ou 'Safari', e
    nao vaza nenhuma assinatura de biblioteca/ferramenta."""
    if not ua:
        return False
    baixo = ua.lower()
    if "pentagent" in baixo or "python" in baixo or "go-http-client" in baixo:
        return False
    return "mozilla" in baixo and ("chrome" in baixo or "safari" in baixo)


# --------------------------------------------------------------------------- #
# user_agent() - default e override via env var
def test_user_agent_default_e_navegador_generico():
    assert user_agent() == _DEFAULT_UA
    assert "pentagent" not in user_agent().lower()
    assert "python" not in user_agent().lower()


def test_user_agent_override_via_env_var(monkeypatch):
    monkeypatch.setenv("PENTAGENT_USER_AGENT", "UA-Customizado-Operador/1.0")
    assert user_agent() == "UA-Customizado-Operador/1.0"


def test_user_agent_env_var_vazia_cai_no_default(monkeypatch):
    monkeypatch.setenv("PENTAGENT_USER_AGENT", "   ")
    assert user_agent() == _DEFAULT_UA


# --------------------------------------------------------------------------- #
# Ferramentas nativas httpx - servidor local real capturando o header
class _CaptureHandler(http.server.BaseHTTPRequestHandler):
    captured_ua = {"value": None}

    def do_GET(self):
        _CaptureHandler.captured_ua["value"] = self.headers.get("User-Agent")
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(b"<html><body>ok</body></html>")

    def do_POST(self):
        self.do_GET()

    def log_message(self, *a):  # silencia o log padrao do BaseHTTPRequestHandler
        pass


@pytest.fixture
def local_server():
    _CaptureHandler.captured_ua["value"] = None
    httpd = socketserver.TCPServer(("127.0.0.1", 0), _CaptureHandler)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{port}/"
    httpd.shutdown()
    httpd.server_close()


def test_http_probe_usa_user_agent_realista(local_server):
    http_tool.http_probe([local_server])
    ua = _CaptureHandler.captured_ua["value"]
    assert _parece_navegador_real(ua)


def test_http_probe_respeita_override_do_operador(local_server, monkeypatch):
    monkeypatch.setenv("PENTAGENT_USER_AGENT", "UA-Customizado-Operador/1.0")
    http_tool.http_probe([local_server])
    ua = _CaptureHandler.captured_ua["value"]
    assert ua == user_agent()


def test_http_request_usa_user_agent_realista(local_server):
    http_tool.http_request("GET", local_server)
    ua = _CaptureHandler.captured_ua["value"]
    assert _parece_navegador_real(ua)


def test_header_probe_usa_user_agent_realista(local_server):
    http_tool.header_probe(local_server)
    ua = _CaptureHandler.captured_ua["value"]
    assert _parece_navegador_real(ua)


def test_form_probe_usa_user_agent_realista(local_server):
    http_tool.form_probe(local_server)
    ua = _CaptureHandler.captured_ua["value"]
    assert _parece_navegador_real(ua)


def test_auth_login_usa_user_agent_realista(local_server):
    auth.auth_login_cli(f"{local_server} --user a --pass b")
    ua = _CaptureHandler.captured_ua["value"]
    assert _parece_navegador_real(ua)


def test_inject_fuzz_usa_user_agent_realista(local_server):
    status, _ = fuzz._get(local_server, timeout=5.0)
    assert status == 200
    ua = _CaptureHandler.captured_ua["value"]
    assert _parece_navegador_real(ua)


def test_browser_http_get_usa_user_agent_realista(local_server):
    browser._http_get(local_server, timeout=5.0)
    ua = _CaptureHandler.captured_ua["value"]
    assert _parece_navegador_real(ua)


# --------------------------------------------------------------------------- #
# identity.py / cloud.py - URLs remotas fixas; desde a Fase 41 passam pelo
# `HttpClient` central (nao mais httpx.Client direto), entao o spy agora
# substitui `identity.HttpClient` / `cloud.HttpClient` e captura os kwargs
# de headers que CADA FERRAMENTA monta - a decisao de qual User-Agent vai
# no fio e responsabilidade exclusiva de httpclient.py (ver
# tests/test_p41_tls_impersonation.py), entao essas ferramentas nao devem
# mais injetar um "User-Agent" proprio no dict de headers.
class _SpyHttpClient:
    """Substitui a factory `HttpClient` e aborta ANTES de qualquer rede
    real - HttpClientError e o mesmo tipo que uma falha de rede legitima
    produziria, entao o `except HttpClientError` ja existente em cada
    ferramenta absorve o abortamento sem precisar de um caminho especial
    so para teste."""
    captured_headers = {}

    def __init__(self, *_a, headers=None, **_k):
        _SpyHttpClient.captured_headers = dict(headers or {})

    def __enter__(self):
        return self

    def __exit__(self, *_a):
        return False

    def get(self, *_a, **_k):
        raise HttpClientError("rede real bloqueada neste teste (so captura headers)")

    def post(self, *_a, **_k):
        raise HttpClientError("rede real bloqueada neste teste (so captura headers)")


def test_cloud_aad_tenant_probe_nao_forca_user_agent_proprio(monkeypatch):
    monkeypatch.setattr(identity, "HttpClient", _SpyHttpClient)
    identity.cloud_aad_tenant_probe_cli("exemplo.com")
    assert "User-Agent" not in _SpyHttpClient.captured_headers


def test_cloud_aad_user_probe_nao_forca_user_agent_proprio(monkeypatch):
    monkeypatch.setattr(identity, "HttpClient", _SpyHttpClient)
    identity.cloud_aad_user_probe_cli("user@exemplo.com")
    assert "User-Agent" not in _SpyHttpClient.captured_headers
    assert _SpyHttpClient.captured_headers.get("Content-Type") == "application/json"


def test_cloud_azure_blob_probe_nao_forca_user_agent_proprio(monkeypatch):
    monkeypatch.setattr(cloud, "HttpClient", _SpyHttpClient)
    cloud.cloud_azure_blob_probe_cli("conta/container")
    assert "User-Agent" not in _SpyHttpClient.captured_headers


def test_cloud_gcs_probe_nao_forca_user_agent_proprio(monkeypatch):
    monkeypatch.setattr(cloud, "HttpClient", _SpyHttpClient)
    cloud.cloud_gcs_probe_cli("bucket-exemplo")
    assert "User-Agent" not in _SpyHttpClient.captured_headers


# --------------------------------------------------------------------------- #
# boto3 S3 - substituicao REAL do User-Agent (nao so acrescimo), verificado
# contra o botocore de verdade interceptando ANTES do envio de rede real.
def test_apply_boto_user_agent_substitui_assinatura_do_botocore():
    import boto3
    from botocore import UNSIGNED
    from botocore.config import Config
    import botocore.endpoint as ep

    client = boto3.client("s3", region_name="us-east-1",
                          config=Config(signature_version=UNSIGNED))
    apply_boto_user_agent(client, service="s3")

    captured = {}
    orig_create = ep.Endpoint.create_request

    def _spy(self, params, operation_model=None):
        req = orig_create(self, params, operation_model)
        captured["ua"] = req.headers.get("User-Agent")
        raise SystemExit  # nunca deixa a requisicao sair de verdade

    orig_attr = ep.Endpoint.create_request
    ep.Endpoint.create_request = _spy
    try:
        with pytest.raises(SystemExit):
            client.list_objects_v2(Bucket="bucket-exemplo-xyz", MaxKeys=1)
    finally:
        ep.Endpoint.create_request = orig_attr

    ua = captured.get("ua")
    assert isinstance(ua, (bytes, str))
    ua_str = ua.decode() if isinstance(ua, bytes) else ua
    assert ua_str == user_agent()
    assert "Boto3" not in ua_str and "Botocore" not in ua_str


# --------------------------------------------------------------------------- #
# Ferramentas de mercado (shell) - UA generico no comando montado, nunca o
# default da propria ferramenta ("sqlmap/...", "Go-http-client/1.1", etc.)
def test_nuclei_run_usa_user_agent_realista_no_header():
    cmd = build_command("nuclei_run", {"url": "http://alvo"})
    assert f'-H "User-Agent: {user_agent()}"' in cmd
    argv = get_spec("nuclei_run").argv({"url": "http://alvo"})
    assert argv[5] == "-H"
    assert argv[6] == f"User-Agent: {user_agent()}"


def test_sqlmap_run_substitui_assinatura_padrao():
    cmd = build_command("sqlmap_run", {"url": "http://alvo/item?id=1"})
    assert f'--user-agent="{user_agent()}"' in cmd
    assert "sqlmap.org" not in cmd
    argv = get_spec("sqlmap_run").argv({"url": "http://alvo/item?id=1"})
    assert f"--user-agent={user_agent()}" in argv


def test_dirsearch_run_usa_user_agent_realista():
    cmd = build_command("dirsearch_run", {"url": "http://alvo"})
    assert f'--user-agent="{user_agent()}"' in cmd
    assert cmd.startswith('dirsearch -u "http://alvo" --format=plain --no-color -q')
    argv = get_spec("dirsearch_run").argv({"url": "http://alvo"})
    assert f"--user-agent={user_agent()}" in argv


def test_feroxbuster_run_substitui_assinatura_padrao():
    cmd = build_command("feroxbuster_run", {"url": "http://alvo"})
    assert f"-a {user_agent()}" in cmd or f'-a "{user_agent()}"' in cmd
    assert cmd.startswith('feroxbuster -u "http://alvo" --no-state --quiet')
    argv = get_spec("feroxbuster_run").argv({"url": "http://alvo"})
    assert "-a" in argv and user_agent() in argv
