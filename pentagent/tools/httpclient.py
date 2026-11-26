"""
pentagent.tools.httpclient - Cliente HTTP com impersonation de TLS real
(task - segunda parte da Fase 40, apos o User-Agent generico).

Mesmo depois de normalizar o header User-Agent (``pentagent.tools.
useragent``), o HANDSHAKE TLS das ferramentas nativas Python ainda tinha
uma impressao digital (JA3/JA4) de OpenSSL puro via httpx - distinguivel
de um navegador real por qualquer TLS fingerprinting PASSIVO, mesmo sem
olhar pro conteudo HTTP (a propria ordem de cifras/extensoes do
ClientHello ja denuncia "isto nao e um navegador"). Este modulo usa
``curl_cffi`` (embute o libcurl-impersonate, que reproduz BYTE A BYTE o
ClientHello de um Chrome real) quando a biblioteca esta instalada, com
DEGRADACAO SILENCIOSA para ``httpx`` puro se ``curl_cffi`` nao estiver
disponivel (plataforma sem wheel pre-compilada, por exemplo) - a
ferramenta nunca para de funcionar, so perde a camada extra de disfarce
de TLS nesse caso (continua com o User-Agent generico de
``pentagent.tools.useragent``).

Decisao de design - consistencia acima de customizacao por padrao: quando
``curl_cffi`` esta ativo E o operador NAO definiu ``PENTAGENT_USER_AGENT``,
o header User-Agent NAO e forcado pelos callers. O perfil de impersonation
(``chrome131`` por padrao) ja monta um conjunto de headers INTERNAMENTE
CONSISTENTE com a TLS fingerprint (sec-ch-ua, Sec-Fetch-*, Accept, etc.) -
misturar um UA escolhido a parte com uma TLS fingerprint de outro
navegador e, ironicamente, uma discrepancia que fingerprinting mais
sofisticado (TLS+HTTP consistency checks) consegue flagar. Quando o
operador define ``PENTAGENT_USER_AGENT`` explicitamente, esse valor
prevalece de qualquer forma - e escolha dele aceitar o descasamento.

API exposta (``HttpClient`` + ``HttpClientError``) e identica
independente do backend, entao nenhum callsite dos tools precisa saber
qual biblioteca esta por tras: ``with HttpClient(timeout=..., 
follow_redirects=..., verify=..., headers=...) as c: c.get(url)`` /
``c.post(url, data=...)`` / ``c.post(url, json=...)``, resposta com
``.status_code``/``.text``/``.content``/``.headers``/``.json()``/
``.cookies`` em ambos os backends.

Limitacao conhecida (nao escondida): isto cobre so as ferramentas
nativas Python. O ``cloud_s3_probe`` (boto3) usa a pilha HTTP propria do
botocore/urllib3, que nao tem um ponto de troca de backend TLS tao
simples quanto trocar um `httpx.Client` por um `curl_cffi.Session` - fica
como limitacao conhecida, documentada, nao escondida. Ferramentas de
mercado chamadas via shell (nuclei, sqlmap, dirsearch, feroxbuster) tem
pilha TLS PROPRIA do binario, completamente fora do alcance deste modulo
Python.
"""
from __future__ import annotations

import os
from typing import Any, Dict, Optional

from pentagent.tools.useragent import user_agent

try:
    from curl_cffi import requests as _curl_requests
    from curl_cffi.requests.exceptions import RequestException as _CurlRequestException
    CURL_CFFI_AVAILABLE = True
except Exception:  # import pode falhar por plataforma sem wheel, lib nativa ausente etc.
    CURL_CFFI_AVAILABLE = False
    _curl_requests = None
    _CurlRequestException = Exception  # nunca levantado de fato neste caminho


class HttpClientError(Exception):
    """Erro de rede unificado - a MESMA excecao independente do backend
    (curl_cffi com impersonation de TLS, ou httpx puro no fallback), pra
    que os callers nao precisem saber (nem capturar) o tipo nativo de
    cada biblioteca."""


# Perfil de impersonation (ver lista completa em curl_cffi.requests.
# impersonate.BrowserTypeLiteral). chrome131 casa com o Chrome/131.0.0.0
# do UA generico default em pentagent/tools/useragent.py.
IMPERSONATE_PROFILE = os.environ.get("PENTAGENT_IMPERSONATE", "chrome131")


class _CurlCffiClient:
    def __init__(self, timeout: float, follow_redirects: bool, verify: bool,
                headers: Optional[Dict[str, str]]):
        self._follow_redirects = follow_redirects
        hdrs = dict(headers or {})
        # So forca UA quando o operador pediu explicitamente - ver
        # docstring do modulo (consistencia TLS+headers do impersonation).
        if os.environ.get("PENTAGENT_USER_AGENT", "").strip():
            hdrs["User-Agent"] = user_agent()
        self._session = _curl_requests.Session(
            impersonate=IMPERSONATE_PROFILE, timeout=timeout, verify=verify,
            headers=hdrs or None)

    def __enter__(self) -> "_CurlCffiClient":
        return self

    def __exit__(self, *_exc: Any) -> bool:
        self._session.close()
        return False

    @property
    def cookies(self):
        """Cookies acumulados na sessao (jar) - mesma API em ambos os
        backends, usada por auth_login/navegacao SPA para persistir a
        sessao autenticada (`pentagent.tools.session.SESSION`)."""
        return self._session.cookies

    def get(self, url: str, **kwargs: Any):
        kwargs.setdefault("allow_redirects", self._follow_redirects)
        try:
            return self._session.get(url, **kwargs)
        except _CurlRequestException as e:
            raise HttpClientError(str(e)) from e

    def post(self, url: str, **kwargs: Any):
        kwargs.setdefault("allow_redirects", self._follow_redirects)
        try:
            return self._session.post(url, **kwargs)
        except _CurlRequestException as e:
            raise HttpClientError(str(e)) from e

    def request(self, method: str, url: str, data: Optional[bytes] = None,
               **kwargs: Any):
        """Metodo generico (PUT/DELETE/HEAD/corpo bruto) - `data` aceita
        bytes crus, igual ao `content=` do httpx (nome diferente, mesma
        semantica de corpo literal sem serializacao)."""
        kwargs.setdefault("allow_redirects", self._follow_redirects)
        try:
            return self._session.request(method, url, data=data, **kwargs)
        except _CurlRequestException as e:
            raise HttpClientError(str(e)) from e


class _HttpxClient:
    """Fallback sem curl_cffi instalado - sem impersonation de TLS, so
    o User-Agent generico (sempre forcado aqui, ja que httpx puro nao
    tem perfil nenhum de navegador pra manter consistente)."""

    def __init__(self, timeout: float, follow_redirects: bool, verify: bool,
                headers: Optional[Dict[str, str]]):
        import httpx
        self._httpx_error = httpx.HTTPError
        hdrs = {"User-Agent": user_agent(), **(headers or {})}
        self._client = httpx.Client(timeout=timeout, follow_redirects=follow_redirects,
                                    verify=verify, headers=hdrs)

    def __enter__(self) -> "_HttpxClient":
        return self

    def __exit__(self, *_exc: Any) -> bool:
        self._client.close()
        return False

    @property
    def cookies(self):
        return self._client.cookies

    def get(self, url: str, **kwargs: Any):
        kwargs.pop("allow_redirects", None)  # httpx: follow_redirects e do Client, nao por-request
        try:
            return self._client.get(url, **kwargs)
        except self._httpx_error as e:
            raise HttpClientError(str(e)) from e

    def post(self, url: str, **kwargs: Any):
        kwargs.pop("allow_redirects", None)
        try:
            return self._client.post(url, **kwargs)
        except self._httpx_error as e:
            raise HttpClientError(str(e)) from e

    def request(self, method: str, url: str, data: Optional[bytes] = None,
               **kwargs: Any):
        """Metodo generico (PUT/DELETE/HEAD/corpo bruto) - `data` mapeado
        para o `content=` do httpx (corpo bruto, sem serializacao)."""
        kwargs.pop("allow_redirects", None)
        try:
            return self._client.request(method, url, content=data, **kwargs)
        except self._httpx_error as e:
            raise HttpClientError(str(e)) from e


def HttpClient(timeout: float = 10.0, follow_redirects: bool = True,
              verify: bool = False, headers: Optional[Dict[str, str]] = None):
    """Fabrica: devolve um client HTTP com a MESMA API (get/post, context
    manager, resposta compativel) independente do backend - curl_cffi
    (impersonation de TLS real) quando disponivel, httpx puro em
    fallback (ver docstring do modulo para a decisao de design)."""
    if CURL_CFFI_AVAILABLE:
        return _CurlCffiClient(timeout, follow_redirects, verify, headers)
    return _HttpxClient(timeout, follow_redirects, verify, headers)
