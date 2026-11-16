"""
pentagent.tools.session - Store de sessao (cookies/headers) compartilhado.

Fase 6: depois que ``auth_login`` autentica, os cookies e cabecalhos de sessao
precisam ser REUSADOS pelas ferramentas HTTP nativas (``http_request``,
``dirfuzz``, ``http_probe``) sem que o agente precise reenviar credenciais.

O armazenamento e por origem (``scheme://host:port``), em memoria, e espelha o
que tambem e persistido no grafo do alvo (``TargetGraph.sessions``) para
sobreviver a ``state.json``. Este modulo NAO importa o grafo (evita ciclo):
o orchestrator e quem sincroniza os dois lados.

Uso tipico:
    from pentagent.tools.session import SESSION
    SESSION.add("http://alvo/admin", cookies={"sessao": "abc"})
    SESSION.headers_for("http://alvo/x")   # -> {"Cookie": "sessao=abc"}
"""
from __future__ import annotations

from typing import Dict, Optional
from urllib.parse import urlparse


def origin_of(url: str) -> str:
    """Normaliza uma URL para a origem ``scheme://host[:port]``."""
    u = urlparse(url or "")
    if not u.scheme or not u.netloc:
        return ""
    return f"{u.scheme}://{u.netloc}"


class SessionStore:
    """Cookies/headers de sessao por origem, com reuso e sem persistencia."""

    def __init__(self) -> None:
        self._sessions: Dict[str, dict] = {}

    # ------------------------------------------------------------------ #
    def add(self, url: str, cookies: Optional[dict] = None,
            headers: Optional[dict] = None, source: str = "auth_login") -> dict:
        origin = origin_of(url)
        if not origin:
            return {}
        node = self._sessions.setdefault(
            origin, {"origin": origin, "cookies": {}, "headers": {},
                     "source": source})
        node["cookies"].update({str(k): str(v) for k, v in (cookies or {}).items()})
        node["headers"].update({str(k): str(v) for k, v in (headers or {}).items()})
        return node

    def set_headers(self, url: str, headers: Optional[dict]) -> dict:
        return self.add(url, headers=headers)

    def get(self, url: str) -> Optional[dict]:
        return self._sessions.get(origin_of(url))

    def headers_for(self, url: str) -> Dict[str, str]:
        """Headers prontos (Cookie + extras) para REUSO na origem da URL."""
        node = self._sessions.get(origin_of(url))
        if not node:
            return {}
        hdrs = dict(node.get("headers") or {})
        cookies = node.get("cookies") or {}
        if cookies:
            hdrs["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
        return hdrs

    def cookies_for(self, url: str) -> Dict[str, str]:
        node = self._sessions.get(origin_of(url))
        return dict(node.get("cookies") or {}) if node else {}

    def all(self) -> Dict[str, dict]:
        return dict(self._sessions)

    def hydrate(self, sessions: Optional[dict]) -> int:
        """Recarrega sessoes previamente persistidas (ex: de ``state.json``)."""
        n = 0
        for origin, node in (sessions or {}).items():
            if not isinstance(node, dict):
                continue
            self._sessions.setdefault(
                origin, {"origin": origin, "cookies": {}, "headers": {},
                         "source": node.get("source", "state")})
            self._sessions[origin]["cookies"].update(node.get("cookies") or {})
            self._sessions[origin]["headers"].update(node.get("headers") or {})
            n += 1
        return n

    def clear(self) -> None:
        self._sessions.clear()


# singleton de processo usado pelas ferramentas nativas
SESSION = SessionStore()


# --------------------------------------------------------------------------- #
# Fase 22: importacao de sessao autenticada capturada manualmente.
def _origin_from_domain(domain: str, secure: bool = True) -> str:
    """Converte um dominio de cookie (ex.: '.virgocrm.com.br') numa origem
    'scheme://host' usada pelo SessionStore. secure=False usa http://."""
    d = str(domain or "").lstrip(".").strip()
    if not d:
        return ""
    return f"{'https' if secure else 'http'}://{d}"


def load_session_cookies(path) -> Dict[str, dict]:
    """Le um arquivo JSON de cookies capturado manualmente pelo operador
    (ex.: exportado de uma sessao ja autenticada no proprio navegador) e
    normaliza para o formato aceito por ``SessionStore.hydrate``.

    Motivacao: nem todo login e viavel de reproduzir via ``auth_login``
    (MFA, captcha, SSO corporativo) - deixar o operador IMPORTAR cookies de
    uma sessao que ele mesmo abriu e autorizou e mais confiavel do que so dar
    uma dica de credenciais para a IA "tentar" logar (ver ``--creds``).

    Aceita DOIS formatos de arquivo:
      1) nativo: {"<origin>": {"cookies": {...}, "headers": {...}}, ...}
      2) lista "flat" (formato comum de extensoes de navegador tipo Cookie
         Editor/EditThisCookie): [{"domain": "...", "name": "...",
         "value": "...", "secure": true}, ...]

    Item invalido dentro de uma lista e ignorado (best-effort: um cookie mal
    formado nao deve impedir os demais). Arquivo ilegivel ou com JSON
    invalido levanta ValueError - fail-closed, o operador sabe explicitamente
    que NADA foi carregado em vez de seguir com um subconjunto silencioso.

    Nunca loga nem retorna os VALORES dos cookies em texto para fora deste
    retorno estruturado - quem chama (orchestrator) so deve imprimir/auditar
    contagens e origens, nunca os valores.
    """
    import json
    from pathlib import Path as _Path

    try:
        raw = _Path(path).read_text(encoding="utf-8")
        data = json.loads(raw)
    except OSError as e:
        raise ValueError(f"nao foi possivel ler o arquivo: {e}") from e
    except json.JSONDecodeError as e:
        raise ValueError(f"JSON invalido: {e}") from e

    out: Dict[str, dict] = {}

    if isinstance(data, dict):
        for origin, node in data.items():
            if not isinstance(node, dict):
                continue
            out[str(origin)] = {
                "cookies": {str(k): str(v)
                            for k, v in (node.get("cookies") or {}).items()},
                "headers": {str(k): str(v)
                            for k, v in (node.get("headers") or {}).items()},
                "source": "session-cookies-file",
            }
        return out

    if isinstance(data, list):
        for item in data:
            if not isinstance(item, dict):
                continue
            name = item.get("name")
            value = item.get("value")
            domain = item.get("domain")
            if not name or value is None or not domain:
                continue
            origin = _origin_from_domain(domain, secure=bool(item.get("secure", True)))
            if not origin:
                continue
            node = out.setdefault(
                origin, {"cookies": {}, "headers": {}, "source": "session-cookies-file"})
            node["cookies"][str(name)] = str(value)
        return out

    raise ValueError("formato nao reconhecido (esperado objeto ou lista JSON)")
