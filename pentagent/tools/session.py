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
