"""
pentagent.safety.throttle - Governor de ruido por host (Fase 22).

Motivacao: ferramentas nativas HTTP (dirfuzz em especial, que dispara N
requisicoes CONCORRENTES contra o mesmo alvo) podem gerar um volume de
trafico perceptivel pelo lado defensivo (WAF/IDS, rate-limit de API) sem que
o operador tenha controle fino sobre isso - hoje o unico limite e o numero de
threads (``--dirfuzz-threads``/parametro da ferramenta), que nao reage a
respostas do alvo.

Este modulo da (1) um espacamento MINIMO, por host, entre requisicoes das
ferramentas nativas HTTP e (2) recuo (backoff) automatico quando o alvo
responde 429 (Too Many Requests) ou 503 (Service Unavailable) - sem LLM, sem
alterar Guard/Scope, sem decisao heuristica: so timing.

Desligado por padrao (perfil "off", intervalo 0.0): comportamento legado
preservado byte-a-byte, nenhum teste existente afetado, nenhuma sobrecarga em
runs dry/mock. O operador liga explicitamente via
``--noise-profile {quiet,balanced,aggressive}`` (e "off" tambem pode ser
passado explicitamente para desligar algo ligado por configuracao).

Isso NAO e um guardrail de autorizacao (isso e papel do Guard/Scope) - e so
uma cortesia operacional para runs contra alvos reais onde ruido de rede
importa.
"""
from __future__ import annotations

import threading
import time
from typing import Dict, Optional
from urllib.parse import urlparse

# Intervalo MINIMO (segundos) entre duas requisicoes para o MESMO host, por
# perfil. "off" preserva o comportamento legado (sem nenhuma pausa).
PROFILES: Dict[str, float] = {
    "off": 0.0,
    "aggressive": 0.05,
    "balanced": 0.25,
    "quiet": 1.0,
}

_BACKOFF_FACTOR = 2.0
_BACKOFF_MAX_S = 30.0


def host_of(url_or_host: str) -> str:
    """Extrai o host (sem porta) de uma URL; aceita tambem um host puro."""
    s = str(url_or_host or "")
    if "//" in s:
        try:
            return (urlparse(s).hostname or "").lower()
        except Exception:
            return ""
    return s.strip().lower()


class HostThrottle:
    """Espacamento minimo por host + recuo em 429/503. Thread-safe."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._profile = "off"
        self._base_interval = 0.0
        self._next_allowed: Dict[str, float] = {}
        self._extra_backoff: Dict[str, float] = {}

    def configure(self, profile: Optional[str]) -> str:
        """Define o perfil ativo. Perfil desconhecido cai em 'off' (fail-safe:
        nunca pausa requisicoes por engano com um valor digitado errado)."""
        p = (profile or "off").strip().lower()
        if p not in PROFILES:
            p = "off"
        with self._lock:
            self._profile = p
            self._base_interval = PROFILES[p]
            self._next_allowed.clear()
            self._extra_backoff.clear()
        return p

    @property
    def profile(self) -> str:
        return self._profile

    def wait(self, url_or_host: str) -> float:
        """Bloqueia o tempo necessario pra respeitar o espacamento do host.

        Retorna quantos segundos a chamada dormiu (0.0 se nao houve espera,
        inclusive quando o perfil esta 'off')."""
        if self._base_interval <= 0.0:
            return 0.0
        host = host_of(url_or_host)
        if not host:
            return 0.0
        now = time.monotonic()
        with self._lock:
            interval = self._base_interval + self._extra_backoff.get(host, 0.0)
            next_at = self._next_allowed.get(host, 0.0)
            sleep_for = max(0.0, next_at - now)
            self._next_allowed[host] = now + sleep_for + interval
        if sleep_for > 0:
            time.sleep(sleep_for)
        return sleep_for

    def observe(self, url_or_host: str, status_code: Optional[int]) -> None:
        """Ajusta o recuo do host com base na resposta observada.

        429/503 aumenta o recuo extra (multiplicativo, com teto); qualquer
        outra resposta reduz o recuo extra gradualmente (recuperacao)."""
        if self._base_interval <= 0.0 or status_code is None:
            return
        host = host_of(url_or_host)
        if not host:
            return
        with self._lock:
            cur = self._extra_backoff.get(host, 0.0)
            if status_code in (429, 503):
                base = cur if cur > 0 else self._base_interval
                self._extra_backoff[host] = min(_BACKOFF_MAX_S, base * _BACKOFF_FACTOR)
            elif cur > 0:
                self._extra_backoff[host] = max(0.0, cur / _BACKOFF_FACTOR)

    def reset(self) -> None:
        """Limpa o estado por host (mantem o perfil configurado)."""
        with self._lock:
            self._next_allowed.clear()
            self._extra_backoff.clear()


# singleton de processo usado pelas ferramentas nativas HTTP (pentagent/tools/http.py)
THROTTLE = HostThrottle()
