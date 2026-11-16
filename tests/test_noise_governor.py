"""Fase 22: governor de ruido por host (pentagent.safety.throttle)."""
from __future__ import annotations

import time

from pentagent.safety.throttle import THROTTLE, HostThrottle, host_of


def test_host_of_extrai_hostname_de_url():
    assert host_of("https://www.virgocrm.com.br/login") == "www.virgocrm.com.br"
    assert host_of("http://127.0.0.1:8008/x") == "127.0.0.1"


def test_host_of_aceita_host_puro():
    assert host_of("exemplo.com") == "exemplo.com"


def test_profile_off_nunca_espera():
    t = HostThrottle()
    t.configure("off")
    assert t.wait("https://alvo.com/a") == 0.0
    assert t.wait("https://alvo.com/b") == 0.0


def test_configure_perfil_desconhecido_cai_em_off():
    t = HostThrottle()
    applied = t.configure("turbo-nao-existe")
    assert applied == "off"
    assert t.profile == "off"


def test_configure_perfil_valido_aplica_intervalo():
    t = HostThrottle()
    applied = t.configure("aggressive")
    assert applied == "aggressive"
    start = time.monotonic()
    t.wait("https://alvo.com/a")
    t.wait("https://alvo.com/a")  # segunda chamada pro MESMO host deve pausar
    elapsed = time.monotonic() - start
    assert elapsed >= 0.04  # perfil aggressive = 0.05s de intervalo minimo


def test_hosts_diferentes_nao_se_bloqueiam():
    t = HostThrottle()
    t.configure("quiet")  # 1.0s por host
    start = time.monotonic()
    t.wait("https://a.com/x")
    t.wait("https://b.com/x")  # host DIFERENTE: sem espera
    elapsed = time.monotonic() - start
    assert elapsed < 0.5


def test_observe_429_aumenta_recuo_e_200_recupera():
    t = HostThrottle()
    t.configure("balanced")  # 0.25s base
    t.observe("https://alvo.com/x", 429)
    with t._lock:
        depois_429 = t._extra_backoff.get("alvo.com", 0.0)
    assert depois_429 > 0.0
    t.observe("https://alvo.com/x", 200)
    with t._lock:
        depois_200 = t._extra_backoff.get("alvo.com", 0.0)
    assert depois_200 < depois_429


def test_observe_sem_perfil_ligado_nao_faz_nada():
    t = HostThrottle()
    t.configure("off")
    t.observe("https://alvo.com/x", 429)
    with t._lock:
        assert t._extra_backoff == {}


def test_reset_limpa_estado_mas_mantem_perfil():
    t = HostThrottle()
    t.configure("balanced")
    t.observe("https://alvo.com/x", 429)
    t.reset()
    with t._lock:
        assert t._extra_backoff == {} and t._next_allowed == {}
    assert t.profile == "balanced"


def test_singleton_processo_comeca_off_e_e_reconfiguravel():
    # garante que outros testes nao deixem o singleton ligado (isolamento)
    THROTTLE.configure("off")
    assert THROTTLE.profile == "off"
    assert THROTTLE.wait("https://qualquer.com/x") == 0.0
    THROTTLE.configure("off")  # restaura para nao afetar outros testes
