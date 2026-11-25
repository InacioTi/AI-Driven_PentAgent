"""
Testes da Fase 24-C - reconhecimento ANONIMO de AD on-premise via LDAP
(ad_ldap_probe).

Tudo OFFLINE: usa a propria infraestrutura de teste do ldap3
(MOCK_SYNC + OFFLINE_AD_2012_R2), sem rede real e sem servidor LDAP de
verdade - mesmo espirito dos demais probes anonimos (nenhuma credencial
testada, nenhuma rede nao solicitada).

Cobre:
  - RootDSE via bind anonimo (dominio DNS, nivel funcional, hostname);
  - teste de leitura anonima de objetos: BLOQUEADA (padrao/esperado) vs
    PERMITIDA (ALERTA de configuracao insegura, com sAMAccountName
    exposto - nunca senha/hash);
  - parser estruturado;
  - ToolSpec/alias/risco (SAFE)/dispatch nativo;
  - Guard SAFE no escopo, BLOCKED fora dele;
  - erro claro quando ldap3 nao esta instalado.
"""
from __future__ import annotations

import pytest

from pentagent.engagements.profiles import load_type
from pentagent.safety.guard import BLOCKED, SAFE, Guard
from pentagent.safety.scope import Scope
from pentagent.tools import ad_ldap as ad_ldap_mod
from pentagent.tools.ad_ldap import ad_ldap_probe_cli, parse_ad_ldap_probe
from pentagent.tools.base import NATIVE_TOOLS, dispatch
from pentagent.tools.spec import ToolValidationError, build_command, get_spec


def _patch_ldap(monkeypatch, users=None):
    """Troca Server/Connection do modulo por versoes OFFLINE (ldap3 MOCK_SYNC
    + preset OFFLINE_AD_2012_R2) - sem nenhuma rede real."""
    from ldap3 import MOCK_SYNC, OFFLINE_AD_2012_R2
    from ldap3 import Connection as RealConnection
    from ldap3 import Server as RealServer

    def fake_server(host, port=389, use_ssl=False, get_info=None, connect_timeout=None):
        return RealServer("fake-dc", get_info=OFFLINE_AD_2012_R2)

    def fake_connection(server, auto_bind=False, receive_timeout=None):
        conn = RealConnection(server, client_strategy=MOCK_SYNC)
        for dn, attrs in (users or []):
            conn.strategy.add_entry(dn, attrs)
        return conn

    monkeypatch.setattr(ad_ldap_mod, "Server", fake_server)
    monkeypatch.setattr(ad_ldap_mod, "Connection", fake_connection)


# --------------------------------------------------------------------------- #
# RootDSE + leitura anonima de objetos
def test_ad_ldap_probe_rootdse_basico(monkeypatch):
    _patch_ldap(monkeypatch)
    out = ad_ldap_probe_cli("dc01.ad2012.lab:389")
    assert "bind_anonimo: SIM" in out
    assert "dominio_dns: AD2012.LAB" in out
    assert "dns_hostname: WIN1.AD2012.LAB" in out
    assert "leitura_anonima_de_objetos: BLOQUEADA" in out


def test_ad_ldap_probe_leitura_anonima_permitida_gera_alerta(monkeypatch):
    _patch_ldap(monkeypatch, users=[
        ("cn=jsilva,ou=users,DC=AD2012,DC=LAB",
         {"objectClass": ["user", "person"], "sAMAccountName": "jsilva"}),
        ("cn=mgomes,ou=users,DC=AD2012,DC=LAB",
         {"objectClass": ["user", "person"], "sAMAccountName": "mgomes"}),
    ])
    out = ad_ldap_probe_cli("dc01.ad2012.lab")
    assert "leitura_anonima_de_objetos: PERMITIDA - ALERTA" in out
    assert "jsilva" in out and "mgomes" in out


def test_ad_ldap_probe_nunca_expoe_senha_ou_hash(monkeypatch):
    _patch_ldap(monkeypatch, users=[
        ("cn=jsilva,ou=users,DC=AD2012,DC=LAB",
         {"objectClass": ["user"], "sAMAccountName": "jsilva",
          "unicodePwd": b"SEGREDO-NUNCA-DEVE-APARECER"}),
    ])
    out = ad_ldap_probe_cli("dc01.ad2012.lab")
    assert "SEGREDO-NUNCA-DEVE-APARECER" not in out


def test_ad_ldap_probe_host_sem_porta_usa_default():
    assert ad_ldap_mod._split_host_port("dc01.lab", 389) == ("dc01.lab", 389)
    assert ad_ldap_mod._split_host_port("dc01.lab:636", 389) == ("dc01.lab", 636)


def test_ad_ldap_probe_dn_para_dominio_dns():
    assert ad_ldap_mod._dn_to_dns_domain("DC=corp,DC=local") == "corp.local"
    assert ad_ldap_mod._dn_to_dns_domain("") == ""


# --------------------------------------------------------------------------- #
# Erros
def test_ad_ldap_probe_sem_host_falha():
    out = ad_ldap_probe_cli("")
    assert out.startswith("[erro] uso:")


def test_ad_ldap_probe_ldap3_ausente(monkeypatch):
    monkeypatch.setattr(ad_ldap_mod, "_LDAP3_AVAILABLE", False)
    out = ad_ldap_probe_cli("dc01.lab")
    assert out.startswith("[erro] biblioteca 'ldap3' nao instalada")


# --------------------------------------------------------------------------- #
# Parser
def test_parse_ad_ldap_probe_bloqueada(monkeypatch):
    _patch_ldap(monkeypatch)
    out = ad_ldap_probe_cli("dc01.ad2012.lab")
    parsed = parse_ad_ldap_probe(out)
    assert parsed["bind_anonimo"] is True
    assert parsed["dominio_dns"] == "AD2012.LAB"
    assert parsed["leitura_anonima_permitida"] is False
    assert parsed["usuarios_visiveis_anonimamente"] == []


def test_parse_ad_ldap_probe_permitida(monkeypatch):
    _patch_ldap(monkeypatch, users=[
        ("cn=jsilva,ou=users,DC=AD2012,DC=LAB",
         {"objectClass": ["user"], "sAMAccountName": "jsilva"}),
    ])
    out = ad_ldap_probe_cli("dc01.ad2012.lab")
    parsed = parse_ad_ldap_probe(out)
    assert parsed["leitura_anonima_permitida"] is True
    assert "jsilva" in parsed["usuarios_visiveis_anonimamente"]


# --------------------------------------------------------------------------- #
# ToolSpec / alias / risco / dispatch
def test_build_ad_ldap_probe():
    cmd = build_command("ad_ldap_probe", {"host": "dc01.lab", "ssl": True})
    assert cmd == "ad_ldap_probe dc01.lab --ssl"


def test_build_ad_ldap_probe_rejeita_host_com_injecao():
    with pytest.raises(ToolValidationError):
        build_command("ad_ldap_probe", {"host": "dc01.lab; rm -rf /"})


def test_ad_ldap_probe_risk_safe():
    spec = get_spec("ad_ldap_probe")
    assert spec.risk == "safe"


def test_alias_ad_ldap():
    assert get_spec("ldap_probe").name == "ad_ldap_probe"
    assert get_spec("ad_ldap").name == "ad_ldap_probe"


def test_ad_ldap_probe_e_nativo_e_despachado(monkeypatch):
    assert "ad_ldap_probe" in NATIVE_TOOLS
    _patch_ldap(monkeypatch)
    result = dispatch("ad_ldap_probe dc01.ad2012.lab")
    assert result.exit_code == 0
    assert "bind_anonimo: SIM" in result.output


# --------------------------------------------------------------------------- #
# Guard / Scope
def test_guard_ad_ldap_probe_safe_no_escopo():
    guard = Guard(Scope(["dc01.corp.local"]))
    decision = guard.evaluate("ad_ldap_probe dc01.corp.local:389")
    assert decision.verdict == SAFE, decision.reason


def test_guard_ad_ldap_probe_blocked_fora_do_escopo():
    guard = Guard(Scope(["outra-empresa.com"]))
    decision = guard.evaluate("ad_ldap_probe dc01.corp.local:389")
    assert decision.verdict == BLOCKED, decision.reason


# --------------------------------------------------------------------------- #
# Checklist
def test_identity_type_tem_item_ad_ldap():
    eng = load_type("identity")
    item = next(i for i in eng.items if i.id == "IDENT-RECON-03")
    assert "ad_ldap_probe" in item.tools
    assert item.risk == "safe"
