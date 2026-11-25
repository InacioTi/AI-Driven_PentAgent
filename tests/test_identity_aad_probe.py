"""
Fase 18 - Cobertura identidade/AD (incremento inicial): cloud_aad_tenant_probe
(reconhecimento ANONIMO de tenant Azure AD/Entra ID a partir de um dominio).

Cobre:
  - cloud_aad_tenant_probe_cli: tenant existente (com/sem federacao) e
    dominio sem tenant Azure AD associado;
  - parse_cloud_aad_tenant_probe: parser estruturado;
  - ToolSpec/build_command: validacao de parametros e comando canonico;
  - Scope: o dominio ja e capturado pela extracao GENERICA de hosts (nao
    precisa de caso especial, diferente de bucket S3/container Azure sem
    formato de dominio) - confirmado explicitamente aqui;
  - Guard.evaluate(): SAFE no escopo, BLOCKED (por escopo) fora dele;
  - dispatch()/run_native(): roteamento ate cloud_aad_tenant_probe_cli;
  - engagements.profiles: tipo "identity" registrado e carregavel por alias.

Tudo mockado (sem rede).
"""
from __future__ import annotations

import pytest

from pentagent.engagements.profiles import PROFILES, load_type, normalize_type
from pentagent.safety.guard import BLOCKED, SAFE, Guard
from pentagent.safety.scope import Scope
from pentagent.tools import identity
from pentagent.tools.base import NATIVE_TOOLS, dispatch
from pentagent.tools.spec import ToolValidationError, build_command, get_spec


class _FakeResp:
    def __init__(self, status_code, json_data):
        self.status_code = status_code
        self._json = json_data

    def json(self):
        return self._json


class _FakeClient:
    """Simula httpx.Client para os dois endpoints do AAD recon."""

    def __init__(self, *_a, **_k):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *_a):
        return False

    def get(self, url, **_k):
        if "contoso.com" not in url and "fed.com" not in url:
            return _FakeResp(400, {"error": "invalid_tenant"})
        if "openid-configuration" in url:
            tid = "11111111-2222-3333-4444-555555555555"
            return _FakeResp(200, {"issuer": f"https://sts.windows.net/{tid}/"})
        if "userrealm" in url:
            if "fed.com" in url:
                return _FakeResp(200, {
                    "NameSpaceType": "Federated",
                    "FederationBrandName": "Contoso ADFS",
                    "CloudInstanceName": "microsoftonline.com",
                })
            return _FakeResp(200, {
                "NameSpaceType": "Managed",
                "FederationBrandName": "",
                "CloudInstanceName": "microsoftonline.com",
            })
        return _FakeResp(404, {})


@pytest.fixture()
def fake_httpx(monkeypatch):
    monkeypatch.setattr(identity, "httpx",
                        type("_H", (), {"Client": _FakeClient,
                                        "HTTPError": Exception}))
    yield


# --------------------------------------------------------------------------- #
def test_tenant_federado(fake_httpx):
    out = identity.cloud_aad_tenant_probe_cli("fed.com")
    assert "dominio=fed.com" in out
    assert "tenant_azure_ad: SIM" in out
    assert "tipo: Federated" in out
    assert "federacao: Contoso ADFS" in out
    parsed = identity.parse_cloud_aad_tenant_probe(out)
    assert parsed["tenant_exists"] is True
    assert parsed["namespace_type"] == "Federated"
    assert parsed["tenant_id"] == "11111111-2222-3333-4444-555555555555"


def test_tenant_managed(fake_httpx):
    out = identity.cloud_aad_tenant_probe_cli("contoso.com")
    assert "tenant_azure_ad: SIM" in out
    assert "tipo: Managed" in out
    assert "federacao:" not in out  # vazio, nao reportado
    parsed = identity.parse_cloud_aad_tenant_probe(out)
    assert parsed["namespace_type"] == "Managed"
    assert parsed["federation_brand"] == ""


def test_dominio_sem_tenant_azure_ad(fake_httpx):
    out = identity.cloud_aad_tenant_probe_cli("naoexiste-123.com")
    assert "tenant_azure_ad: NAO" in out
    parsed = identity.parse_cloud_aad_tenant_probe(out)
    assert parsed["tenant_exists"] is False
    assert parsed["tenant_id"] == ""


def test_sem_argumentos():
    out = identity.cloud_aad_tenant_probe_cli("")
    assert out.startswith("[erro] uso:")


def test_dominio_sem_ponto_rejeitado():
    out = identity.cloud_aad_tenant_probe_cli("naodominio")
    assert out.startswith("[erro] dominio invalido:")


# --------------------------------------------------------------------------- #
# ToolSpec / build_command / aliases
def test_tool_spec_registrado():
    spec = get_spec("cloud_aad_tenant_probe")
    assert spec is not None
    assert spec.risk == "safe"


def test_build_command():
    cmd = build_command("aad", {"domain": "contoso.com"})
    assert cmd == "cloud_aad_tenant_probe contoso.com"


def test_build_command_dominio_invalido_rejeitado():
    with pytest.raises(ToolValidationError):
        build_command("aad", {"domain": "nao e um dominio"})


@pytest.mark.parametrize("alias", ["aad", "entra", "azuread", "tenant_probe"])
def test_aliases_resolvem(alias):
    assert get_spec(alias) is get_spec("cloud_aad_tenant_probe")


# --------------------------------------------------------------------------- #
# Scope: dominio e sempre capturado pela extracao GENERICA de hosts (sem
# precisar de caso especial, ao contrario de bucket/container sem ponto)
def test_scope_permite_dominio_na_allowlist():
    cmd = build_command("aad", {"domain": "contoso.com"})
    sc = Scope(["contoso.com"])
    ok, motivo = sc.check_command(cmd)
    assert ok, motivo


def test_scope_bloqueia_dominio_fora_da_allowlist():
    cmd = build_command("aad", {"domain": "contoso.com"})
    sc = Scope(["outrodominio.com"])
    ok, motivo = sc.check_command(cmd)
    assert not ok
    assert "fora do escopo" in motivo


def test_scope_cloud_aad_tenant_probe_nao_esta_em_cloud_resource_tools():
    """Diferente de bucket S3/container Azure, o dominio ja tem formato de
    dominio - nao precisa (e nao deve) entrar em CLOUD_RESOURCE_TOOLS."""
    from pentagent.safety.scope import CLOUD_RESOURCE_TOOLS
    assert "cloud_aad_tenant_probe" not in CLOUD_RESOURCE_TOOLS


def test_guard_safe_no_escopo():
    g = Guard(Scope(["contoso.com"]))
    d = g.evaluate("cloud_aad_tenant_probe contoso.com")
    assert d.verdict == SAFE


def test_guard_blocked_fora_do_escopo():
    g = Guard(Scope(["outrodominio.com"]))
    d = g.evaluate("cloud_aad_tenant_probe contoso.com")
    assert d.verdict == BLOCKED


# --------------------------------------------------------------------------- #
# dispatch() / run_native()
def test_dispatch_roteia_para_cloud_aad_tenant_probe_cli(monkeypatch):
    assert "cloud_aad_tenant_probe" in NATIVE_TOOLS
    monkeypatch.setattr("pentagent.tools.base.cloud_aad_tenant_probe_cli",
                        lambda args, timeout=15.0: "cloud_aad_tenant_probe: dominio=contoso.com")
    res = dispatch("cloud_aad_tenant_probe contoso.com", timeout=5)
    assert res.exit_code == 0
    assert "contoso.com" in res.output


# --------------------------------------------------------------------------- #
# engagements.profiles: tipo "identity" (incremento inicial)
def test_tipo_identity_registrado():
    assert "identity" in PROFILES
    eng = PROFILES["identity"]
    assert eng.id == "identity"
    tools_usados = {t for item in eng.items for t in item.tools}
    assert tools_usados == {"cloud_aad_tenant_probe", "cloud_aad_user_probe",
                            "bbot_run", "ad_ldap_probe"}  # Fase 24-C


@pytest.mark.parametrize("alias", ["identity", "identidade", "ad", "aad",
                                   "entra", "iam", "AD", " ad "])
def test_aliases_de_tipo_resolvem_para_identity(alias):
    assert normalize_type(alias) == "identity"


def test_load_type_identity():
    eng = load_type("ad")
    assert eng.id == "identity"
    assert eng.source == "builtin"
