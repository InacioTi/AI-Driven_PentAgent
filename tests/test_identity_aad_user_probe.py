"""
Fase 21 - cloud_aad_user_probe: enumeracao ANONIMA de usuario especifico
no Azure AD/Entra ID via GetCredentialType (IfExistsResult), SEM testar
nenhuma senha. Complementa cloud_aad_tenant_probe (Fase 18), que so cobre
o tenant como um todo.

Cobre:
  - cloud_aad_user_probe_cli: usuario existente (gerenciado/federado),
    usuario inexistente, throttle;
  - parse_cloud_aad_user_probe: parser estruturado;
  - ToolSpec/build_command: validacao de parametros e comando canonico;
  - Scope: o dominio do e-mail e capturado pela extracao GENERICA de hosts;
  - Guard.evaluate(): SAFE no escopo, BLOCKED fora dele;
  - dispatch()/run_native(): roteamento ate cloud_aad_user_probe_cli;
  - engagements.profiles: tipo "identity" referencia a nova ferramenta.

Tudo mockado (sem rede).
"""
from __future__ import annotations

import pytest

from pentagent.engagements.profiles import PROFILES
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
    """Simula httpx.Client para o endpoint GetCredentialType."""

    def __init__(self, *_a, **_k):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *_a):
        return False

    def post(self, url, json=None, **_k):
        email = (json or {}).get("Username", "")
        if "existe@contoso.com" == email:
            return _FakeResp(200, {"IfExistsResult": 0})
        if "federado@contoso.com" == email:
            return _FakeResp(200, {
                "IfExistsResult": 2,
                "FederationRedirectUrl": "https://adfs.contoso.com/sso",
            })
        if "throttle@contoso.com" == email:
            return _FakeResp(200, {"IfExistsResult": 5, "ThrottleStatus": 1})
        if "naoexiste@contoso.com" == email:
            return _FakeResp(200, {"IfExistsResult": 1})
        return _FakeResp(400, {})


@pytest.fixture()
def fake_httpx(monkeypatch):
    monkeypatch.setattr(identity, "httpx",
                        type("_H", (), {"Client": _FakeClient,
                                        "HTTPError": Exception}))
    yield


# --------------------------------------------------------------------------- #
def test_usuario_existe(fake_httpx):
    out = identity.cloud_aad_user_probe_cli("existe@contoso.com")
    assert "usuario=existe@contoso.com" in out
    assert "if_exists_result: 0 (existe)" in out
    assert "federado: NAO" in out
    parsed = identity.parse_cloud_aad_user_probe(out)
    assert parsed["exists"] is True
    assert parsed["federated"] is False


def test_usuario_nao_existe(fake_httpx):
    out = identity.cloud_aad_user_probe_cli("naoexiste@contoso.com")
    assert "if_exists_result: 1 (nao existe)" in out
    parsed = identity.parse_cloud_aad_user_probe(out)
    assert parsed["exists"] is False


def test_usuario_federado(fake_httpx):
    out = identity.cloud_aad_user_probe_cli("federado@contoso.com")
    assert "federado: SIM" in out
    assert "federation_redirect_url: https://adfs.contoso.com/sso" in out
    parsed = identity.parse_cloud_aad_user_probe(out)
    assert parsed["federated"] is True
    assert parsed["exists"] is True
    assert parsed["federation_redirect_url"] == "https://adfs.contoso.com/sso"


def test_usuario_throttle(fake_httpx):
    out = identity.cloud_aad_user_probe_cli("throttle@contoso.com")
    assert "if_exists_result: 5" in out
    assert "throttle_status: 1" in out
    parsed = identity.parse_cloud_aad_user_probe(out)
    assert parsed["throttle_status"] == 1


def test_sem_argumentos():
    out = identity.cloud_aad_user_probe_cli("")
    assert out.startswith("[erro] uso:")


def test_email_invalido_rejeitado():
    out = identity.cloud_aad_user_probe_cli("nao-e-email")
    assert out.startswith("[erro] email/UPN invalido:")


def test_endpoint_erro_http(fake_httpx):
    out = identity.cloud_aad_user_probe_cli("outro@dominio-desconhecido.com")
    assert out.startswith("[erro]")


# --------------------------------------------------------------------------- #
# ToolSpec / build_command / aliases
def test_tool_spec_registrado():
    spec = get_spec("cloud_aad_user_probe")
    assert spec is not None
    assert spec.risk == "safe"


def test_build_command():
    cmd = build_command("cloud_aad_user_probe", {"email": "user@contoso.com"})
    assert cmd == "cloud_aad_user_probe user@contoso.com"


def test_build_command_email_invalido_rejeitado():
    with pytest.raises(ToolValidationError):
        build_command("cloud_aad_user_probe", {"email": "nao e email"})


@pytest.mark.parametrize("alias", ["aad_user_probe", "user_probe"])
def test_aliases_resolvem(alias):
    assert get_spec(alias) is get_spec("cloud_aad_user_probe")


# --------------------------------------------------------------------------- #
# Scope: dominio do e-mail e capturado pela extracao GENERICA de hosts
def test_scope_permite_dominio_do_email_na_allowlist():
    cmd = build_command("cloud_aad_user_probe", {"email": "user@contoso.com"})
    sc = Scope(["contoso.com"])
    ok, motivo = sc.check_command(cmd)
    assert ok, motivo


def test_scope_bloqueia_dominio_do_email_fora_da_allowlist():
    cmd = build_command("cloud_aad_user_probe", {"email": "user@contoso.com"})
    sc = Scope(["outrodominio.com"])
    ok, motivo = sc.check_command(cmd)
    assert not ok
    assert "fora do escopo" in motivo


def test_guard_safe_no_escopo():
    g = Guard(Scope(["contoso.com"]))
    d = g.evaluate("cloud_aad_user_probe user@contoso.com")
    assert d.verdict == SAFE


def test_guard_blocked_fora_do_escopo():
    g = Guard(Scope(["outrodominio.com"]))
    d = g.evaluate("cloud_aad_user_probe user@contoso.com")
    assert d.verdict == BLOCKED


# --------------------------------------------------------------------------- #
# dispatch() / run_native()
def test_dispatch_roteia_para_cloud_aad_user_probe_cli(monkeypatch):
    assert "cloud_aad_user_probe" in NATIVE_TOOLS
    monkeypatch.setattr(
        "pentagent.tools.base.cloud_aad_user_probe_cli",
        lambda args, timeout=15.0: "cloud_aad_user_probe: usuario=user@contoso.com")
    res = dispatch("cloud_aad_user_probe user@contoso.com", timeout=5)
    assert res.exit_code == 0
    assert "user@contoso.com" in res.output


# --------------------------------------------------------------------------- #
# engagements.profiles: tipo "identity" agora referencia a nova ferramenta
def test_tipo_identity_referencia_user_probe():
    eng = PROFILES["identity"]
    tools_usados = {t for item in eng.items for t in item.tools}
    assert "cloud_aad_user_probe" in tools_usados
