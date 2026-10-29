"""
Fase 21 - cloud_iam_policy_lint: analise ESTATICA/heuristica de documento
de politica IAM (AWS) local, fornecido pelo operador - sem chamada de API
nem credencial de nuvem.

Cobre:
  - cloud_iam_policy_lint_cli: admin efetivo, privilege escalation
    conhecido, wildcard de servico sensivel, Principal publico (com/sem
    Condition), NotAction/NotResource, Deny ignorado, policy sem achados;
  - parse_cloud_iam_policy_lint: parser estruturado;
  - ToolSpec/build_command: validacao de parametros (arquivo precisa
    existir) e comando canonico;
  - Scope: o CAMINHO do artefato NAO e tratado como dominio mesmo com
    nome tipo 'policy.json' (bug real corrigido nesta mesma Fase via
    NATIVE_LOCAL_ARTIFACT_TOOLS, que tambem corrige bin_hash);
  - Guard.evaluate(): SAFE;
  - dispatch()/run_native(): roteamento ate cloud_iam_policy_lint_cli;
  - engagements.profiles: tipo "cloud" referencia a nova ferramenta.

Tudo local (arquivo em disco), sem rede.
"""
from __future__ import annotations

import json

import pytest

from pentagent.engagements.profiles import PROFILES
from pentagent.safety.guard import SAFE, Guard
from pentagent.safety.scope import NATIVE_LOCAL_ARTIFACT_TOOLS, Scope
from pentagent.tools import iam_lint
from pentagent.tools.base import NATIVE_TOOLS, dispatch
from pentagent.tools.spec import ToolValidationError, build_command, get_spec


@pytest.fixture()
def policy_file(tmp_path):
    def _write(doc):
        p = tmp_path / "policy.json"
        p.write_text(json.dumps(doc), encoding="utf-8")
        return str(p)
    return _write


# --------------------------------------------------------------------------- #
def test_admin_efetivo(policy_file):
    path = policy_file({"Version": "2012-10-17", "Statement": [
        {"Sid": "Admin", "Effect": "Allow", "Action": "*", "Resource": "*"},
    ]})
    out = iam_lint.cloud_iam_policy_lint_cli(path)
    assert "ADMIN EFETIVO" in out
    assert "[Admin]" in out
    parsed = iam_lint.parse_cloud_iam_policy_lint(out)
    assert parsed["statements"] == 1
    assert len(parsed["achados"]) == 1


def test_privilege_escalation_conhecido(policy_file):
    path = policy_file({"Version": "2012-10-17", "Statement": [
        {"Sid": "Esc", "Effect": "Allow",
         "Action": ["iam:PassRole", "sts:AssumeRole"], "Resource": "*"},
    ]})
    out = iam_lint.cloud_iam_policy_lint_cli(path)
    assert "PRIVILEGE ESCALATION" in out
    assert "iam:passrole" in out
    assert "sts:assumerole" in out


def test_wildcard_de_servico_sensivel(policy_file):
    path = policy_file({"Version": "2012-10-17", "Statement": [
        {"Sid": "S3All", "Effect": "Allow", "Action": "s3:*", "Resource": "*"},
    ]})
    out = iam_lint.cloud_iam_policy_lint_cli(path)
    assert "WILDCARD DE SERVICO" in out
    assert "s3:*" in out


def test_principal_publico_sem_condicao(policy_file):
    path = policy_file({"Version": "2012-10-17", "Statement": [
        {"Sid": "Pub", "Effect": "Allow", "Principal": "*",
         "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"},
    ]})
    out = iam_lint.cloud_iam_policy_lint_cli(path)
    assert "PRINCIPAL PUBLICO" in out


def test_principal_publico_com_condicao_marca_diferente(policy_file):
    path = policy_file({"Version": "2012-10-17", "Statement": [
        {"Sid": "PubCond", "Effect": "Allow", "Principal": "*",
         "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*",
         "Condition": {"StringEquals": {"aws:SourceArn": "arn:x"}}},
    ]})
    out = iam_lint.cloud_iam_policy_lint_cli(path)
    assert "PRINCIPAL PUBLICO" not in out
    assert "com Condition" in out


def test_not_action_e_not_resource(policy_file):
    path = policy_file({"Version": "2012-10-17", "Statement": [
        {"Sid": "NotA", "Effect": "Allow", "NotAction": ["iam:*"],
         "Resource": "*"},
        {"Sid": "NotR", "Effect": "Allow", "Action": "s3:GetObject",
         "NotResource": "arn:aws:s3:::safe/*"},
    ]})
    out = iam_lint.cloud_iam_policy_lint_cli(path)
    assert "NotAction usado" in out
    assert "NotResource usado" in out


def test_deny_e_ignorado(policy_file):
    path = policy_file({"Version": "2012-10-17", "Statement": [
        {"Sid": "D", "Effect": "Deny", "Action": "*", "Resource": "*"},
    ]})
    out = iam_lint.cloud_iam_policy_lint_cli(path)
    assert "achados: 0" in out
    assert "nenhum achado heuristico" in out


def test_policy_sem_achados(policy_file):
    path = policy_file({"Version": "2012-10-17", "Statement": [
        {"Sid": "Read", "Effect": "Allow", "Action": "s3:GetObject",
         "Resource": "arn:aws:s3:::meu-bucket/publico/*"},
    ]})
    out = iam_lint.cloud_iam_policy_lint_cli(path)
    assert "achados: 0" in out


def test_sem_argumentos():
    out = iam_lint.cloud_iam_policy_lint_cli("")
    assert out.startswith("[erro] uso:")


def test_arquivo_inexistente():
    out = iam_lint.cloud_iam_policy_lint_cli("/tmp/nao-existe-pentagent-xyz.json")
    assert out.startswith("[erro]")


def test_json_invalido(tmp_path):
    p = tmp_path / "ruim.json"
    p.write_text("{nao e json", encoding="utf-8")
    out = iam_lint.cloud_iam_policy_lint_cli(str(p))
    assert out.startswith("[erro] JSON invalido")


def test_documento_sem_statement(tmp_path):
    p = tmp_path / "semstatement.json"
    p.write_text(json.dumps({"Version": "2012-10-17"}), encoding="utf-8")
    out = iam_lint.cloud_iam_policy_lint_cli(str(p))
    assert "nao parece uma politica IAM" in out


# --------------------------------------------------------------------------- #
# ToolSpec / build_command / aliases
def test_tool_spec_registrado():
    spec = get_spec("cloud_iam_policy_lint")
    assert spec is not None
    assert spec.risk == "safe"


def test_build_command_arquivo_existente(policy_file):
    path = policy_file({"Version": "2012-10-17", "Statement": []})
    cmd = build_command("cloud_iam_policy_lint", {"path": path})
    assert cmd.startswith("cloud_iam_policy_lint ")
    assert path in cmd


def test_build_command_arquivo_inexistente_rejeitado():
    with pytest.raises(ToolValidationError):
        build_command("cloud_iam_policy_lint",
                      {"path": "/tmp/nao-existe-pentagent-xyz.json"})


@pytest.mark.parametrize("alias", ["iam_policy_lint", "iam_lint"])
def test_aliases_resolvem(alias):
    assert get_spec(alias) is get_spec("cloud_iam_policy_lint")


# --------------------------------------------------------------------------- #
# Scope: caminho do artefato NAO e domino, mesmo com nome 'policy.json'
# (bug real corrigido nesta Fase - bin_hash tinha o mesmo problema)
def test_scope_nao_bloqueia_nome_de_artefato_tipo_dominio():
    sc = Scope(["127.0.0.1"])
    ok, motivo = sc.check_command("cloud_iam_policy_lint /tmp/policy.json")
    assert ok, motivo


def test_scope_ainda_bloqueia_url_explicita_fora_do_escopo():
    sc = Scope(["127.0.0.1"])
    ok, motivo = sc.check_command(
        "cloud_iam_policy_lint http://evil.example.com/policy.json")
    assert not ok
    assert "evil.example.com" in motivo


def test_bin_hash_tambem_corrigido_pelo_mesmo_fix():
    """Regressao: bin_hash tinha o MESMO bug (nome de artefato '.json'
    lido como dominio fora de escopo) antes de NATIVE_LOCAL_ARTIFACT_TOOLS."""
    sc = Scope(["127.0.0.1"])
    ok, motivo = sc.check_command("bin_hash /tmp/relatorio.json")
    assert ok, motivo


def test_native_local_artifact_tools_cobre_as_duas_ferramentas():
    assert NATIVE_LOCAL_ARTIFACT_TOOLS == frozenset(
        {"bin_hash", "cloud_iam_policy_lint"})


# --------------------------------------------------------------------------- #
# Guard
def test_guard_safe(policy_file):
    path = policy_file({"Version": "2012-10-17", "Statement": []})
    g = Guard(Scope(["127.0.0.1"]))
    d = g.evaluate(f"cloud_iam_policy_lint {path}")
    assert d.verdict == SAFE


# --------------------------------------------------------------------------- #
# dispatch() / run_native()
def test_dispatch_roteia_para_cloud_iam_policy_lint_cli(monkeypatch):
    assert "cloud_iam_policy_lint" in NATIVE_TOOLS
    monkeypatch.setattr(
        "pentagent.tools.base.cloud_iam_policy_lint_cli",
        lambda args, timeout=15.0: "cloud_iam_policy_lint: /tmp/policy.json\n  statements: 0 | achados: 0")
    res = dispatch("cloud_iam_policy_lint /tmp/policy.json", timeout=5)
    assert res.exit_code == 0
    assert "policy.json" in res.output


# --------------------------------------------------------------------------- #
# engagements.profiles: tipo "cloud" agora referencia a nova ferramenta
def test_tipo_cloud_referencia_iam_policy_lint():
    eng = PROFILES["cloud"]
    tools_usados = {t for item in eng.items for t in item.tools}
    assert "cloud_iam_policy_lint" in tools_usados
