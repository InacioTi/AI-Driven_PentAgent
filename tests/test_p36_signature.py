"""
Testes da Fase 14 / P3.6 - assinatura formal do relatorio (hash+timestamp+aprovador).

Problema tratado: o relatorio terminava com "Pentester responsavel: ____", sem
vinculo criptografico entre o documento entregue e o momento/aprovador da
emissao. Este modulo (`pentagent.reporting.signature`) grava um manifesto
`report.signature.json` com o SHA-256 dos artefatos do pacote, o aprovador, o
timestamp e - se houver chave - um HMAC-SHA256 sobre o digest.

Guardrails verificados aqui:
  * `verify_signature` e FAIL-CLOSED: manifesto ausente, hash divergente ou HMAC
    invalido => valid=False;
  * adulterar o report.md apos assinar quebra a verificacao;
  * digerir o mesmo conjunto de artefatos e DETERMINISTICO (ordena por path);
  * HMAC sem chave para validar => valid=False (nao "passa" por omissao);
  * escopo honesto: prova INTEGRIDADE + ATRIBUICAO ao processo, nao PKI.
"""
from __future__ import annotations

import json

from pentagent.reporting import signature as S


def _pkg(tmp_path, text="relatorio v1"):
    (tmp_path / "report.md").write_text(text, encoding="utf-8")
    return tmp_path


# --------------------------------------------------------------------------- #
# hash_file
def test_hash_file_ausente_e_vazio(tmp_path):
    assert S.hash_file(tmp_path / "nao-existe") == ""


def test_hash_file_confere_com_sha256(tmp_path):
    import hashlib
    p = tmp_path / "x.txt"
    p.write_bytes(b"abc")
    assert S.hash_file(p) == hashlib.sha256(b"abc").hexdigest()


# --------------------------------------------------------------------------- #
# sign_report
def test_sign_report_grava_manifesto_com_hash_e_aprovador(tmp_path):
    _pkg(tmp_path)
    man = S.sign_report(tmp_path, approver="Maria")
    assert man["schema"] == S.SCHEMA
    assert man["approver"] == "Maria"
    assert man["algorithm"] == "sha256"
    assert man["digest"]
    assert any(a["path"] == "report.md" for a in man["artifacts"])
    assert (tmp_path / S.SIGNATURE_FILE).exists()


def test_sign_report_sem_relatorio_falha(tmp_path):
    import pytest
    with pytest.raises(FileNotFoundError):
        S.sign_report(tmp_path, approver="x")


def test_sign_report_inclui_artefatos_existentes(tmp_path):
    _pkg(tmp_path)
    (tmp_path / "report.sarif").write_text("{}", encoding="utf-8")
    man = S.sign_report(tmp_path, approver="x")
    paths = {a["path"] for a in man["artifacts"]}
    assert paths == {"report.md", "report.sarif"}


def test_digest_e_deterministico(tmp_path):
    _pkg(tmp_path)
    a = S.sign_report(tmp_path, approver="x", signed_at="T")["digest"]
    b = S.sign_report(tmp_path, approver="x", signed_at="T")["digest"]
    assert a == b


# --------------------------------------------------------------------------- #
# verify_signature
def test_verify_valido_apos_assinatura(tmp_path):
    _pkg(tmp_path)
    S.sign_report(tmp_path, approver="Maria")
    v = S.verify_signature(tmp_path)
    assert v["valid"] is True
    assert v["approver"] == "Maria"
    assert v["artifactCount"] == 1


def test_verify_sem_manifesto_e_fail_closed(tmp_path):
    _pkg(tmp_path)
    v = S.verify_signature(tmp_path)
    assert v["valid"] is False
    assert "ausente" in v["reason"]


def test_verify_detecta_adulteracao_do_relatorio(tmp_path):
    _pkg(tmp_path)
    S.sign_report(tmp_path, approver="x")
    (tmp_path / "report.md").write_text("relatorio ADULTERADO", encoding="utf-8")
    v = S.verify_signature(tmp_path)
    assert v["valid"] is False
    assert "hash divergente" in v["reason"]


def test_verify_detecta_artefato_removido(tmp_path):
    _pkg(tmp_path)
    (tmp_path / "report.sarif").write_text("{}", encoding="utf-8")
    S.sign_report(tmp_path, approver="x")
    (tmp_path / "report.sarif").unlink()
    v = S.verify_signature(tmp_path)
    assert v["valid"] is False
    assert "ausente" in v["reason"]


# --------------------------------------------------------------------------- #
# HMAC
def test_hmac_assinatura_e_verificacao(tmp_path):
    _pkg(tmp_path)
    man = S.sign_report(tmp_path, approver="x", key="segredo")
    assert man["algorithm"] == "hmac-sha256" and man["hmac"]
    v = S.verify_signature(tmp_path, key="segredo")
    assert v["valid"] is True


def test_hmac_chave_errada_falha(tmp_path):
    _pkg(tmp_path)
    S.sign_report(tmp_path, approver="x", key="segredo")
    v = S.verify_signature(tmp_path, key="outro")
    assert v["valid"] is False
    assert "HMAC invalido" in v["reason"]


def test_hmac_sem_chave_para_validar_falha(tmp_path):
    _pkg(tmp_path)
    S.sign_report(tmp_path, approver="x", key="segredo")
    v = S.verify_signature(tmp_path)  # sem key e sem env
    assert v["valid"] is False
    assert "nenhuma chave" in v["reason"]


# --------------------------------------------------------------------------- #
# read_signature / markdown_section
def test_read_signature_none_quando_ausente(tmp_path):
    assert S.read_signature(tmp_path) is None


def test_read_signature_tolera_json_invalido(tmp_path):
    (tmp_path / S.SIGNATURE_FILE).write_text("{ nao json", encoding="utf-8")
    assert S.read_signature(tmp_path) is None


def test_markdown_section_vazia_sem_manifesto(tmp_path):
    assert S.markdown_section(tmp_path) == ""


def test_markdown_section_mostra_verificacao_ok(tmp_path):
    _pkg(tmp_path)
    S.sign_report(tmp_path, approver="Maria", signed_at="2026-01-01T00:00:00")
    md = S.markdown_section(tmp_path)
    assert "## Assinatura do Relatorio (P3.6)" in md
    assert "Maria" in md
    assert "OK (integridade conferida)" in md


def test_markdown_section_mostra_falha_apos_adulteracao(tmp_path):
    _pkg(tmp_path)
    S.sign_report(tmp_path, approver="x")
    (tmp_path / "report.md").write_text("mudou", encoding="utf-8")
    md = S.markdown_section(tmp_path)
    assert "FALHOU" in md


def test_manifesto_e_json_valido_em_disco(tmp_path):
    _pkg(tmp_path)
    S.sign_report(tmp_path, approver="x")
    data = json.loads((tmp_path / S.SIGNATURE_FILE).read_text(encoding="utf-8"))
    assert data["digest"] == S.read_signature(tmp_path)["digest"]
