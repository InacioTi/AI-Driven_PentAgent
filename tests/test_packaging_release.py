"""
Fase 23-E/F - assinatura de release (pentagent.packaging.release).

Mesma filosofia de pentagent.reporting.signature (hash SHA-256 + HMAC
opcional), aplicada a um diretorio de release em vez de um report.md.
"""
from __future__ import annotations

import json

import pytest

from pentagent.packaging import release as rel


@pytest.fixture()
def release_dir(tmp_path):
    (tmp_path / "sbom.json").write_text('{"a": 1}', encoding="utf-8")
    (tmp_path / "code.py").write_text("print('hi')\n", encoding="utf-8")
    return tmp_path


def test_hash_file_vazio_para_inexistente(tmp_path):
    assert rel.hash_file(tmp_path / "nao-existe") == ""


def test_hash_tree_omite_arquivo_ausente(release_dir):
    entries = rel.hash_tree(release_dir, ["sbom.json", "nao-existe.txt"])
    assert [e["path"] for e in entries] == ["sbom.json"]


def test_hash_tree_e_ordenado_por_path(release_dir):
    entries = rel.hash_tree(release_dir, ["code.py", "sbom.json"])
    assert [e["path"] for e in entries] == ["code.py", "sbom.json"]


def test_sign_release_sem_arquivos_levanta(tmp_path):
    with pytest.raises(FileNotFoundError):
        rel.sign_release(tmp_path, ["nao-existe.txt"])


def test_sign_release_sem_chave_nao_tem_hmac(release_dir):
    manifest = rel.sign_release(release_dir, ["sbom.json", "code.py"])
    assert manifest["hmac"] == ""
    assert manifest["hmacAlgorithm"] == ""
    assert manifest["schema"] == rel.SCHEMA
    assert len(manifest["files"]) == 2


def test_sign_release_com_chave_gera_hmac(release_dir):
    manifest = rel.sign_release(release_dir, ["sbom.json", "code.py"], key="k1")
    assert manifest["hmac"]
    assert manifest["hmacAlgorithm"] == "HMAC-SHA256"


def test_sign_release_usa_env_quando_sem_key_explicita(release_dir, monkeypatch):
    monkeypatch.setenv("PENTAGENT_SIGN_KEY", "da-env")
    manifest = rel.sign_release(release_dir, ["sbom.json"])
    assert manifest["hmac"]


def test_write_manifest_grava_json(release_dir):
    manifest = rel.sign_release(release_dir, ["sbom.json"], key="k1")
    out = rel.write_manifest(release_dir, manifest)
    assert out.exists()
    assert json.loads(out.read_text(encoding="utf-8"))["hmac"] == manifest["hmac"]


def test_verify_release_ok_com_chave_certa(release_dir):
    manifest = rel.sign_release(release_dir, ["sbom.json", "code.py"], key="k1")
    rel.write_manifest(release_dir, manifest)
    v = rel.verify_release(release_dir, key="k1")
    assert v["valid"] is True
    assert v["files"] == 2


def test_verify_release_chave_errada_e_invalido(release_dir):
    manifest = rel.sign_release(release_dir, ["sbom.json"], key="k1")
    rel.write_manifest(release_dir, manifest)
    v = rel.verify_release(release_dir, key="chave-errada")
    assert v["valid"] is False
    assert "hmac" in v["reason"].lower()


def test_verify_release_detecta_arquivo_alterado(release_dir):
    manifest = rel.sign_release(release_dir, ["sbom.json", "code.py"], key="k1")
    rel.write_manifest(release_dir, manifest)
    (release_dir / "code.py").write_text("print('hacked')\n", encoding="utf-8")
    v = rel.verify_release(release_dir, key="k1")
    assert v["valid"] is False
    assert "code.py" in v["reason"]


def test_verify_release_detecta_arquivo_removido(release_dir):
    manifest = rel.sign_release(release_dir, ["sbom.json", "code.py"], key="k1")
    rel.write_manifest(release_dir, manifest)
    (release_dir / "code.py").unlink()
    v = rel.verify_release(release_dir, key="k1")
    assert v["valid"] is False


def test_verify_release_sem_manifesto_e_invalido(tmp_path):
    v = rel.verify_release(tmp_path)
    assert v["valid"] is False
    assert "nao encontrado" in v["reason"]


def test_verify_release_manifesto_json_invalido(tmp_path):
    (tmp_path / rel.MANIFEST_FILE).write_text("{nao e json", encoding="utf-8")
    v = rel.verify_release(tmp_path)
    assert v["valid"] is False


def test_verify_release_schema_desconhecido_e_invalido(tmp_path):
    (tmp_path / rel.MANIFEST_FILE).write_text(
        json.dumps({"schema": "outra-coisa"}), encoding="utf-8")
    v = rel.verify_release(tmp_path)
    assert v["valid"] is False


def test_verify_release_sem_hmac_no_manifesto_nao_exige_chave(release_dir):
    """Manifesto gravado SEM chave (hash puro) verifica mesmo sem
    PENTAGENT_SIGN_KEY - a exigencia de chave so entra quando o manifesto
    diz que foi assinado com HMAC."""
    manifest = rel.sign_release(release_dir, ["sbom.json"])  # sem key
    rel.write_manifest(release_dir, manifest)
    v = rel.verify_release(release_dir)
    assert v["valid"] is True


def test_verify_release_exige_chave_quando_manifesto_tem_hmac(release_dir):
    manifest = rel.sign_release(release_dir, ["sbom.json"], key="k1")
    rel.write_manifest(release_dir, manifest)
    v = rel.verify_release(release_dir)  # sem --key
    assert v["valid"] is False
    assert "chave" in v["reason"].lower()
