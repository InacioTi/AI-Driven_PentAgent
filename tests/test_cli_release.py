"""Fase 23-E/F - CLI 'pentagent release' (sbom/sign/verify)."""
from __future__ import annotations

import json

from pentagent.cli import main


def test_cli_release_sbom(tmp_path, capsys):
    out = tmp_path / "sbom.json"
    rc = main(["release", "sbom", "--out", str(out)])
    assert rc == 0
    assert out.exists()
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["bomFormat"] == "CycloneDX"


def test_cli_release_sign_e_verify(tmp_path):
    sbom_out = tmp_path / "sbom.json"
    main(["release", "sbom", "--out", str(sbom_out)])
    rc = main(["release", "sign", "--dir", str(tmp_path), "--file", "sbom.json",
              "--key", "segredo", "--approver", "inacio"])
    assert rc == 0
    assert (tmp_path / "release.signature.json").exists()

    rc_ok = main(["release", "verify", "--dir", str(tmp_path), "--key", "segredo"])
    assert rc_ok == 0

    rc_bad = main(["release", "verify", "--dir", str(tmp_path), "--key", "errada"])
    assert rc_bad == 1


def test_cli_release_sign_sem_file_erro(tmp_path, capsys):
    rc = main(["release", "sign", "--dir", str(tmp_path)])
    assert rc == 2


def test_cli_release_sign_arquivo_inexistente_erro(tmp_path):
    rc = main(["release", "sign", "--dir", str(tmp_path), "--file", "nao-existe"])
    assert rc == 2


def test_cli_release_verify_sem_manifesto_erro(tmp_path):
    rc = main(["release", "verify", "--dir", str(tmp_path)])
    assert rc == 1
