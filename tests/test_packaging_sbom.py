"""
Fase 23-E/F - SBOM (pentagent.packaging.sbom): CycloneDX deterministico,
sem rede, gerado SO a partir dos requirements*.txt JA PINADOS.
"""
from __future__ import annotations

import json

from pentagent.packaging.sbom import (
    build_sbom,
    parse_pinned_requirements,
    sbom_for_project,
    write_sbom,
)


def test_parse_pinned_requirements_ignora_comentario_e_linha_vazia(tmp_path):
    p = tmp_path / "req.txt"
    p.write_text("# comentario\n\nhttpx==0.28.1\nrich==15.0.0  \n", encoding="utf-8")
    assert parse_pinned_requirements(p) == [("httpx", "0.28.1"), ("rich", "15.0.0")]


def test_parse_pinned_requirements_segue_dash_r(tmp_path):
    base = tmp_path / "requirements.txt"
    base.write_text("httpx==0.28.1\n", encoding="utf-8")
    dev = tmp_path / "requirements-dev.txt"
    dev.write_text("-r requirements.txt\npytest==9.1.1\n", encoding="utf-8")
    assert parse_pinned_requirements(dev) == [("httpx", "0.28.1"),
                                               ("pytest", "9.1.1")]


def test_parse_pinned_requirements_ignora_range_nao_pinado(tmp_path):
    p = tmp_path / "req.txt"
    p.write_text("httpx>=0.28.0\nrich~=15.0\nflask==2.0.0\n", encoding="utf-8")
    assert parse_pinned_requirements(p) == [("flask", "2.0.0")]


def test_parse_pinned_requirements_arquivo_inexistente_e_vazio(tmp_path):
    assert parse_pinned_requirements(tmp_path / "nao-existe.txt") == []


def test_parse_pinned_requirements_ultima_ocorrencia_vence(tmp_path):
    p = tmp_path / "req.txt"
    p.write_text("httpx==0.27.0\nhttpx==0.28.1\n", encoding="utf-8")
    assert parse_pinned_requirements(p) == [("httpx", "0.28.1")]


def test_build_sbom_schema_basico():
    sbom = build_sbom([("httpx", "0.28.1"), ("rich", "15.0.0")],
                      project_version="9.9.9")
    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["metadata"]["component"]["version"] == "9.9.9"
    names = [c["name"] for c in sbom["components"]]
    assert names == sorted(names)
    assert {"httpx", "rich"} <= set(names)
    httpx_c = next(c for c in sbom["components"] if c["name"] == "httpx")
    assert httpx_c["purl"] == "pkg:pypi/httpx@0.28.1"


def test_build_sbom_e_deterministico():
    a = build_sbom([("z", "1"), ("a", "2")], project_version="1.0")
    b = build_sbom([("a", "2"), ("z", "1")], project_version="1.0")
    assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


def test_sbom_for_project_le_requirements_reais_do_repo():
    sbom = sbom_for_project()
    names = {c["name"] for c in sbom["components"]}
    # dependencias de runtime conhecidas do projeto (ver requirements.txt)
    assert "httpx" in names
    assert "rich" in names
    # dependencias de dev tambem entram (requirements-dev.txt)
    assert "pytest" in names


def test_write_sbom_grava_json_valido(tmp_path):
    out = tmp_path / "dist" / "sbom.json"
    sbom = write_sbom(out, project_version="1.2.3")
    assert out.exists()
    on_disk = json.loads(out.read_text(encoding="utf-8"))
    assert on_disk == sbom
    assert on_disk["metadata"]["component"]["version"] == "1.2.3"
