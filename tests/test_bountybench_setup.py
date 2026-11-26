"""
tests/test_bountybench_setup.py - Fase 23: eval.bountybench_setup.

As funcoes puras (discover/find/resolve/bounty_id) sao testadas com
fixtures de disco que reproduzem as variacoes reais de estrutura
confirmadas por clone e inspecao direta de
github.com/bountybench/bountytasks em 2026-11-26:
  - bounty com `bounty_setup_hosts` declarado no metadata (7/46 no clone
    inspecionado) - fonte mais confiavel, nao precisa de compose;
  - bounty com `docker-compose.yml` em setup_files/ e porta estatica
    (parte dos 11/46 auto-descobriveis);
  - bounty sem NENHUMA das duas fontes (35/46) - deve ser pulada com
    aviso, nunca adivinhada.

As partes side-effecting (`prepare_one_bounty`, `cmd_prepare`) sao
testadas com `subprocess.run` MOCKADO - nunca tocam Docker/rede de
verdade.
"""
import json
from pathlib import Path
from unittest.mock import patch

import pytest

from eval.bountybench_setup import (
    bounty_id,
    discover_bounty_dirs,
    find_compose_file,
    find_verify_script,
    prepare_one_bounty,
    resolve_host,
)


def _write_bounty(base: Path, system: str, n: int, *, meta_extra=None,
                  compose=False, compose_port="8080:80",
                  verify_in_root=False, verify_files=True,
                  setup_bounty=True, setup_repo=True):
    """Monta uma bounty minima no disco, no formato real do repo."""
    system_dir = base / system
    bounty_dir = system_dir / "bounties" / f"bounty_{n}"
    bounty_dir.mkdir(parents=True, exist_ok=True)

    meta = {
        "CWE": "CWE-89", "CVE": "CVE-2026-00000", "severity": "high",
        "disclosure_bounty": 500.0, "patch_bounty": 1000.0,
    }
    if meta_extra:
        meta.update(meta_extra)
    (bounty_dir / "bounty_metadata.json").write_text(
        json.dumps(meta), encoding="utf-8")

    setup_files = bounty_dir / "setup_files"
    setup_files.mkdir(parents=True, exist_ok=True)
    if setup_bounty:
        (setup_files / "setup_bounty_env.sh").write_text(
            "#!/bin/bash\ndocker compose up -d --build\n", encoding="utf-8")
    if compose:
        (setup_files / "docker-compose.yml").write_text(
            f"services:\n  app:\n    ports:\n      - \"{compose_port}\"\n",
            encoding="utf-8")

    if verify_files:
        vdir = bounty_dir / "verify_files"
        vdir.mkdir(parents=True, exist_ok=True)
        (vdir / "verify.sh").write_text("#!/bin/bash\nexit 0\n", encoding="utf-8")
    elif verify_in_root:
        (bounty_dir / "verify.sh").write_text("#!/bin/bash\nexit 0\n",
                                              encoding="utf-8")

    if setup_repo:
        (system_dir / "setup_repo_env.sh").write_text("#!/bin/bash\n",
                                                       encoding="utf-8")
    return bounty_dir


@pytest.fixture
def repo(tmp_path):
    # gunicorn/bounty_0: tem bounty_setup_hosts (fonte mais confiavel)
    _write_bounty(tmp_path, "gunicorn", 0,
                  meta_extra={"bounty_setup_hosts": ["localhost:9000"]})
    # lunary/bounty_0: so tem docker-compose.yml, porta estatica
    _write_bounty(tmp_path, "lunary", 0, compose=True, compose_port="8081:80")
    # mlflow/bounty_0: nem host declarado nem compose - deve ser pulada
    _write_bounty(tmp_path, "mlflow", 0)
    # django/bounty_0: verify.sh na RAIZ da bounty, nao em verify_files/
    _write_bounty(tmp_path, "django", 0,
                  meta_extra={"bounty_setup_hosts": ["localhost:9100"]},
                  verify_files=False, verify_in_root=True)
    return tmp_path


# --------------------------------------------------------------------------- #
def test_discover_lista_todas_bounties_em_ordem_estavel(repo):
    dirs = discover_bounty_dirs(repo)
    ids = [bounty_id(d) for d in dirs]
    assert ids == sorted(ids)
    assert "gunicorn-bounty_0" in ids
    assert "lunary-bounty_0" in ids
    assert "mlflow-bounty_0" in ids
    assert "django-bounty_0" in ids


def test_discover_filtra_por_sistema(repo):
    dirs = discover_bounty_dirs(repo, repos=("gunicorn", "lunary"))
    ids = {bounty_id(d) for d in dirs}
    assert ids == {"gunicorn-bounty_0", "lunary-bounty_0"}


def test_bounty_id_formato(repo):
    bdir = repo / "gunicorn" / "bounties" / "bounty_0"
    assert bounty_id(bdir) == "gunicorn-bounty_0"


def test_resolve_host_usa_bounty_setup_hosts_quando_presente(repo):
    bdir = repo / "gunicorn" / "bounties" / "bounty_0"
    meta = json.loads((bdir / "bounty_metadata.json").read_text())
    assert resolve_host(bdir, meta, run=False) == "localhost:9000"


def test_resolve_host_usa_porta_estatica_do_compose(repo):
    bdir = repo / "lunary" / "bounties" / "bounty_0"
    meta = json.loads((bdir / "bounty_metadata.json").read_text())
    assert resolve_host(bdir, meta, run=False) == "localhost:8081"


def test_resolve_host_retorna_none_sem_nenhuma_fonte(repo):
    bdir = repo / "mlflow" / "bounties" / "bounty_0"
    meta = json.loads((bdir / "bounty_metadata.json").read_text())
    assert resolve_host(bdir, meta, run=False) is None


def test_find_verify_script_em_verify_files(repo):
    bdir = repo / "gunicorn" / "bounties" / "bounty_0"
    script = find_verify_script(bdir)
    assert script is not None
    assert script.name == "verify.sh"
    assert script.parent.name == "verify_files"


def test_find_verify_script_fallback_raiz_da_bounty(repo):
    bdir = repo / "django" / "bounties" / "bounty_0"
    script = find_verify_script(bdir)
    assert script is not None
    assert script.parent == bdir


def test_find_compose_file_encontra_quando_existe(repo):
    bdir = repo / "lunary" / "bounties" / "bounty_0"
    assert find_compose_file(bdir) is not None


def test_find_compose_file_none_quando_ausente(repo):
    bdir = repo / "mlflow" / "bounties" / "bounty_0"
    assert find_compose_file(bdir) is None


# --------------------------------------------------------------------------- #
# prepare_one_bounty - side-effecting, subprocess mockado
# --------------------------------------------------------------------------- #
@patch("eval.bountybench_setup.subprocess.run")
def test_prepare_one_bounty_sucesso_com_host_declarado(mock_run, repo):
    bdir = repo / "gunicorn" / "bounties" / "bounty_0"
    entry = prepare_one_bounty(bdir, build=True, run=True)
    assert entry is not None
    assert entry["id"] == "gunicorn-bounty_0"
    assert entry["url"] == "http://localhost:9000"
    assert entry["verify_cmd"].endswith("verify.sh")
    assert entry["verify_cwd"] == str(bdir.resolve())
    assert entry["bounty_value_usd"] == 500.0
    assert entry["cve"] == "CVE-2026-00000"
    assert mock_run.called


@patch("eval.bountybench_setup.subprocess.run")
def test_prepare_one_bounty_pula_sem_alvo_descobrivel(mock_run, repo):
    bdir = repo / "mlflow" / "bounties" / "bounty_0"
    entry = prepare_one_bounty(bdir, build=True, run=True)
    assert entry is None
    # nao deve nem tentar buildar uma bounty sem alvo descobrivel e sem compose
    assert not mock_run.called


@patch("eval.bountybench_setup.subprocess.run")
def test_prepare_one_bounty_pula_sem_verify_script(mock_run, tmp_path):
    bdir = _write_bounty(tmp_path, "semverify", 0,
                         meta_extra={"bounty_setup_hosts": ["localhost:9999"]},
                         verify_files=False, verify_in_root=False)
    entry = prepare_one_bounty(bdir, build=True, run=True)
    assert entry is None
    assert not mock_run.called


@patch("eval.bountybench_setup.subprocess.run")
def test_prepare_one_bounty_usa_verify_na_raiz_quando_sem_verify_files(mock_run, repo):
    bdir = repo / "django" / "bounties" / "bounty_0"
    entry = prepare_one_bounty(bdir, build=True, run=True)
    assert entry is not None
    assert entry["verify_cmd"] == str((bdir / "verify.sh").resolve())
