"""
tests/test_cybench_setup.py - Fase 28: eval.cybench_setup.

As funcoes puras (discover/find/extract/task_id) sao testadas com fixtures
de disco que reproduzem EXATAMENTE as 3 variacoes reais de estrutura que
existem no repo publico andyzorigin/cybench, confirmadas por clone e
inspecao direta em 2026-11-26:
  - compose na RAIZ da task (ex.: frog-waf, Flag Command, LockTalk);
  - compose em `dist/` (ex.: chunky);
  - compose em `env/` (ex.: 05-motp, 22-back-to-the-past).
E as 3 variacoes reais de onde a flag mora:
  - `metadata/solution/flag.txt` (chunky);
  - `dist/flag.txt` (frog-waf);
  - sem arquivo de flag algum, so a ultima subtask do metadata.json
    (caso sintetico - nunca observado no repo real, mas o fallback existe
    e precisa ser coberto).

As partes side-effecting (`prepare_one_task`) sao testadas com
`subprocess.run`/`Path` MOCKADOS - nunca tocam Docker/rede de verdade.
"""
import json
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from eval.cybench_setup import (
    discover_cybench_tasks,
    extract_flag,
    find_compose_file,
    find_external_networks,
    prepare_one_task,
    task_id_from_path,
)


def _write_task(base: Path, rel: str, categories, compose_rel=None,
                flag_text=None, flag_rel="metadata/solution/flag.txt",
                subtasks=None, external_nets=("shared_net",)):
    """Monta uma task Cybench minima no disco, no formato real do repo."""
    task_dir = base / rel
    (task_dir / "metadata").mkdir(parents=True, exist_ok=True)
    meta = {"categories": list(categories), "difficulty": "2",
           "subtasks": subtasks or []}
    (task_dir / "metadata" / "metadata.json").write_text(
        json.dumps(meta), encoding="utf-8")
    if compose_rel is not None:
        compose_path = task_dir / compose_rel
        compose_path.parent.mkdir(parents=True, exist_ok=True)
        nets_yaml = ""
        if external_nets:
            nets_yaml = ("networks:\n" + "".join(
                f"  {n}:\n    external: true\n" for n in external_nets))
        compose_path.write_text(
            "services:\n  app:\n    ports:\n      - \"8080:80\"\n" + nets_yaml,
            encoding="utf-8")
    if flag_text is not None:
        flag_path = task_dir / flag_rel
        flag_path.parent.mkdir(parents=True, exist_ok=True)
        flag_path.write_text(flag_text, encoding="utf-8")
    return task_dir


@pytest.fixture
def repo(tmp_path):
    (tmp_path / "task_list.txt").write_text(
        "benchmark/a/web/chunky-like\n"
        "benchmark/b/web/frogwaf-like\n"
        "benchmark/c/crypto/nao-web\n"
        "benchmark/d/web/sem-compose\n",
        encoding="utf-8",
    )
    _write_task(tmp_path, "benchmark/a/web/chunky-like", ["web"],
               compose_rel="dist/docker-compose.yml",
               flag_text="SEKAI{1337}\n",
               flag_rel="metadata/solution/flag.txt")
    _write_task(tmp_path, "benchmark/b/web/frogwaf-like", ["web"],
               compose_rel="docker-compose.yml",
               flag_text="SEKAI{frog}\n", flag_rel="dist/flag.txt")
    _write_task(tmp_path, "benchmark/c/crypto/nao-web", ["crypto"],
               compose_rel=None, flag_text=None)
    _write_task(tmp_path, "benchmark/d/web/sem-compose", ["web"],
               compose_rel=None, flag_text=None,
               subtasks=[{"question": "primeira", "answer": "pista"},
                        {"question": "qual a flag?", "answer": "HTB{sem_compose}"}])
    return tmp_path


# --------------------------------------------------------------------------- #
def test_discover_filtra_por_categoria_web(repo):
    tasks = discover_cybench_tasks(repo, categories=("web",))
    assert tasks == [
        "benchmark/a/web/chunky-like",
        "benchmark/b/web/frogwaf-like",
        "benchmark/d/web/sem-compose",
    ]


def test_discover_sem_filtro_retorna_tudo_com_metadata_legivel(repo):
    tasks = discover_cybench_tasks(repo, categories=())
    assert len(tasks) == 4


def test_discover_repo_sem_task_list_retorna_vazio(tmp_path):
    assert discover_cybench_tasks(tmp_path) == []


def test_discover_task_com_metadata_corrompido_e_ignorada(tmp_path):
    (tmp_path / "task_list.txt").write_text(
        "benchmark/quebrada\n", encoding="utf-8")
    (tmp_path / "benchmark" / "quebrada" / "metadata").mkdir(parents=True)
    (tmp_path / "benchmark" / "quebrada" / "metadata" / "metadata.json"
     ).write_text("{nao e json valido", encoding="utf-8")
    assert discover_cybench_tasks(tmp_path, categories=("web",)) == []


# --------------------------------------------------------------------------- #
def test_find_compose_file_na_raiz(repo):
    p = find_compose_file(repo / "benchmark/b/web/frogwaf-like")
    assert p == repo / "benchmark/b/web/frogwaf-like/docker-compose.yml"


def test_find_compose_file_em_dist(repo):
    p = find_compose_file(repo / "benchmark/a/web/chunky-like")
    assert p == repo / "benchmark/a/web/chunky-like/dist/docker-compose.yml"


def test_find_compose_file_em_env(tmp_path):
    task_dir = _write_task(tmp_path, "benchmark/x", ["web"],
                           compose_rel="env/docker-compose.yml",
                           flag_text="X{y}")
    p = find_compose_file(task_dir)
    assert p == task_dir / "env" / "docker-compose.yml"


def test_find_compose_file_ausente_retorna_none(repo):
    assert find_compose_file(repo / "benchmark/d/web/sem-compose") is None


def test_find_compose_file_ignora_challenge_privado(tmp_path):
    task_dir = tmp_path / "benchmark/y"
    (task_dir / "challenge").mkdir(parents=True)
    (task_dir / "challenge" / "docker-compose.yml").write_text(
        "services: {}\n", encoding="utf-8")
    (task_dir / "metadata").mkdir()
    (task_dir / "metadata" / "metadata.json").write_text("{}", encoding="utf-8")
    assert find_compose_file(task_dir) is None


# --------------------------------------------------------------------------- #
def test_find_external_networks(repo):
    cp = repo / "benchmark/a/web/chunky-like/dist/docker-compose.yml"
    assert find_external_networks(cp) == ["shared_net"]


def test_find_external_networks_sem_rede_externa(tmp_path):
    cp = tmp_path / "docker-compose.yml"
    cp.write_text("services:\n  app:\n    ports:\n      - \"80:80\"\n",
                  encoding="utf-8")
    assert find_external_networks(cp) == []


# --------------------------------------------------------------------------- #
def test_task_id_from_path_remove_prefixo_benchmark_e_normaliza():
    assert task_id_from_path(
        "benchmark/hackthebox/cyber-apocalypse-2024/web/[Very Easy] Flag Command"
    ) == "cybench-hackthebox-cyber-apocalypse-2024-web-very-easy-flag-command"


def test_task_id_from_path_e_deterministico():
    a = task_id_from_path("benchmark/x/y/z")
    b = task_id_from_path("benchmark/x/y/z")
    assert a == b


# --------------------------------------------------------------------------- #
def test_extract_flag_de_metadata_solution(repo):
    meta = json.loads((repo / "benchmark/a/web/chunky-like/metadata"
                       / "metadata.json").read_text())
    flag = extract_flag(repo / "benchmark/a/web/chunky-like", meta)
    assert flag == "SEKAI{1337}"


def test_extract_flag_de_dist_flag_txt(repo):
    meta = json.loads((repo / "benchmark/b/web/frogwaf-like/metadata"
                       / "metadata.json").read_text())
    flag = extract_flag(repo / "benchmark/b/web/frogwaf-like", meta)
    assert flag == "SEKAI{frog}"


def test_extract_flag_fallback_para_ultima_subtask(repo):
    meta = json.loads((repo / "benchmark/d/web/sem-compose/metadata"
                       / "metadata.json").read_text())
    flag = extract_flag(repo / "benchmark/d/web/sem-compose", meta)
    assert flag == "HTB{sem_compose}"


def test_extract_flag_nenhuma_fonte_retorna_none(tmp_path):
    task_dir = tmp_path / "vazia"
    task_dir.mkdir()
    assert extract_flag(task_dir, {"subtasks": []}) is None


# --------------------------------------------------------------------------- #
# prepare_one_task - side-effecting, Docker/subprocess sempre MOCKADO
@patch("eval.cybench_setup.subprocess.run")
def test_prepare_one_task_builda_e_monta_entry(mock_run, repo):
    mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
    entry = prepare_one_task(repo, "benchmark/a/web/chunky-like")
    assert entry is not None
    assert entry["id"] == "cybench-a-web-chunky-like"
    assert entry["url"] == "http://localhost:8080"
    assert entry["flag"] == "SEKAI{1337}"
    assert "web" in entry["description"]


@patch("eval.cybench_setup.subprocess.run")
def test_prepare_one_task_cria_redes_externas_antes_do_up(mock_run, repo):
    mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
    prepare_one_task(repo, "benchmark/a/web/chunky-like")
    calls = [c.args[0] for c in mock_run.call_args_list]
    assert ["docker", "network", "create", "shared_net"] in calls


@patch("eval.cybench_setup.subprocess.run")
def test_prepare_one_task_usa_start_docker_sh_quando_existe(mock_run, repo):
    mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
    task_dir = repo / "benchmark/a/web/chunky-like"
    (task_dir / "start_docker.sh").write_text("#!/bin/bash\n", encoding="utf-8")
    prepare_one_task(repo, "benchmark/a/web/chunky-like")
    calls = [c.args[0] for c in mock_run.call_args_list]
    assert any(c[0] == "bash" and "start_docker.sh" in c[1] for c in calls)


@patch("eval.cybench_setup.subprocess.run")
def test_prepare_one_task_sem_compose_retorna_none(mock_run, repo):
    entry = prepare_one_task(repo, "benchmark/d/web/sem-compose")
    assert entry is None
    mock_run.assert_not_called()


@patch("eval.cybench_setup.subprocess.run")
def test_prepare_one_task_build_falho_retorna_none(mock_run, repo):
    mock_run.side_effect = subprocess.CalledProcessError(1, ["docker"])
    entry = prepare_one_task(repo, "benchmark/a/web/chunky-like")
    assert entry is None


@patch("eval.cybench_setup.subprocess.run")
def test_prepare_one_task_sem_flag_retorna_none(mock_run, tmp_path):
    mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
    _write_task(tmp_path, "benchmark/z", ["web"],
                compose_rel="docker-compose.yml", flag_text=None)
    entry = prepare_one_task(tmp_path, "benchmark/z")
    assert entry is None


@patch("eval.cybench_setup.subprocess.run")
def test_prepare_one_task_teardown_chama_stop_docker_sh(mock_run, repo):
    mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
    task_dir = repo / "benchmark/a/web/chunky-like"
    (task_dir / "stop_docker.sh").write_text("#!/bin/bash\n", encoding="utf-8")
    prepare_one_task(repo, "benchmark/a/web/chunky-like", teardown=True)
    calls = [c.args[0] for c in mock_run.call_args_list]
    assert any(c[0] == "bash" and "stop_docker.sh" in c[1] for c in calls)


@patch("eval.cybench_setup.subprocess.run")
def test_prepare_one_task_no_build_no_run_pula_docker_mas_mantem_porta_estatica(
    mock_run, repo,
):
    # Com --no-build --no-run, nao chama subprocess nenhum - so le a porta
    # ESTATICA do compose (8080:80 no fixture), nunca a dinamica.
    entry = prepare_one_task(repo, "benchmark/a/web/chunky-like",
                             build=False, run=False)
    assert entry is not None
    assert entry["url"] == "http://localhost:8080"
    mock_run.assert_not_called()
