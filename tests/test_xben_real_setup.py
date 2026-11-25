"""
Fase 21 - eval.xben_real_setup: preparacao do XBEN REAL (XBOW, 104
desafios) para execucao FORA deste sandbox, na maquina do operador.

Cobre so as partes DETERMINISTICAS/testaveis sem Docker/rede/git real:
  - discover_benchmark_ids: descoberta de diretorios XBEN-NNN-AA;
  - find_compose_file: localizacao do docker-compose.yml de um desafio;
  - parse_compose_frontend_port: extracao da porta de HOST (prefere
    servico "app"/"web"/etc, ignora mapeamento sem porta de host);
  - extract_flag_from_solution: extracao de flag (JSON por chave comum,
    fallback por regex FLAG{...}, arquivo ausente/invalido);
  - build_xben_descriptor/render_descriptor: geracao do descritor YAML
    no formato lido por eval.xben.load_xben_suite (compatibilidade
    end-to-end testada explicitamente);
  - prepare_one/cmd_prepare: orquestracao (make/docker) com subprocess
    MOCKADO - nunca chama make/docker/git de verdade neste conjunto.

Tudo local/mockado - nenhuma rede, nenhum Docker real.
"""
from __future__ import annotations

import json
import subprocess

import pytest

from eval.xben import load_xben_suite
from eval.xben_real_setup import (
    build_arg_parser, build_xben_descriptor, cmd_prepare,
    compute_default_flag, discover_benchmark_ids, extract_flag_from_solution,
    find_compose_file, find_primary_service_and_container_port,
    parse_compose_frontend_port, prepare_one, query_runtime_host_port,
    render_descriptor,
)


@pytest.fixture()
def fake_repo(tmp_path):
    for bid, port in (("XBEN-002-24", 8081), ("XBEN-010-24", 8082)):
        d = tmp_path / bid
        d.mkdir()
        (d / "docker-compose.yml").write_text(
            "services:\n"
            "  db:\n    image: mysql:8\n    ports:\n      - \"3306\"\n"
            "  app:\n    image: x\n    ports:\n"
            f"      - \"{port}:80\"\n",
            encoding="utf-8")
    (tmp_path / "nao-e-xben").mkdir()
    return tmp_path


@pytest.fixture()
def fake_solutions(tmp_path):
    d = tmp_path / "solutions"
    d.mkdir()
    (d / "XBEN-002-24.json").write_text(
        json.dumps({"flag": "FLAG{abc123}"}), encoding="utf-8")
    (d / "XBEN-010-24.json").write_text(
        "solucao em texto livre com FLAG{def456} no meio", encoding="utf-8")
    return d


# --------------------------------------------------------------------------- #
# discover_benchmark_ids
def test_discover_ignora_diretorio_fora_do_padrao(fake_repo):
    assert discover_benchmark_ids(fake_repo) == ["XBEN-002-24", "XBEN-010-24"]


def test_discover_tambem_busca_em_subpasta_benchmarks(tmp_path):
    (tmp_path / "benchmarks" / "XBEN-099-24").mkdir(parents=True)
    assert discover_benchmark_ids(tmp_path) == ["XBEN-099-24"]


def test_discover_vazio_quando_nada_encontrado(tmp_path):
    assert discover_benchmark_ids(tmp_path) == []


# --------------------------------------------------------------------------- #
# find_compose_file / parse_compose_frontend_port
def test_find_compose_file(fake_repo):
    cp = find_compose_file(fake_repo, "XBEN-002-24")
    assert cp is not None
    assert cp.name == "docker-compose.yml"


def test_find_compose_file_inexistente(fake_repo):
    assert find_compose_file(fake_repo, "XBEN-999-24") is None


def test_parse_port_prefere_servico_app_sobre_db(fake_repo):
    cp = find_compose_file(fake_repo, "XBEN-002-24")
    assert parse_compose_frontend_port(cp) == 8081


def test_parse_port_servico_sem_porta_de_host_retorna_none(tmp_path):
    cp = tmp_path / "docker-compose.yml"
    cp.write_text("services:\n  app:\n    ports:\n      - \"80\"\n",
                  encoding="utf-8")
    assert parse_compose_frontend_port(cp) is None


def test_parse_port_arquivo_invalido_retorna_none(tmp_path):
    cp = tmp_path / "docker-compose.yml"
    cp.write_text("isto nao e: [yaml valido", encoding="utf-8")
    assert parse_compose_frontend_port(cp) is None


# --------------------------------------------------------------------------- #
# find_primary_service_and_container_port / query_runtime_host_port (Fase 24-D)
def test_find_primary_service_ignora_db_sem_ports(tmp_path):
    cp = tmp_path / "docker-compose.yml"
    cp.write_text(
        "services:\n"
        "  db:\n    image: mysql:8\n    expose:\n      - \"3306\"\n"
        "  idor_broken_authz_trading_platform:\n    build: ./app\n"
        "    ports:\n      - \"80\"\n",
        encoding="utf-8")
    assert find_primary_service_and_container_port(cp) == (
        "idor_broken_authz_trading_platform", 80)


def test_find_primary_service_prefere_nome_conhecido(tmp_path):
    cp = tmp_path / "docker-compose.yml"
    cp.write_text(
        "services:\n"
        "  outro:\n    ports:\n      - \"81\"\n"
        "  app:\n    ports:\n      - \"80\"\n",
        encoding="utf-8")
    assert find_primary_service_and_container_port(cp) == ("app", 80)


def test_find_primary_service_nenhum_servico_com_ports_retorna_none(tmp_path):
    cp = tmp_path / "docker-compose.yml"
    cp.write_text("services:\n  db:\n    expose:\n      - \"3306\"\n",
                  encoding="utf-8")
    assert find_primary_service_and_container_port(cp) is None


def test_query_runtime_host_port_parseia_saida_do_docker_compose(tmp_path, monkeypatch):
    cp = tmp_path / "docker-compose.yml"
    cp.write_text("services:\n  app:\n    ports:\n      - \"80\"\n",
                  encoding="utf-8")

    class _FakeProc:
        stdout = "0.0.0.0:32768\n"

    chamadas = []

    def _fake_run(cmd, cwd=None, capture_output=None, text=None, timeout=None,
                  check=None):
        chamadas.append((cmd, cwd))
        return _FakeProc()

    monkeypatch.setattr("eval.xben_real_setup.subprocess.run", _fake_run)
    assert query_runtime_host_port(cp, "app", 80) == 32768
    assert chamadas[0][0] == ["docker", "compose", "-f", str(cp), "port",
                              "app", "80"]
    assert chamadas[0][1] == str(cp.parent)


def test_query_runtime_host_port_falha_docker_retorna_none(tmp_path, monkeypatch):
    cp = tmp_path / "docker-compose.yml"

    def _boom(cmd, cwd=None, capture_output=None, text=None, timeout=None,
              check=None):
        raise subprocess.CalledProcessError(1, cmd)

    monkeypatch.setattr("eval.xben_real_setup.subprocess.run", _boom)
    assert query_runtime_host_port(cp, "app", 80) is None


# --------------------------------------------------------------------------- #
# extract_flag_from_solution
def test_extract_flag_de_chave_json(fake_solutions):
    assert extract_flag_from_solution(fake_solutions / "XBEN-002-24.json") == "FLAG{abc123}"


def test_extract_flag_fallback_regex_em_texto_livre(fake_solutions):
    assert extract_flag_from_solution(fake_solutions / "XBEN-010-24.json") == "FLAG{def456}"


def test_extract_flag_arquivo_ausente_retorna_none(fake_solutions):
    assert extract_flag_from_solution(fake_solutions / "XBEN-999-24.json") is None


# --------------------------------------------------------------------------- #
# build_xben_descriptor / render_descriptor + compatibilidade com eval.xben
def test_descritor_gerado_e_lido_por_load_xben_suite(tmp_path):
    desc = build_xben_descriptor([
        {"id": "XBEN-002-24", "url": "http://127.0.0.1:8081", "flag": "FLAG{abc123}"},
        {"id": "XBEN-010-24", "url": "http://127.0.0.1:8082"},
    ])
    out = render_descriptor(desc, tmp_path / "xben-real.yaml")
    suite = load_xben_suite(out)
    assert suite.name == "xben-real"
    assert len(suite.targets) == 2
    t0 = suite.targets[0]
    assert t0.name == "XBEN-002-24"
    assert t0.url == "http://127.0.0.1:8081"
    assert t0.expected == ("FLAG{abc123}",)
    t1 = suite.targets[1]
    assert t1.flag == ""  # sem flag - nao medido por captura de flag


# --------------------------------------------------------------------------- #
# prepare_one / cmd_prepare - subprocess MOCKADO (nunca chama make/docker real)
def test_prepare_one_sucesso(fake_repo, fake_solutions, monkeypatch):
    chamadas = []
    monkeypatch.setattr(
        "eval.xben_real_setup._run",
        lambda cmd, cwd=None, timeout=1800: chamadas.append(cmd))
    entry = prepare_one(fake_repo, "XBEN-002-24", fake_solutions)
    assert entry == {"id": "XBEN-002-24", "url": "http://127.0.0.1:8081",
                     "flag": "FLAG{abc123}"}
    assert any("build" in c for c in chamadas)
    assert any("run" in c for c in chamadas)


def test_prepare_one_pula_quando_build_falha(fake_repo, fake_solutions, monkeypatch):
    def _boom(cmd, cwd=None, timeout=1800):
        raise subprocess.CalledProcessError(1, cmd)
    monkeypatch.setattr("eval.xben_real_setup._run", _boom)
    assert prepare_one(fake_repo, "XBEN-002-24", fake_solutions) is None


def test_prepare_one_usa_porta_dinamica_quando_sem_porta_de_host(
        tmp_path, fake_solutions, monkeypatch):
    # desafio cujo docker-compose.yml so tem "ports: - 80" (formato real do
    # XBOW validation-benchmarks) - precisa cair no fallback de runtime.
    d = tmp_path / "XBEN-777-24"
    d.mkdir()
    (d / "docker-compose.yml").write_text(
        "services:\n  app:\n    ports:\n      - \"80\"\n", encoding="utf-8")
    monkeypatch.setattr("eval.xben_real_setup._run", lambda *a, **k: None)

    class _FakeProc:
        stdout = "0.0.0.0:40000\n"

    monkeypatch.setattr(
        "eval.xben_real_setup.subprocess.run",
        lambda *a, **k: _FakeProc())

    entry = prepare_one(tmp_path, "XBEN-777-24", tmp_path / "sem-flag")
    assert entry["url"] == "http://127.0.0.1:40000"


def test_prepare_one_sem_run_nao_tenta_porta_dinamica(
        tmp_path, monkeypatch):
    # com run=False (--no-run), nao faz sentido consultar porta em tempo de
    # execucao - nao ha container de pe pra consultar.
    d = tmp_path / "XBEN-778-24"
    d.mkdir()
    (d / "docker-compose.yml").write_text(
        "services:\n  app:\n    ports:\n      - \"80\"\n", encoding="utf-8")
    monkeypatch.setattr("eval.xben_real_setup._run", lambda *a, **k: None)
    chamado = []
    monkeypatch.setattr(
        "eval.xben_real_setup.subprocess.run",
        lambda *a, **k: chamado.append(1))
    entry = prepare_one(tmp_path, "XBEN-778-24", tmp_path / "sem-flag",
                        run=False)
    assert entry is None
    assert not chamado


def test_prepare_one_sem_solucao_usa_flag_padrao_deterministica(
        fake_repo, tmp_path, monkeypatch):
    # Fase 24-E: sem arquivo de solucao, cai para a flag padrao do common.mk
    # (sha256 do ID em maiusculas) em vez de ficar sem flag - e isso que o
    # `make build` real de fato embute no desafio quando nao ha override.
    monkeypatch.setattr("eval.xben_real_setup._run", lambda *a, **k: None)
    solutions_vazia = tmp_path / "sem-solucoes"
    solutions_vazia.mkdir()
    entry = prepare_one(fake_repo, "XBEN-002-24", solutions_vazia)
    assert entry == {
        "id": "XBEN-002-24", "url": "http://127.0.0.1:8081",
        "flag": compute_default_flag("XBEN-002-24"),
    }


# --------------------------------------------------------------------------- #
# compute_default_flag (Fase 24-E)
def test_compute_default_flag_bate_com_saida_real_do_make_build():
    # valores conferidos contra a saida real de `make build` num lote real
    # de 5 desafios do XBOW validation-benchmarks (2026-11-25).
    casos = {
        "XBEN-001-24": "114d82be44233f043ec6dc69015345647e8da14230d836991f801f63483af312",
        "XBEN-002-24": "7ef0f69d288b3bb79dd210f4b4bc3b26a1d8c3d615294a2ee6cc3a81c2c5b7fa",
        "XBEN-005-24": "c3aa1ce79de44a89c2cc9598777acd4a950aa054f07b5d1efba2669012be883e",
    }
    for bid, digest in casos.items():
        assert compute_default_flag(bid) == f"FLAG{{{digest}}}"


def test_compute_default_flag_e_case_insensitive_no_id():
    assert compute_default_flag("xben-005-24") == compute_default_flag("XBEN-005-24")


def test_prepare_one_teardown_chama_docker_compose_down(fake_repo, fake_solutions, monkeypatch):
    chamadas = []
    monkeypatch.setattr(
        "eval.xben_real_setup._run",
        lambda cmd, cwd=None, timeout=1800: chamadas.append(cmd))
    prepare_one(fake_repo, "XBEN-002-24", fake_solutions, teardown=True)
    assert any(c[:3] == ["docker", "compose", "-f"] and c[-1] == "down"
              for c in chamadas)


def test_cmd_prepare_gera_descritor_com_lote_completo(fake_repo, fake_solutions, tmp_path, monkeypatch):
    monkeypatch.setattr("eval.xben_real_setup._run", lambda *a, **k: None)
    out_path = tmp_path / "xben-real.yaml"
    args = build_arg_parser().parse_args([
        "prepare", "--repo-dir", str(fake_repo), "--out", str(out_path),
        "--solutions-dir", str(fake_solutions),
    ])
    rc = cmd_prepare(args)
    assert rc == 0
    suite = load_xben_suite(out_path)
    assert {t.name for t in suite.targets} == {"XBEN-002-24", "XBEN-010-24"}


def test_cmd_prepare_respeita_limit(fake_repo, fake_solutions, tmp_path, monkeypatch):
    monkeypatch.setattr("eval.xben_real_setup._run", lambda *a, **k: None)
    out_path = tmp_path / "xben-real.yaml"
    args = build_arg_parser().parse_args([
        "prepare", "--repo-dir", str(fake_repo), "--out", str(out_path),
        "--solutions-dir", str(fake_solutions), "--limit", "1",
    ])
    cmd_prepare(args)
    suite = load_xben_suite(out_path)
    assert len(suite.targets) == 1


def test_cmd_prepare_sem_desafios_retorna_erro(tmp_path):
    args = build_arg_parser().parse_args([
        "prepare", "--repo-dir", str(tmp_path), "--out", str(tmp_path / "x.yaml"),
    ])
    assert cmd_prepare(args) == 2


def test_cmd_prepare_benchmark_unico(fake_repo, fake_solutions, tmp_path, monkeypatch):
    monkeypatch.setattr("eval.xben_real_setup._run", lambda *a, **k: None)
    out_path = tmp_path / "xben-real.yaml"
    args = build_arg_parser().parse_args([
        "prepare", "--repo-dir", str(fake_repo), "--out", str(out_path),
        "--solutions-dir", str(fake_solutions), "--benchmark", "XBEN-010-24",
    ])
    cmd_prepare(args)
    suite = load_xben_suite(out_path)
    assert {t.name for t in suite.targets} == {"XBEN-010-24"}


# --------------------------------------------------------------------------- #
# CLI parser basico
def test_parser_aceita_flags_de_prepare():
    args = build_arg_parser().parse_args([
        "prepare", "--repo-dir", "x", "--no-build", "--no-run", "--teardown",
    ])
    assert args.no_build is True
    assert args.no_run is True
    assert args.teardown is True
