"""
Testes de perfis de CLI e run-spec versionavel (Fase 65).

Achado da comparacao competitiva (2026-12-09): `pentagent run` tem 30+
flags e ficou dificil de operar no dia a dia. pentagent/cli_profiles.py
deixa agregar um conjunto de flags (pelo `dest` do argparse) em um arquivo
YAML nomeado (profiles/<nome>.yaml) ou apontado direto (--spec <arquivo>),
SEM remover nenhuma flag existente: uma flag explicita na linha de comando
sempre vence o perfil/spec (via argparse.set_defaults()).

Cobre:
  - resolucao de perfil por nome (profiles/<nome>.yaml) e por caminho direto;
  - erro claro quando o perfil/spec nao existe;
  - leitura do bloco `args:` (e ausencia dele = {} sem quebrar);
  - precedencia: flag explicita > --spec > --profile > default do argparse;
  - integracao com main(): perfil invalido retorna rc=2 sem lancar excecao;
  - os 2 perfis de exemplo reais (quick-web, engajamento-completo) sao
    descobertos por list_profiles() e tem o bloco `args` valido.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from pentagent.cli import build_parser, main
from pentagent.cli_profiles import (apply_profile_and_spec, describe_profile,
                                    list_profiles, load_args_overrides,
                                    resolve_profile_path)


def _write_profile(path: Path, args_block: str) -> Path:
    path.write_text(f"name: teste\nargs:\n{args_block}\n", encoding="utf-8")
    return path


def test_resolve_profile_path_por_nome_em_profiles_dir(tmp_path):
    pdir = tmp_path / "profiles"
    pdir.mkdir()
    p = _write_profile(pdir / "quick.yaml", "  max_steps: 5\n")
    assert resolve_profile_path("quick", profiles_dir=pdir) == p


def test_resolve_profile_path_por_caminho_direto(tmp_path):
    p = _write_profile(tmp_path / "em-qualquer-lugar.yaml", "  max_steps: 5\n")
    assert resolve_profile_path(str(p)) == p


def test_resolve_profile_path_inexistente_levanta_filenotfound(tmp_path):
    with pytest.raises(FileNotFoundError):
        resolve_profile_path("nao-existe-mesmo", profiles_dir=tmp_path)


def test_load_args_overrides_le_bloco_args(tmp_path):
    p = _write_profile(tmp_path / "x.yaml", "  max_steps: 15\n  type: web\n")
    overrides = load_args_overrides(p)
    assert overrides == {"max_steps": 15, "type": "web"}


def test_load_args_overrides_sem_bloco_args_retorna_vazio(tmp_path):
    p = tmp_path / "sem-args.yaml"
    p.write_text("name: teste\ndescription: sem bloco args\n", encoding="utf-8")
    assert load_args_overrides(p) == {}


def test_load_args_overrides_args_nao_mapeamento_levanta(tmp_path):
    p = tmp_path / "invalido.yaml"
    p.write_text("name: teste\nargs: [1, 2, 3]\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_args_overrides(p)


# --------------------------------------------------------------------------- #
# Precedencia: flag explicita > --spec > --profile > default do argparse
def test_perfil_aplica_defaults_mas_flag_explicita_da_linha_de_comando_vence(tmp_path):
    profile = _write_profile(
        tmp_path / "meu-perfil.yaml",
        "  max_steps: 15\n  type: web\n  hitl_steps: phase\n")
    argv = ["run", "--profile", str(profile), "--target", "http://alvo",
            "--max-steps", "99"]
    parser = build_parser()
    run_sub = parser._pentagent_subparsers.choices["run"]
    apply_profile_and_spec(run_sub, argv)
    args = parser.parse_args(argv)
    assert args.max_steps == 99          # flag explicita vence o perfil
    assert args.type == "web"            # vindo do perfil (nao foi passado na CLI)
    assert args.hitl_steps == "phase"    # vindo do perfil


def test_spec_vence_profile_em_campo_comum(tmp_path):
    profile = _write_profile(tmp_path / "perfil.yaml", "  max_steps: 15\n")
    spec = _write_profile(tmp_path / "spec.yaml", "  max_steps: 7\n")
    argv = ["run", "--profile", str(profile), "--spec", str(spec),
            "--target", "http://alvo"]
    parser = build_parser()
    run_sub = parser._pentagent_subparsers.choices["run"]
    apply_profile_and_spec(run_sub, argv)
    args = parser.parse_args(argv)
    assert args.max_steps == 7           # --spec e mais especifico, vence


def test_sem_profile_nem_spec_mantem_defaults_originais():
    argv = ["run", "--target", "http://alvo"]
    parser = build_parser()
    run_sub = parser._pentagent_subparsers.choices["run"]
    apply_profile_and_spec(run_sub, argv)  # no-op: nada a aplicar
    args = parser.parse_args(argv)
    assert args.max_steps == 25          # default legado, intacto


def test_main_com_profile_inexistente_retorna_2_sem_lancar(capsys):
    rc = main(["run", "--profile", "perfil-que-nao-existe-de-jeito-nenhum",
              "--target", "http://alvo"])
    assert rc == 2


# --------------------------------------------------------------------------- #
# Perfis de exemplo reais do repo
def test_perfis_de_exemplo_sao_descobertos():
    profiles = list_profiles()
    assert "quick-web" in profiles
    assert "engajamento-completo" in profiles


def test_perfis_de_exemplo_tem_args_validos():
    profiles = list_profiles()
    for name in ("quick-web", "engajamento-completo"):
        overrides = load_args_overrides(profiles[name])
        assert overrides, f"perfil {name} nao tem bloco args util"
        assert "type" in overrides


def test_describe_profile_usa_name_e_description():
    profiles = list_profiles()
    label = describe_profile(profiles["quick-web"])
    assert label.startswith("quick-web:")
