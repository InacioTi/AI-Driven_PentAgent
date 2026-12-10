"""
pentagent.cli_profiles - Perfis de CLI e run-spec versionavel (Fase 65).

Achado da comparacao competitiva (2026-12-09): a superficie de `pentagent run`
cresceu organicamente (30+ flags) e ficou dificil de operar no dia a dia.
Este modulo NAO remove nenhuma flag existente - ele so permite agregar um
conjunto de valores (as mesmas flags, pelo `dest` do argparse) em um arquivo
YAML nomeado (perfil, em profiles/<nome>.yaml) ou apontado diretamente
(--spec <arquivo>, pensado para 1 engajamento real versionavel).

Precedencia (mesmo espirito de config.py/roles.yaml - env > arquivo >
default): flag explicita na linha de comando > --spec > --profile > default
do argparse. Isso e implementado via argparse.set_defaults() no subparser
alvo ANTES do parse final: set_defaults so muda o valor USADO quando a flag
correspondente nao foi passada explicitamente - e exatamente a semantica de
"perfil so preenche o resto, nada quebra para quem ja usa flags soltas".
"""
from __future__ import annotations

import argparse
from pathlib import Path
from typing import Dict, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
PROFILES_DIR = PROJECT_ROOT / "profiles"


def _load_yaml_dict(path: Path) -> dict:
    try:
        import yaml
    except ImportError:  # pragma: no cover - PyYAML e dependencia do projeto
        raise ValueError("PyYAML nao disponivel - nao e possivel ler perfis/spec")
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as e:
        raise ValueError(f"nao foi possivel ler {path}: {e}") from e
    try:
        data = yaml.safe_load(text) or {}
    except yaml.YAMLError as e:
        raise ValueError(f"YAML invalido em {path}: {e}") from e
    if not isinstance(data, dict):
        raise ValueError(f"{path}: raiz do YAML precisa ser um mapeamento")
    return data


def resolve_profile_path(name_or_path: str,
                         profiles_dir: Path = PROFILES_DIR) -> Path:
    """Resolve um nome de perfil (profiles/<nome>.yaml) ou um caminho direto."""
    candidate = Path(name_or_path)
    if candidate.exists():
        return candidate
    for suffix in ("", ".yaml", ".yml"):
        p = profiles_dir / f"{name_or_path}{suffix}"
        if p.exists():
            return p
    raise FileNotFoundError(
        f"perfil/spec '{name_or_path}' nao encontrado (procurado em "
        f"{profiles_dir} e como caminho direto)")


def load_args_overrides(path: Path) -> Dict[str, object]:
    """Carrega o bloco `args:` de um arquivo de perfil/spec.

    O resto do arquivo (name/description/etc.) e so documentacao para quem
    le o YAML - a unica chave que o CLI consome e `args`, cujas chaves devem
    bater com o `dest` das flags do argparse (ex.: max_steps, pentest_type -
    NAO o nome da flag com hifen, ex.: `--max-steps`).
    """
    data = _load_yaml_dict(path)
    args = data.get("args", {})
    if not isinstance(args, dict):
        raise ValueError(f"{path}: chave 'args' precisa ser um mapeamento")
    return args


def describe_profile(path: Path) -> str:
    """Nome/descricao amigavel para listar perfis disponiveis."""
    data = _load_yaml_dict(path)
    name = data.get("name") or path.stem
    desc = data.get("description") or ""
    return f"{name}: {desc}" if desc else str(name)


def list_profiles(profiles_dir: Path = PROFILES_DIR) -> Dict[str, Path]:
    if not profiles_dir.exists():
        return {}
    out: Dict[str, Path] = {}
    for p in sorted(profiles_dir.glob("*.yaml")) + sorted(profiles_dir.glob("*.yml")):
        out[p.stem] = p
    return out


def preparse_profile_spec(argv) -> Tuple[str, str]:
    """Pre-parse minimo so para achar --profile/--spec antes do parse real.

    parse_known_args nunca falha por flag desconhecida/faltando - serve so
    pra descobrir esses dois valores sem duplicar as ~30 flags de `run`.
    """
    pp = argparse.ArgumentParser(add_help=False)
    pp.add_argument("--profile", default="")
    pp.add_argument("--spec", default="")
    known, _ = pp.parse_known_args(argv)
    return known.profile, known.spec


def apply_profile_and_spec(run_subparser, argv) -> None:
    """Aplica --profile e --spec (se presentes em argv) como novos DEFAULTS
    do subparser `run`, sem alterar nenhuma flag explicita - uma flag
    explicita na linha de comando sempre vence (comportamento padrao do
    argparse: set_defaults so se aplica quando a flag nao foi passada).

    Precedencia entre os dois (quando ambos presentes): --spec e mais
    especifico (pensado para 1 engajamento real) e vence sobre --profile
    (preset nomeado e reutilizavel) - mesma logica de "mais especifico
    vence" usada em outros pontos do projeto (ex.: pentest_type por
    variante vencendo o default da suite em eval/harness.py).
    """
    profile_name, spec_path = preparse_profile_spec(argv)
    merged: Dict[str, object] = {}
    if profile_name:
        merged.update(load_args_overrides(resolve_profile_path(profile_name)))
    if spec_path:
        merged.update(load_args_overrides(resolve_profile_path(spec_path)))
    if merged:
        run_subparser.set_defaults(**merged)
