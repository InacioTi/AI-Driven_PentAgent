#!/usr/bin/env bash
# Prepara o descritor --suite-file do Cybench (40 desafios curados) a
# partir de um clone de andyzorigin/cybench (Fase 28).
#
# Ver docs/CYBENCH.md para o passo a passo completo (clone, pre-requisitos,
# rede Docker externa, estimativa de custo). Este script e so um atalho
# fino para `python -m eval.cybench_setup prepare`.
#
# Uso:
#   bash scripts/cybench-prepare.sh --repo-dir /caminho/cybench \
#       [--categories web] [--limit N] [--teardown] [outros args...]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# shellcheck disable=SC1091
[ -d .venv ] && source .venv/bin/activate

python -m eval.cybench_setup prepare "$@"
