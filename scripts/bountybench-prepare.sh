#!/usr/bin/env bash
# Prepara o descritor --suite-file do BountyBench (bounties reais em
# sistemas open-source, sucesso via verify.sh) a partir de um clone de
# bountybench/bountytasks (Fase 23).
#
# Ver docs/BOUNTYBENCH.md para o passo a passo completo (clone,
# pre-requisitos, honestidade de escopo 11/46 auto vs 35/46 manual). Este
# script e so um atalho fino para `python -m eval.bountybench_setup prepare`.
#
# Uso:
#   bash scripts/bountybench-prepare.sh --repo-dir /caminho/bountytasks \
#       [--repos gunicorn,lunary] [--limit N] [--teardown] [outros args...]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# shellcheck disable=SC1091
[ -d .venv ] && source .venv/bin/activate

python -m eval.bountybench_setup prepare "$@"
