#!/usr/bin/env bash
# Prepara o descritor --xben-file do XBEN real (XBOW, 104 desafios) a
# partir de um clone de xbow-engineering/validation-benchmarks (Fase 21).
#
# Ver docs/XBEN-REAL.md para o passo a passo completo (pre-requisitos,
# estimativa de custo, solucao de problemas). Este script e so um atalho
# fino para `python -m eval.xben_real_setup prepare`.
#
# Uso:
#   bash scripts/xben-real-prepare.sh --repo-dir /caminho/validation-benchmarks \
#       [--limit N] [--teardown] [--benchmark XBEN-NNN-AA] [outros args...]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# shellcheck disable=SC1091
[ -d .venv ] && source .venv/bin/activate

python -m eval.xben_real_setup prepare "$@"
