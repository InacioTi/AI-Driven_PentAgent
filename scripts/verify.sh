#!/usr/bin/env bash
# Valida a instalacao: roda a suite de testes e a demo deterministica.
# Uso:  bash scripts/verify.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# shellcheck disable=SC1091
[ -d .venv ] && source .venv/bin/activate

echo "== pytest =="
python -m pytest tests/ -q

echo
echo "== demo =="
python -m pentagent demo

echo
echo "OK: instalacao validada."
