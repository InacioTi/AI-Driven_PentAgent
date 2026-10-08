#!/usr/bin/env bash
# Sobe o lab vulneravel em background (127.0.0.1:8008) e confirma.
# Uso:  bash scripts/run-lab.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# shellcheck disable=SC1091
[ -d .venv ] && source .venv/bin/activate

LOG="${TMPDIR:-/tmp}/pentagent-lab.log"
nohup python -m pentagent lab >"$LOG" 2>&1 &
echo "lab iniciado (log: $LOG)"

sleep 2
if curl -s -o /dev/null -w "%{http_code}" http://127.0.0.1:8008/robots.txt | grep -q 200; then
  echo "lab no ar: http://127.0.0.1:8008"
else
  echo "AVISO: lab nao respondeu. Verifique $LOG"
  exit 1
fi
