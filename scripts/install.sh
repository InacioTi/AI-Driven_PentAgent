#!/usr/bin/env bash
# Instalacao do AI-Driven PentAgent em Linux/macOS.
# Uso:  bash scripts/install.sh
#
# Cria o venv, instala as dependencias e roda a demo de validacao.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# Fase 23-E/F (pos-ARTEX): se este diretorio veio de um RELEASE empacotado
# (nao de "git clone" direto), ele carrega release.signature.json - verifica
# antes de instalar qualquer coisa, para detectar adulteracao do pacote (o
# ARTEX circula hoje em forks sem NENHUMA forma de verificacao de integridade).
# Sem o manifesto (caso comum de "git clone"), so avisa e segue - instalar a
# partir de um clone git ja tem a integridade do proprio git/remoto.
if [ -f "release.signature.json" ]; then
  echo "[0/4] verificando assinatura do release..."
  PY="${PYTHON:-python3}"
  if ! "$PY" -m pentagent release verify --dir "$ROOT"; then
    echo "ERRO: assinatura do release invalida - NAO prosseguindo com a instalacao."
    echo "      baixe o pacote novamente de uma fonte confiavel antes de tentar de novo."
    exit 1
  fi
else
  echo "[0/4] sem release.signature.json (instalacao a partir do repositorio git) - pulando verificacao."
fi

echo "[1/4] verificando Python..."
PY="${PYTHON:-python3}"
command -v "$PY" >/dev/null 2>&1 || { echo "ERRO: $PY nao encontrado. Instale Python 3.10+."; exit 1; }
"$PY" -c 'import sys; assert sys.version_info >= (3,10), "Python 3.10+ exigido"' \
  || { echo "ERRO: versao do Python < 3.10"; exit 1; }

echo "[2/4] criando ambiente virtual (.venv)..."
[ -d .venv ] || "$PY" -m venv .venv
# shellcheck disable=SC1091
source .venv/bin/activate

echo "[3/4] instalando dependencias (runtime + dev: pytest, pytest-cov, ruff)..."
python -m pip install --upgrade pip >/dev/null
# requirements-dev.txt inclui requirements.txt (-r) + ferramentas de teste/lint.
python -m pip install -r requirements-dev.txt

echo "[4/4] validando a instalacao (demo deterministica)..."
python -m pentagent demo

echo
echo "OK. Para rodar:"
echo "  source .venv/bin/activate"
echo "  python -m pentagent lab &"
echo "  python -m pentagent run --target http://127.0.0.1:8008 --mode auto --max-steps 8"
