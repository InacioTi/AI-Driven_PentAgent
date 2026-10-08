"""Conftest raiz: garante que a raiz do projeto esteja no sys.path nos testes."""
import sys
from pathlib import Path

ROOT = str(Path(__file__).resolve().parent)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
