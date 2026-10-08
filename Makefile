# AI-Driven PentAgent - atalhos de desenvolvimento (Linux/macOS/Git Bash).
# Em Windows sem make, use os comandos equivalentes abaixo diretamente.

PY ?= python

.PHONY: help install test lint cov demo lab verify clean

help:
	@echo "install  - instala dependencias de runtime + dev"
	@echo "test     - roda a suite completa"
	@echo "lint     - ruff (erros de sintaxe + pyflakes)"
	@echo "cov      - testes com relatorio de cobertura"
	@echo "demo     - demonstracao E2E deterministica (mock)"
	@echo "lab      - sobe o laboratorio vulneravel local"

install:
	$(PY) -m pip install -r requirements-dev.txt

test:
	$(PY) -m pytest -q

lint:
	$(PY) -m ruff check .

cov:
	$(PY) -m pytest -q --cov=pentagent --cov-report=term-missing

demo:
	$(PY) -m pentagent demo

lab:
	$(PY) -m pentagent lab

verify: lint test demo

clean:
	rm -rf .pytest_cache .coverage coverage.xml htmlcov
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
