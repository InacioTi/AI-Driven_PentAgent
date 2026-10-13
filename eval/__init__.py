"""eval - Harness de avaliacao reprodutivel do AI-Driven PentAgent (Fase 8).

Mede o agente de forma **reprodutivel**, comparando modelos/roteamentos com
metricas honestas, separando o backend LLM do ambiente (padrao Cochise):

  - cobertura: fracao dos achados esperados que o run detectou;
  - taxa de falso-positivo: achados reportados que nao batem com o esperado;
  - passos, tempo e numero de chamadas LLM por run.

Uso rapido:
  python -m eval list
  python -m eval run --suite web --models mock
  python -m eval run --suite web --models ollama:llama3.2 --models openai:gpt-4o
  python -m eval dashboard      # dashboard HTML dos resultados
  python -m eval fp-sample --models mock   # taxa de falso-positivo (amostra rotulada)

Ver ``eval/README.md`` para detalhes.
"""
from __future__ import annotations

__all__ = ["suites", "harness", "run", "dashboard", "fp_sample"]
