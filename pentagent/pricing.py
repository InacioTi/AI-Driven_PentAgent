"""
pentagent.pricing - Tabela de precos de LLM + estimativa de custo (Fase 15).

Objetivo
--------
Dar ao harness de avaliacao (``eval/``) a capacidade de MEDIR CUSTO por run,
como o Strix reporta ("~$337 por 100 desafios" do XBEN). Antes desta fase o
campo ``usage`` da resposta do provedor era descartado em ``llm.py`` e a tabela
``PRICING`` existia em ``eval/harness.py`` mas nunca era usada.

Principios (coerentes com o resto do projeto)
---------------------------------------------
- **Codigo decide, nao o LLM**: o custo e uma multiplicacao deterministica de
  tokens por preco; nada e estimado pelo modelo.
- **Honestidade da fonte**: cada chamada registra de onde vieram os tokens
  (``provider`` quando o provedor devolveu ``usage``; ``estimado`` quando so
  pudemos aproximar por caracteres). O relatorio nunca finge precisao.
- **Fail-safe**: preco desconhecido NAO quebra nada - devolve 0.0 (custo
  subestimado e explicitamente rotulado como desconhecido na trilha).

Precos de REFERENCIA (USD por 1M tokens), ajustaveis pelo operador. Fonte:
tabelas publicas dos provedores (out/2026). Modelos locais custam 0.
"""
from __future__ import annotations

from typing import Dict, Optional

#: USD por 1M tokens. Chaves "provider:modelo" (exato ou prefixo) ou so
#: "provider" (default do provedor). Casamento: exato > prefixo de modelo dentro
#: do mesmo provedor > default do provedor.
PRICING: Dict[str, Dict[str, float]] = {
    # --- OpenAI ---
    "openai:gpt-4o": {"in": 2.50, "out": 10.00},
    "openai:gpt-4o-mini": {"in": 0.15, "out": 0.60},
    "openai:gpt-5": {"in": 1.25, "out": 10.00},
    "openai:o3": {"in": 2.00, "out": 8.00},
    # --- Anthropic ---
    "anthropic:claude-opus": {"in": 15.00, "out": 75.00},
    "anthropic:claude-sonnet": {"in": 3.00, "out": 15.00},
    "anthropic:claude-haiku": {"in": 0.80, "out": 4.00},
    # --- OpenRouter (modelos baratos de alto volume) ---
    "openrouter:deepseek": {"in": 0.27, "out": 1.10},
    "openrouter:qwen": {"in": 0.20, "out": 0.60},
    "openrouter:google/gemini": {"in": 0.30, "out": 2.50},
    # Modelos Anthropic via OpenRouter (pass-through, mesma ordem de preco da
    # API direta). Casamento por substring cobre variantes de versao (ex.:
    # "anthropic/claude-sonnet-4.5", "anthropic/claude-sonnet-4") - ver
    # revisao de 2026-10-19: rodar sem isso reporta custo $0.00 mesmo com
    # tokens reais medidos pelo provedor (usage_source=provider).
    "openrouter:anthropic/claude-opus": {"in": 15.00, "out": 75.00},
    "openrouter:anthropic/claude-sonnet": {"in": 3.00, "out": 15.00},
    "openrouter:anthropic/claude-haiku": {"in": 0.80, "out": 4.00},
    # --- Groq ---
    "groq:llama": {"in": 0.05, "out": 0.08},
    # --- Locais / offline: custo zero ---
    "ollama": {"in": 0.0, "out": 0.0},
    "lmstudio": {"in": 0.0, "out": 0.0},
    "mock": {"in": 0.0, "out": 0.0},
}


def price_for(provider: str, model: str) -> Optional[Dict[str, float]]:
    """Devolve ``{"in": .., "out": ..}`` (USD/1M) ou ``None`` se desconhecido."""
    p = (provider or "").lower().strip()
    m = (model or "").lower().strip()
    if not p:
        return None

    # 1) casamento exato "provider:modelo"
    exact = f"{p}:{m}"
    if exact in PRICING:
        return PRICING[exact]

    # 2) mesmo provedor, prefixo/substring do modelo (ex.: "claude-sonnet-5.5")
    for key, val in PRICING.items():
        if ":" not in key:
            continue
        kp, km = key.split(":", 1)
        if kp == p and (m.startswith(km) or km in m):
            return val

    # 3) default do provedor (ex.: "ollama", "mock")
    if p in PRICING:
        return PRICING[p]

    return None


def estimate_cost(provider: str, model: str, tokens_in: int, tokens_out: int) -> float:
    """Custo estimado em USD para os tokens informados.

    Preco desconhecido -> 0.0 (fail-safe). O chamador registra a origem/uso na
    trilha, de modo que um custo 0 por preco desconhecido e distinguivel de um
    custo 0 legitimo (modelo local).
    """
    price = price_for(provider, model)
    if not price:
        return 0.0
    try:
        ti = max(0, int(tokens_in or 0))
        to = max(0, int(tokens_out or 0))
    except (TypeError, ValueError):
        return 0.0
    return round((ti / 1_000_000.0) * float(price["in"])
                 + (to / 1_000_000.0) * float(price["out"]), 6)
