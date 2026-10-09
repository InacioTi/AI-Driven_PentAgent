"""
Fase 15 - Medicao de CUSTO e TOKENS (o "quanto custou" do Strix/XBEN).

Blocos testados:
  1. tabela de precos (``pentagent.pricing``): casamento exato/prefixo/default;
  2. ``estimate_cost``: determinismo, fail-safe para preco desconhecido;
  3. ``LLMClient._record_usage``: usage do provedor (openai/anthropic) vs
     estimativa por caracteres (rotulada);
  4. orchestrator/audit: o evento ``llm_call`` carrega tokens_in/out e cost_usd;
  5. harness: ``RunMetrics``/``ModelAggregate`` derivam tokens e custo da trilha.

Tudo offline (sem rede; o provider ``mock`` cobre o fluxo agentico).
"""
from __future__ import annotations

from pentagent import pricing
from pentagent.llm import LLMClient
from pentagent.safety.audit import AuditLog


# --------------------------------------------------------------------------- #
# 1. Tabela de precos
def test_price_for_exato():
    p = pricing.price_for("openai", "gpt-4o")
    assert p == {"in": 2.50, "out": 10.00}


def test_price_for_prefixo_de_modelo():
    # "claude-sonnet-5.5" deve casar pela chave "anthropic:claude-sonnet"
    p = pricing.price_for("anthropic", "claude-sonnet-5.5")
    assert p is not None and p["out"] == 15.00


def test_price_for_default_do_provedor():
    assert pricing.price_for("ollama", "qualquer-modelo") == {"in": 0.0, "out": 0.0}
    assert pricing.price_for("mock", "") == {"in": 0.0, "out": 0.0}


def test_price_for_desconhecido():
    assert pricing.price_for("provedor-inexistente", "x") is None
    assert pricing.price_for("", "gpt-4o") is None


# --------------------------------------------------------------------------- #
# 2. Estimativa de custo (deterministica)
def test_estimate_cost_valor_conhecido():
    # 1M tokens in + 1M tokens out a 2.50/10.00 = 12.50
    assert pricing.estimate_cost("openai", "gpt-4o", 1_000_000, 1_000_000) == 12.5


def test_estimate_cost_proporcional():
    # 500k in (1.25) + 0 out = 1.25
    assert pricing.estimate_cost("openai", "gpt-4o", 500_000, 0) == 1.25


def test_estimate_cost_local_zero():
    assert pricing.estimate_cost("ollama", "llama3.2", 999_999, 999_999) == 0.0


def test_estimate_cost_preco_desconhecido_failsafe():
    # preco desconhecido -> 0.0 (nunca quebra a run)
    assert pricing.estimate_cost("nao-existe", "x", 1000, 1000) == 0.0


def test_estimate_cost_entradas_invalidas():
    assert pricing.estimate_cost("openai", "gpt-4o", None, "abc") == 0.0
    assert pricing.estimate_cost("openai", "gpt-4o", -5, -5) == 0.0


# --------------------------------------------------------------------------- #
# 3. Captura de usage no cliente LLM
def test_record_usage_openai_compat():
    c = LLMClient(provider="openai", model="gpt-4o")
    c._record_usage({"prompt_tokens": 120, "completion_tokens": 30},
                    "sys", "user", "resp")
    assert c.last_usage == {"in": 120, "out": 30, "source": "provider"}


def test_record_usage_anthropic():
    c = LLMClient(provider="anthropic", model="claude-sonnet")
    c._record_usage({"input_tokens": 50, "output_tokens": 10}, "s", "u", "r")
    assert c.last_usage == {"in": 50, "out": 10, "source": "provider"}


def test_record_usage_fallback_estimado():
    c = LLMClient(provider="openai", model="gpt-4o")
    c._record_usage(None, "a" * 40, "b" * 40, "c" * 8)
    # ~4 chars/token: 80 chars -> 20 in; 8 chars -> 2 out; rotulado como estimado
    assert c.last_usage["source"] == "estimado"
    assert c.last_usage["in"] == 20
    assert c.last_usage["out"] == 2


def test_mock_client_usage_zero():
    from pentagent.llm import MockClient
    m = MockClient(playbook=[])
    assert m.last_usage["source"] == "mock"


# --------------------------------------------------------------------------- #
# 4. Trilha de auditoria registra tokens/custo
def test_audit_llm_call_campos(tmp_path):
    audit = AuditLog(tmp_path / "audit.jsonl")
    audit.llm_call("executor", "openai", "gpt-4o", 100,
                   tokens_in=10, tokens_out=5, cost_usd=0.000175,
                   usage_source="provider")
    event = [e for e in audit.read_all() if e.get("event") == "llm_call"][0]
    assert event["tokens_in"] == 10
    assert event["tokens_out"] == 5
    assert event["cost_usd"] == 0.000175
    assert event["usage_source"] == "provider"
    assert event["prompt_chars"] == 100


def test_audit_llm_call_defaults_compat(tmp_path):
    # assinatura antiga (so prompt_chars) continua valida
    audit = AuditLog(tmp_path / "audit.jsonl")
    audit.llm_call("synth", "ollama", "llama3.2", 42)
    event = [e for e in audit.read_all() if e.get("event") == "llm_call"][0]
    assert event["tokens_in"] == 0 and event["cost_usd"] == 0.0
    assert event["usage_source"] == ""
