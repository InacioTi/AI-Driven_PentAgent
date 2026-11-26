"""Fase 27 - LLMClient deve respeitar a env var DONA do provider pedido,
nao uma ordem fixa (OPENAI_API_KEY > OPENROUTER_API_KEY > GROQ_API_KEY)
independente de qual provider foi explicitamente solicitado.

Bug real: rodando `--models openrouter:anthropic/claude-sonnet-4.5` com
OPENAI_API_KEY tambem setado (por engano, ou residuo de outro shell) no
ambiente, o client pegava a OPENAI_API_KEY errada e o OpenRouter rejeitava
a chamada (401/"Missing Authentication header").
"""
import pytest

from pentagent.llm import LLMClient


@pytest.fixture(autouse=True)
def _limpa_env(monkeypatch):
    for var in ("OPENAI_API_KEY", "OPENROUTER_API_KEY", "GROQ_API_KEY",
                "ANTHROPIC_API_KEY"):
        monkeypatch.delenv(var, raising=False)


def test_openrouter_usa_openrouter_api_key_mesmo_com_openai_api_key_setada(
    monkeypatch,
):
    monkeypatch.setenv("OPENAI_API_KEY", "chave-openai-errada")
    monkeypatch.setenv("OPENROUTER_API_KEY", "chave-openrouter-certa")
    client = LLMClient(provider="openrouter", model="anthropic/claude-sonnet-4.5")
    assert client.api_key == "chave-openrouter-certa"


def test_groq_usa_groq_api_key_mesmo_com_openai_api_key_setada(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "chave-openai-errada")
    monkeypatch.setenv("GROQ_API_KEY", "chave-groq-certa")
    client = LLMClient(provider="groq", model="llama-3.1-70b")
    assert client.api_key == "chave-groq-certa"


def test_openai_usa_openai_api_key(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "chave-openai-certa")
    client = LLMClient(provider="openai", model="gpt-4o")
    assert client.api_key == "chave-openai-certa"


def test_openrouter_sem_sua_propria_env_cai_no_fallback_generico(monkeypatch):
    # Compatibilidade retroativa: provider pedido e openrouter, mas so
    # existe OPENAI_API_KEY no ambiente (setup antigo de quem so usava uma
    # env var qualquer) - nao deve quebrar, deve cair no fallback.
    monkeypatch.setenv("OPENAI_API_KEY", "unica-chave-disponivel")
    client = LLMClient(provider="openrouter", model="anthropic/claude-sonnet-4.5")
    assert client.api_key == "unica-chave-disponivel"


def test_api_key_explicita_tem_prioridade_sobre_env(monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_KEY", "chave-do-ambiente")
    client = LLMClient(
        provider="openrouter", model="x", api_key="chave-explicita"
    )
    assert client.api_key == "chave-explicita"


def test_anthropic_usa_anthropic_api_key_sem_qualquer_fallback(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "nao-deveria-usar-essa")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "chave-anthropic-certa")
    client = LLMClient(provider="anthropic", model="claude-sonnet-4.5")
    assert client.api_key == "chave-anthropic-certa"
