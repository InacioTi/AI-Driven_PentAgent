"""
pentagent.llm - Abstracao de provedores LLM.

Suporta qualquer endpoint compativel com a API OpenAI (OpenAI, OpenRouter,
Groq, Ollama /v1, LM Studio, vLLM) e a API da Anthropic.
Nao usa SDK de terceiros: apenas httpx.

Tambem fornece MockClient, um provedor deterministico com playbook
roteirizado, usado para testes E2E e validacao do pipeline sem custo/chave.
"""
from __future__ import annotations

import json
import os
import time
from typing import List, Optional

import httpx

DEFAULT_BASE_URLS = {
    "openai": "https://api.openai.com/v1",
    "openrouter": "https://openrouter.ai/api/v1",
    "groq": "https://api.groq.com/openai/v1",
    "ollama": "http://localhost:11434/v1",
    "lmstudio": "http://localhost:1234/v1",
}


class LLMError(Exception):
    """Erro de comunicacao com o provedor de modelo."""


class LLMClient:
    """Cliente unificado para provedores compativeis com OpenAI e Anthropic."""

    def __init__(
        self,
        provider: str = "ollama",
        model: str = "llama3.2",
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        temperature: float = 0.2,
        timeout: float = 180.0,
        max_retries: int = 2,
    ):
        self.provider = (provider or "ollama").lower().strip()
        self.model = model
        self.temperature = temperature
        self.timeout = timeout
        self.max_retries = max_retries

        if self.provider == "anthropic":
            self.base_url = base_url or os.getenv(
                "ANTHROPIC_BASE_URL", "https://api.anthropic.com/v1"
            )
            self.api_key = api_key or os.getenv("ANTHROPIC_API_KEY", "")
        else:
            self.base_url = base_url or DEFAULT_BASE_URLS.get(
                self.provider, DEFAULT_BASE_URLS["openai"]
            )
            self.api_key = (
                api_key
                or os.getenv("OPENAI_API_KEY", "")
                or os.getenv("OPENROUTER_API_KEY", "")
                or os.getenv("GROQ_API_KEY", "")
            )
            if self.provider in ("ollama", "lmstudio") and not self.api_key:
                self.api_key = "local"

    # ------------------------------------------------------------------ #
    def chat(self, system: str, user: str, max_tokens: int = 1600) -> str:
        """Envia uma conversa de turno unico e retorna o texto do assistant."""
        if self.provider == "anthropic":
            return self._chat_anthropic(system, user, max_tokens)
        return self._chat_openai_compat(system, user, max_tokens)

    def _chat_openai_compat(self, system: str, user: str, max_tokens: int) -> str:
        url = self.base_url.rstrip("/") + "/chat/completions"
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        payload = {
            "model": self.model,
            "temperature": self.temperature,
            "max_tokens": max_tokens,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        }
        last_err: Exception | None = None
        for attempt in range(self.max_retries + 1):
            try:
                r = httpx.post(
                    url,
                    headers=headers,
                    json=payload,
                    timeout=self.timeout,
                )
                if r.status_code in (429, 500, 502, 503, 504):
                    raise LLMError(f"HTTP {r.status_code}: {r.text[:200]}")
                if r.status_code != 200:
                    raise LLMError(f"HTTP {r.status_code}: {r.text[:500]}")
                data = r.json()
                content = data["choices"][0]["message"]["content"]
                if content is None:
                    raise LLMError("Resposta sem conteudo (content=null)")
                return content
            except (httpx.HTTPError, LLMError, KeyError, json.JSONDecodeError) as e:
                last_err = e
                if attempt < self.max_retries:
                    time.sleep(2 * (attempt + 1))
        raise LLMError(f"Falha ao chamar LLM ({self.provider}/{self.model}): {last_err}")

    def _chat_anthropic(self, system: str, user: str, max_tokens: int) -> str:
        url = self.base_url.rstrip("/") + "/messages"
        headers = {
            "x-api-key": self.api_key,
            "anthropic-version": "2023-06-01",
            "Content-Type": "application/json",
        }
        payload = {
            "model": self.model,
            "max_tokens": max_tokens,
            "temperature": self.temperature,
            "system": system,
            "messages": [{"role": "user", "content": user}],
        }
        last_err: Exception | None = None
        for attempt in range(self.max_retries + 1):
            try:
                r = httpx.post(url, headers=headers, json=payload, timeout=self.timeout)
                if r.status_code in (429, 500, 502, 503, 504):
                    raise LLMError(f"HTTP {r.status_code}: {r.text[:200]}")
                if r.status_code != 200:
                    raise LLMError(f"HTTP {r.status_code}: {r.text[:500]}")
                data = r.json()
                blocks = data.get("content", [])
                text = "".join(
                    b.get("text", "") for b in blocks if b.get("type") == "text"
                )
                if not text:
                    raise LLMError("Resposta sem blocos de texto")
                return text
            except (httpx.HTTPError, LLMError, KeyError, json.JSONDecodeError) as e:
                last_err = e
                if attempt < self.max_retries:
                    time.sleep(2 * (attempt + 1))
        raise LLMError(f"Falha ao chamar LLM ({self.provider}/{self.model}): {last_err}")


class MockClient:
    """
    Provedor mock deterministico.

    Recebe um playbook: lista de entradas {"role": "supervisor"|"executor",
    "response": "<texto>"} consumidas em ordem conforme o marcador presente no
    system prompt. Usado em testes, demos e validacao do pipeline sem rede.
    """

    def __init__(self, playbook: List[dict] | None = None):
        self.playbook = list(playbook or [])
        self.calls: List[dict] = []

    @staticmethod
    def _role_of(system: str) -> str:
        """Identifica o papel pelo marcador em CAIXA ALTA no system prompt.

        Os prompts marcam a identidade do papel com o nome em CAIXA ALTA
        ("SUPERVISOR", "SINTETIZADOR", "VERIFICADOR"). A checagem e
        case-sensitive de proposito: o prompt do executor cita "Supervisor"
        em prosa e nao deve ser confundido com o papel supervisor.
        """
        if "SUPERVISOR" in system:
            return "supervisor"
        if "SINTETIZADOR" in system or "SINTETIZ" in system:
            return "synth"
        if "VERIFICADOR" in system or "VERIFIER" in system:
            return "verifier"
        return "executor"

    def chat(self, system: str, user: str, max_tokens: int = 1600) -> str:
        self.calls.append({"system": system[:200], "user": user[:400]})
        role = self._role_of(system)
        # consumo exato do papel detectado
        for entry in self.playbook:
            if entry.get("role") == role:
                self.playbook.remove(entry)
                return entry["response"]
        # compatibilidade: playbooks antigos rotulam synth/verifier como
        # "executor"; usa essa entrada quando o papel especifico nao existe.
        if role in ("synth", "verifier"):
            for entry in self.playbook:
                if entry.get("role") == "executor":
                    self.playbook.remove(entry)
                    return entry["response"]
        raise LLMError(
            f"MockClient: playbook esgotado (role={role}). "
            "Adicione mais entradas ou encerre antes."
        )