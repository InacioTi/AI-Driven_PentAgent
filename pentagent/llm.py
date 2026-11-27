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

# Fase 27: cada provider tem sua propria env var "dona". Resolver a API key
# por ESSA env var primeiro evita o bug em que `OPENAI_API_KEY` (presente no
# ambiente por outro motivo, ou so parcialmente exportada) vazava prioridade
# sobre `OPENROUTER_API_KEY`/`GROQ_API_KEY` mesmo quando o provider pedido
# explicitamente (`--models openrouter:...`) era outro.
_PROVIDER_ENV_VARS = {
    "openai": "OPENAI_API_KEY",
    "openrouter": "OPENROUTER_API_KEY",
    "groq": "GROQ_API_KEY",
}


def provider_env_var(provider: str) -> str:
    """Nome da env var "dona" da API key de um provider (Fase 47).

    Usado pela UI web (`pentagent.reporting.viewer.launch_run`) para
    injetar uma chave digitada no formulario como env var do SUBPROCESSO
    `pentagent run` que ela lanca - nunca como argumento de linha de
    comando (apareceria em `ps aux`/logs de processo para qualquer outro
    usuario local) e nunca gravada em disco. Mesma logica de "env var
    dona de cada provider" da Fase 27, exposta aqui como funcao publica
    para nao duplicar o mapeamento.
    """
    provider = (provider or "").lower().strip()
    if provider == "anthropic":
        return "ANTHROPIC_API_KEY"
    return _PROVIDER_ENV_VARS.get(provider, "OPENAI_API_KEY")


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
        # Fase 15: metrica de uso da ULTIMA chamada (tokens de entrada/saida e
        # a origem do dado). O controller le isso logo apos o `chat` para
        # registrar tokens/custo na trilha de auditoria. Default: vazio -
        # "sem informacao" e diferente de "0 token".
        self.last_usage: dict = {"in": 0, "out": 0, "source": ""}

        if self.provider == "anthropic":
            self.base_url = base_url or os.getenv(
                "ANTHROPIC_BASE_URL", "https://api.anthropic.com/v1"
            )
            self.api_key = api_key or os.getenv("ANTHROPIC_API_KEY", "")
        else:
            self.base_url = base_url or DEFAULT_BASE_URLS.get(
                self.provider, DEFAULT_BASE_URLS["openai"]
            )
            # Fase 27: tenta primeiro a env var DONA do provider pedido -
            # isso e o que faz `--models openrouter:x` respeitar
            # OPENROUTER_API_KEY mesmo com OPENAI_API_KEY tambem setada no
            # ambiente. So cai no fallback generico (ordem antiga, mantida
            # por compatibilidade com setups que so usam uma env var
            # qualquer) quando o provider nao e um dos 3 mapeados ou a env
            # var dona dele esta vazia.
            primary_env = _PROVIDER_ENV_VARS.get(self.provider)
            self.api_key = api_key or ""
            if not self.api_key and primary_env:
                self.api_key = os.getenv(primary_env, "")
            if not self.api_key:
                self.api_key = (
                    os.getenv("OPENROUTER_API_KEY", "")
                    or os.getenv("OPENAI_API_KEY", "")
                    or os.getenv("GROQ_API_KEY", "")
                )
            if self.provider in ("ollama", "lmstudio") and not self.api_key:
                self.api_key = "local"

    # ------------------------------------------------------------------ #
    def chat(self, system: str, user: str, max_tokens: int = 1600) -> str:
        """Envia uma conversa de turno unico e retorna o texto do assistant."""
        # Zera o uso antes de cada chamada: se a chamada falhar, o controller
        # nao deve atribuir tokens/custo de uma chamada ANTERIOR a esta.
        self.last_usage = {"in": 0, "out": 0, "source": ""}
        if self.provider == "anthropic":
            return self._chat_anthropic(system, user, max_tokens)
        return self._chat_openai_compat(system, user, max_tokens)

    # -- metricas de uso (Fase 15) ------------------------------------- #
    @staticmethod
    def _estimate_tokens(*texts) -> int:
        """Aproximacao grosseira (~4 chars/token) quando o provedor nao informa
        `usage`. Marcada como ``estimado`` na trilha - nunca como factura."""
        total = sum(len(t or "") for t in texts)
        return max(1, total // 4)

    def _record_usage(self, usage, system: str, user: str, content: str,
                      anthropic: bool = False) -> None:
        """Normaliza o `usage` do provedor para ``{in, out, source}``.

        Aceita os dois vocabularios observados na pratica
        (`prompt_tokens`/`completion_tokens` e `input_tokens`/`output_tokens`).
        Sem `usage` utilizavel, cai para estimativa por caracteres (rotulada).
        """
        ti = to = 0
        source = ""
        if isinstance(usage, dict):
            ti = usage.get("prompt_tokens")
            if ti is None:
                ti = usage.get("input_tokens")
            to = usage.get("completion_tokens")
            if to is None:
                to = usage.get("output_tokens")
            ti = int(ti or 0)
            to = int(to or 0)
            if ti or to:
                source = "provider"
        if not source:
            ti = self._estimate_tokens(system, user)
            to = self._estimate_tokens(content)
            source = "estimado"
        self.last_usage = {"in": int(ti), "out": int(to), "source": source}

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
                choice = data["choices"][0]
                msg = choice["message"]
                content = msg["content"]
                if content is None:
                    # Achado real rodando Cybench (2026-11-27, OpenRouter +
                    # DeepSeek V4.1 Flash): modelos de raciocinio podem
                    # devolver o raciocinio num campo separado
                    # (`reasoning`/`reasoning_content`) e nunca chegar a
                    # emitir `content` se o orcamento de `max_tokens`
                    # acabar antes (finish_reason='length'). Diagnostico
                    # explicito em vez de "sem conteudo" generico.
                    finish_reason = choice.get("finish_reason", "desconhecido")
                    tinha_raciocinio = bool(
                        msg.get("reasoning") or msg.get("reasoning_content"))
                    detalhe = (
                        f"content=null, finish_reason={finish_reason}, "
                        f"tinha_raciocinio_oculto={tinha_raciocinio}")
                    if finish_reason == "length" and attempt < self.max_retries:
                        # Da proxima tentativa (mesmo loop de retry abaixo),
                        # aumenta bastante o orcamento - so nesse caso
                        # especifico, nao afeta chamadas sem content=null.
                        payload["max_tokens"] = min(
                            payload["max_tokens"] * 4, 16000)
                    raise LLMError(f"Resposta sem conteudo ({detalhe})")
                # Fase 15: captura `usage` para medir tokens/custo.
                self._record_usage(data.get("usage"), system, user, content)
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
                # Fase 15: captura `usage` (input_tokens/output_tokens).
                self._record_usage(data.get("usage"), system, user, text,
                                   anthropic=True)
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
        # Fase 15: mantem o mesmo contrato de uso do LLMClient real (custo 0,
        # origem "mock") para que o controller/harness nao precisem de caso
        # especial ao ler `last_usage`.
        self.last_usage: dict = {"in": 0, "out": 0, "source": "mock"}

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
        self.last_usage = {"in": 0, "out": 0, "source": "mock"}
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