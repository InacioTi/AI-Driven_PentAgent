# MODELOS E PROVEDORES — o que o PentAgent usa hoje

Referência prática de **quais provedores e modelos** o agente suporta, como
escolher, quanto isso custa e como validar antes de gastar token.

O agente **não** usa SDK de terceiros: fala HTTP direto (via `httpx`) com a API
compatível com OpenAI e, opcionalmente, com a API da Anthropic. Isso significa
que **qualquer endpoint OpenAI-compatible** funciona (vLLM, LocalAI, Together,
Fireworks, DeepInfra, Azure OpenAI etc.) — basta apontar `--base-url`.

---

## 1. Provedores suportados (Fase 1 + `pentagent/llm.py`)

| Provider | Base URL default | Chave (env) | Observações |
|---|---|---|---|
| `ollama` | `http://localhost:11434/v1` | nenhuma (usa `local`) | **default do projeto**; roda no seu PC/VPS, custo zero |
| `lmstudio` | `http://localhost:1234/v1` | nenhuma (usa `local`) | servidor local com GUI (LM Studio) |
| `openai` | `https://api.openai.com/v1` | `OPENAI_API_KEY` | família GPT |
| `openrouter` | `https://openrouter.ai/api/v1` | `OPENROUTER_API_KEY` | agregador: dá acesso a DeepSeek/Gemini/Qwen/Llama etc. com **uma** chave |
| `groq` | `https://api.groq.com/openai/v1` | `GROQ_API_KEY` | inferência muito rápida (Llama/Mixtral/…) |
| `anthropic` | `https://api.anthropic.com/v1` | `ANTHROPIC_API_KEY` | API própria (não é OpenAI-compatible); aceita `ANTHROPIC_BASE_URL` |
| `mock` | — | — | **determinístico e offline** (`MockClient`), com playbook roteirizado: é o que roda no CI e nos testes E2E |

Prioridade na leitura da chave (para provedores OpenAI-compatible):
`--api-key` → `OPENAI_API_KEY` → `OPENROUTER_API_KEY` → `GROQ_API_KEY`.

> Para usar um provedor/endpoint próprio (vLLM, Azure, gateway interno), informe
> `--base-url https://seu-endpoint/v1` junto de `--provider` e `--model`.

---

## 2. Configuração global x roteamento por papel

**Um modelo para tudo** (legado, simples):

```bash
python -m pentagent run --target http://127.0.0.1:8008 \
  --provider ollama --model llama3.2
```

**Um modelo por papel** (Fase 1 — recomendado): copie o exemplo e ajuste.

```bash
cp config/roles.example.yaml config/roles.yaml
```

Precedência de leitura (`pentagent/config.py`):

1. variáveis de ambiente `PENTAGENT_PROVIDER_<PAPEL>` / `PENTAGENT_MODEL_<PAPEL>`
2. `config/roles.yaml`
3. `--provider`/`--model` do CLI (default global)

Papéis: `supervisor` (planeja), `executor` (escolhe o comando), `synth` (extrai
achados) e `verifier` (valida de forma independente).

Exemplo de override pontual sem editar arquivo:

```bash
PENTAGENT_MODEL_supervisor=anthropic claude-opus-5.5 ...
# ou, por env:
export PENTAGENT_PROVIDER_SUPERVISOR=anthropic
export PENTAGENT_MODEL_SUPERVISOR=claude-opus-5.5
```

---

## 3. Config sugerida (out/2026)

| Papel | Modelo sugerido | Por quê |
|---|---|---|
| supervisor | **Claude Opus 5.5** (`anthropic`) | melhor raciocínio de plano multi-passo |
| supervisor (custo) | **Claude Sonnet 5.5** (`anthropic`) | quase o mesmo em coding, custo menor |
| executor | **DeepSeek V4.1 Flash** ou **Gemini 3.8 Flash** (`openrouter`) | alto volume, contexto grande, barato/rápido |
| synth | modelo barato (`deepseek-v4.1-flash`) | extração estruturada de JSON, não exige "raciocínio" |
| verifier | **Claude Sonnet 5.5** (`anthropic`) | rigor na validação de evidência |
| 100% local / VPS | **Qwen3.8-27B**, **DeepSeek V4 Pro** ou `llama3.2` (`ollama`) | sem chave e sem custo por token |

`config/roles.example.yaml` já vem com exatamente esse desenho:

```yaml
supervisor: { provider: anthropic,  model: claude-opus-5.5 }
executor:   { provider: openrouter, model: deepseek/deepseek-v4.1-flash }
synth:      { provider: openrouter, model: deepseek/deepseek-v4.1-flash }
verifier:   { provider: anthropic,  model: claude-sonnet-5.5 }
```

> **Não use modelos 3B como cérebro de decisão.** O `llama3.2` (3B) serve para
> *smoke test* do pipeline (`mock`/`ollama`); ele tende a repetir
> `update_findings` e travar o loop. O projeto tem um *stall guard* para isso,
> mas o resultado fica pobre.

---

## 4. Custo e limites — o que importa aqui

- **Chamadas por run**: cada passo consome chamadas de `supervisor` + `executor`
  e, no fim, `synth`/`verifier`. Você mede isso direto no `audit.jsonl`
  (evento `llm_call`) e no harness de avaliação (Fase 8).
- **Matriz de teste recomendada** (barato → caro), antes de rodar algo grande:

  ```bash
  python -m pentagent demo                                     # 0 chamadas reais (mock)
  python -m eval list                                          # suites e alvos disponíveis
  python -m eval run --suite web --models mock                 # baseline offline
  python -m eval run --suite web --models ollama:qwen3.8-27b   # 1 modelo local
  python -m eval run --suite web --models openrouter:deepseek/deepseek-v4.1-flash
  ```

  O harness grava `eval/results/eval_<suite>_<timestamp>.{md,csv,json}` com
  **cobertura**, **taxa de FP**, passos, tempo e nº de chamadas LLM — é a forma
  honesta de comparar modelos no **seu** alvo.
- **Contexto**: prompts do projeto são compactos de propósito (o grafo do alvo é
  resumido por fase), então modelos com contexto menor funcionam; contexto
  grande ajuda em runs longos (`--max-steps` alto).
- **Custo zero**: `mock` (CI/testes), `ollama`/`lmstudio` (local), e um teto de
  passos (`--max-steps`) sempre que estiver experimentando.

---

## 5. Validando um provedor antes de confiar nele

```bash
# 1) Provedor local (sem chave):
python -m pentagent run --target http://127.0.0.1:8008 --provider ollama --model llama3.2

# 2) Plano seco: nada executa, você lê a estratégia da IA (barato e seguro):
python -m pentagent run --target http://127.0.0.1:8008 --mode dry --provider openrouter \
  --model deepseek/deepseek-v4.1-flash

# 3) OpenRouter (uma chave para vários modelos):
python -m pentagent run --target http://127.0.0.1:8008 \
  --provider openrouter --model deepseek/deepseek-v4.1-flash --api-key sk-or-...

# 4) Anthropic direto (supervisor/verifier):
export ANTHROPIC_API_KEY=sk-ant-...
python -m pentagent run --target http://127.0.0.1:8008 \
  --provider anthropic --model claude-opus-5.5
```

Sempre que o modelo falhar em responder JSON válido, os parsers são tolerantes
(extraem o objeto JSON do texto) e o orquestrador registra o
`controller_fallback` na auditoria — o run não morre por causa de saída mal
formatada.

---

## 6. Checklist rápido

1. Quer **custo zero e offline**? `mock` (teste) ou `ollama` (local).
2. Quer **qualidade máxima de plano**? supervisor no Claude Opus 5.5.
3. Quer **volume barato**? executor/synth em DeepSeek V4.1 Flash via OpenRouter.
4. Quer **um só modelo para tudo**? `--provider`/`--model` sem `roles.yaml`.
5. Quer **comparar modelos com honestidade**? `python -m eval run` (Fase 8).
6. Sempre: alvo **autorizado**, `--mode dry` primeiro, `--max-steps` baixo.
