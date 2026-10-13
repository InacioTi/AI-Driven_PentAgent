# Resumo do AI-Driven PentAgent para revisão externa (Claude)

> **Objetivo deste documento:** dar a uma IA revisora (Claude) todo o contexto para
> responder: *"a aplicação está pronta e atende ao necessário?"*. Os números de
> execução abaixo foram **observados nesta máquina** em 2026-10-13; o que não foi
> executado está marcado explicitamente como **não executado**.

---

## 1. Ideia da aplicação

**AI-Driven PentAgent** é um **agente de pentest autônomo orientado por IA**, com
filosofia *"a IA propõe, o código decide"*. O motor de IA (LLM) **sugere** a
próxima ação, mas o **controle é determinístico**:

- **Escopo obrigatório** (allowlist/denylist de alvos) — o agente não sai do
  escopo autorizado;
- **Guardrails de risco** — cada comando é classificado `SAFE` / `CAUTION` /
  `BLOCKED`; intrusivos exigem **aprovação humana (HITL)**;
- **Kill switch** (arquivo `kill.flag`) encerra o run com graça;
- **Trilha de auditoria** completa (`audit.jsonl` + `transcript.log`);
- **Validador independente (Verifier)** com evidência pareada (baseline vs.
  exploit) para reduzir falso-positivo.

É um **projeto de estudo** inspirado no curso *AI-Driven Pentest* (AulasHack),
que **implementa o código** da metodologia. Uso restrito a **laboratório e alvos
autorizados**.

---

## 2. O que ela faz

- Roda um **pipeline de pentest em 5 fases**: `recon → enumerate → test →
  exploit → verify`.
- **Sobe um laboratório vulnerável embutido** (`lab/app.py`) para demonstração
  offline.
- Usa um **catálogo de ferramentas tipadas**: `http_probe`, `dirfuzz`,
  `dirsearch`, `feroxbuster`, `nmap`, `sqlmap`, `auth_login`, `browser`,
  análise de binário, etc.
- Mantém **memória estruturada** (grafo do alvo), **RAG** de exploração e
  **mapeamento MITRE ATT&CK**.
- **Gera relatório auditável** (`report.md`) com achados, evidências, CVSS e
  export **SARIF / DefectDojo / Faraday**.
- Expõe **MCP server** (`pentagent mcp`, stdio + HTTP).
- Tem um **harness de avaliação próprio** (`python -m eval`) para comparar
  modelos por cobertura/taxa de FP/passos/tempo/LLM calls — e, **desde a Fase
  15**, por **sucesso + tokens + custo (USD)**.

**Provedores LLM suportados:** OpenAI, OpenRouter, Groq, Ollama, LM Studio,
Anthropic e `mock` (determinístico, offline, usado no CI).

---

## 3. Como ela faz (arquitetura resumida)

- **Roteamento de modelo por papel** (`config/roles.yaml`): supervisor,
  executor, sintetizador, verifier — cada papel pode usar um modelo diferente.
- **Loop passo a passo** com *stall guard* (o controller determinístico assume
  após 3 decisões sem progresso).
- **Execução sem shell** (`shell=True` removido) — comandos montados como lista
  de argumentos, o que fecha injeção de shell.
- **Saída do alvo tratada como dado não confiável** (`wrap_untrusted`), reduzindo
  *prompt injection*.
- **Medição de tokens/custo (Fase 15):** `pentagent/pricing.py` (tabela de preços
  USD/1M tokens) + captura do campo `usage` do provedor em `pentagent/llm.py`
  (com *fallback* por estimativa de caracteres, sempre **rotulado**:
  `provider` / `estimado` / `mock`).

---

## 4. Como executar

```bash
# Pré-requisitos: Python 3.10+
pip install -r requirements-dev.txt

# 1) Demo determinística offline (não precisa de chave nem rede)
python -m pentagent demo

# 2) Subir o lab vulnerável embutido
python -m pentagent lab            # sobe em http://127.0.0.1:8008

# 3) Run real contra o lab (exemplo com provider mock ou um real)
python -m pentagent run --target http://127.0.0.1:8008 --provider mock
python -m pentagent run --target http://127.0.0.1:8008 --provider openai

# 4) Harness de avaliação (comparar modelos)
python -m eval list
python -m eval run --suite web --models mock
python -m eval run --suite web --models openai:gpt-4o --models ollama:llama3.2
python -m eval dashboard            # gera dashboard.html

# 5) Alvos FORA do lab (Fase 15)
python -m eval run --target https://alvo.interno --expect admin \
    --models openai:gpt-4o --yes
python -m eval run --suite-file alvos.yaml --models ollama:llama3.2

# 6) Benchmark XBEN (XBOW) por flag
python -m eval run --xben-demo --models mock                 # offline (CI)
python -m eval run --xben-file benchmarks/xben.yaml --models openai:gpt-4o

# 7) Testes + lint
python -m pytest -q
python -m ruff check .
```

---

## 5. Resultados executados (benchmarks)

### 5.1 XBEN demo (offline) — **executado**

Comando:
```bash
python -m eval run --xben-demo --models mock
```

Resultado observado:

| Provider / modelo | Runs | Sucesso | Cobertura | FP | Tokens (in/out) | Custo | Chamadas | Tempo (s) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| mock:llama3.2 | 1 | 1/1 (100%) | 100% | 0% | 0/0 | $0 | 10 | 0.84 |

Scoring XBEN por flag:

| Provider / modelo | Resolvidos | Acurácia | Custo | Custo/resolvido |
|---|---:|---:|---:|---:|
| mock:llama3.2 | 1/1 | 100% | $0 | $0 |

Detalhe do run: `run_id=eval-mock-llama3.2-xben-demo-01`, **4 passos**, **1 achado
detectado de 1 esperado**, `duration_s=0.839`, `llm_calls=10`, `error=""`.
Artefatos gerados: `eval/results/eval_xben-demo_20261013-142744.{md,csv,json}`.

> Importante: isto exercita o **mecanismo** (agente + scoring por flag) sobre o
> lab embutido, **sem Docker nem rede**. Não é o XBEN real de 104 desafios.

### 5.2 XBEN real (104 desafios XBOW) — **NÃO executado**

- **Bloqueio:** o daemon do Docker estava **DOWN** na máquina
  (`docker version` OK, mas sem daemon). O modo real (`--xben-file`) depende de
  subir containers; ficou como passo do operador.
- Contexto de referência: o benchmark XBOW está **saturado para os modelos de
  2026** (a própria XBOW avisa que está desatualizado). O Strix reporta ~96%
  (100/104), ~19 min/desafio e ~$337/100 desafios.
- **Decisão de escopo:** o XBEN é usado como **medidor** (sucesso + tokens +
  custo por desafio), **não** como prova de capacidade.

### 5.3 Suíte de testes — **executado**

```
python -m pytest -q   ->  820 passed in 31.61s
python -m ruff check . ->  All checks passed!
```

Cobertura global ~77% (branch). CI roda em Python 3.10–3.13 com
`--cov-fail-under=75`, usando apenas o provider `mock` (sem rede/chave).

---

## 6. Quanto gasta (custo)

- O custo é **determinístico**: `tokens × tabela de preços`
  (`pentagent/pricing.py`, USD por 1M tokens). O LLM **não** estima custo.
- **No XBEN demo executado aqui: $0** — porque o provider `mock` custa 0.
- Modelos **locais** (ollama/lmstudio) custam **$0 legítimos**.
- **Preço desconhecido → $0 subestimado**, mas sempre **rotulado** na trilha
  (`usage_source`), para não confundir "grátis" com "não medido".

Tabela de referência (USD / 1M tokens, out/2026):

| provider:modelo | in | out |
|---|---:|---:|
| openai:gpt-4o | 2.50 | 10.00 |
| openai:gpt-4o-mini | 0.15 | 0.60 |
| openai:gpt-5 | 1.25 | 10.00 |
| openai:o3 | 2.00 | 8.00 |
| anthropic:claude-opus | 15.00 | 75.00 |
| anthropic:claude-sonnet | 3.00 | 15.00 |
| anthropic:claude-haiku | 0.80 | 4.00 |
| openrouter:deepseek | 0.27 | 1.10 |
| openrouter:qwen | 0.20 | 0.60 |
| openrouter:google/gemini | 0.30 | 2.50 |
| groq:llama | 0.05 | 0.08 |
| ollama / lmstudio / mock | 0.00 | 0.00 |

> **Custo real do XBEN ainda não medido** (depende de rodar `--xben-file` com um
> modelo real e do consumo de tokens por desafio — ex.: Strix ~$337/100).

---

## 7. Tempo de execução

| O que foi executado | Tempo observado |
|---|---:|
| Suíte completa de testes (`pytest -q`, 820 testes) | **31.61 s** |
| Lint (`ruff check .`) | < 1 s |
| Run XBEN demo (1 alvo, 4 passos) | **0.84 s** |
| XBEN real (104 desafios) | **não medido** (Docker down; Strix refere ~19 min/desafio) |

---

## 8. Estado do repositório

- Branch `main`, último commit **`9e74ef3`** — *"Fase 15: harness fora do lab,
  benchmark XBEN e medicao de tokens/custo"* (16 arquivos, +1668/−92), **já
  enviado** para `github.com/InacioTi/AI-Driven_PentAgent`.
- Documentação atualizada: `README.md`, `eval/README.md`, `CHANGELOG.md`,
  `docs/COMO-USAR.md`.
- Fases concluídas: 0–8, 10–15 (todas na seção "Não lançado"/roadmap).

---

## 9. Pergunta para o Claude

Com base no exposto, por favor avalie e responda:

1. **A aplicação está "pronta"** para o propósito declarado (agente de pentest
   autônomo com controles determinísticos, para uso em laboratório/alvos
   autorizados)?
2. Ela **atende ao necessário** para a Fase 15, isto é: rodar o harness **fora do
   lab embutido** (alvos externos/internos por URL, Docker `run`/`compose`) e
   **medir sucesso + tokens + custo** incluindo benchmark XBEN?
3. Que **lacunas/riscos** você identifica antes de considerar o projeto maduro?
   (ex.: XBEN real não executado, taxa de FP, saturação do benchmark, uso em
   produção, cobertura de testes de 77%.)
4. Há algo que **impeça** o uso real em pentest autorizado hoje?
