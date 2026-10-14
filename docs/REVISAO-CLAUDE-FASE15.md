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
python -m eval run --suite-file benchmarks/alvos.yaml --models ollama:llama3.2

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

### 5.2 XBEN real (104 desafios XBOW) — **NÃO executado** (bloqueio mudou)

- **Bloqueio atual (2026-10-13, após P2.2):** o Docker **está de pé** agora
  (Docker Desktop 29.2.1 + Compose v5.0.2) e o caminho Docker do harness foi
  **validado ponta a ponta** — `docker run` e `docker compose` (seção 5.3 e
  `eval/results/docker_validation_20261013.md`). O que falta é o **descritor
  XBEN real**: não há YAML/JSON dos desafios 104 do XBOW no repositório, então
  `--xben-file` segue **sem dados reais** — só existe o template
  (`benchmarks/xben.yaml`, com um desafio rodável offline contra o lab embutido).
  É conteúdo a obter com o operador/provider.
- Contexto de referência: o benchmark XBOW está **saturado para os modelos de
  2026** (a própria XBOW avisa que está desatualizado). O Strix reporta ~96%
  (100/104), ~19 min/desafio e ~$337/100 desafios.
- **Decisão de escopo:** o XBEN é usado como **medidor** (sucesso + tokens +
  custo por desafio), **não** como prova de capacidade.

### 5.3 P2.2 — alvos Docker + alvo real (Juice Shop) — **executado (parcial)**

| Verificação | Resultado |
|---|---|
| `docker_available()` | **True** (daemon de pé) |
| `docker run` (imagem local, porta efêmera) | porta descoberta, HTTP **200**, container removido no `finally` |
| `docker compose` (`lab/docker-compose.yml` + `juice-shop`) | porta **3000**, HTTP **200** (título "OWASP Juice Shop"), lab derrubado |
| agente contra o alvo real (`ollama:llama3.2`, 6 passos) | **00:10:37**, 5 passos, 12 chamadas LLM (`usage_source: provider` 12/12), 28107/664 tokens, **$0.0000** (modelo local), 1 achado `Info` |
| Desafios XBEN reais | **não executado** — sem descritor XBEN local (bloqueio, não falha do harness) |

Observações honestas: (a) o modelo local de 3B propôs a **URL crua** como comando
em 4 de 5 passos (erro de shell), ou seja, o provider local serve para **medir o
mecanismo**, não para conduzir o loop; (b) o único achado foi `Info`
(reconhecimento), **não** descoberta de vulnerabilidade real — reforça a separação
"capacidade validada × real comprovada" (P3.3); (c) **limitação do harness:**
`container_up()` não emite `--entrypoint`, então imagem com ENTRYPOINT fixo
(ex.: `pentagent:local`) não pode ser usada como alvo com `command=[...]`.
Evidência completa: `eval/results/docker_validation_20261013.md`.

### 5.4 Suíte de testes e lint — **executado**

```
python -m pytest -q    ->  867 passed
python -m ruff check . ->  All checks passed!
```

Cobertura global ~83% (branch), com **100%** em `pentagent/safety/guard.py` e
`pentagent/safety/scope.py`. CI roda em Python 3.10–3.13 com
`--cov-fail-under=80` **mais** um passo dedicado (py3.12) exigindo **≥ 98%**
nos módulos de Guard/Scope, usando apenas o provider `mock` (sem rede/chave).

### 5.5 Amostra real de falso-positivo (P2.3) — **executado**

```bash
python -m eval fp-sample --models ollama:llama3.2 --max-steps 3
```

Amostra **n=2 alvos** (1 controle positivo + 1 controle negativo), 2 runs,
2 achados, **FP = 100%** — artefato versionado em
`eval/results/fp_sample_ollama-llama3.2_20261013-193128.md`. Leitura honesta: é
uma amostra **inicial, não conclusiva**; mostra que com um modelo local de 3B o
harness erra o achado do controle positivo e ainda inventa achado em alvo
estático benigno (o FP é do **modelo**, não do mecanismo).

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
| Suíte completa de testes (`pytest -q`, 867 testes) | **~39 s** |
| Lint (`ruff check .`) | < 1 s |
| Run XBEN demo (1 alvo, 4 passos) | **0.84 s** |
| Run real contra alvo Docker (Juice Shop, 5 passos, `ollama:llama3.2`) | **00:10:37** (10.6 min) |
| Run real contra lab embutido (`ollama:llama3.2`) | **~7,1 s** por chamada de nó (ver P2.1) |
| XBEN real (104 desafios) | **não medido** (sem descritor XBEN local; Strix refere ~19 min/desafio) |

> O run real mostra o gargalo: ~**105 s por passo** com um modelo **local de 3B**
> — quase tudo é **tempo de decisão do LLM**, não execução de ferramenta.

---

## 8. Estado do repositório

- Branch `main`, já **enviado** para `github.com/InacioTi/AI-Driven_PentAgent`.
  Commits desta rodada de validação: `9ec7e36` (P2/P3: FP rotulado, gate de
  cobertura, `usage_source`, tempo) e `1a5c656` (amostra real de FP); o commit
  desta atualização (validação Docker P2.2 + organização do repo) foi enviado logo
  depois.
- `.env.example` foi **saneado** (continha uma chave OpenRouter real em texto
  claro na *working tree*, **nunca commitada**); a chave foi revertida para vazio
  e o operador foi orientado a **rotacioná-la**.
- Documentação atualizada: `README.md`, `CHANGELOG.md`, `eval/README.md`,
  `docs/REVISAO-CLAUDE-FASE15.md`, `docs/ESTRUTURA.md`, `docs/REVISAO-CLAUDE.md`
  (marcado como histórico/superado), `eval/results/*`.
- Duplicados: **nenhum arquivo byte-idêntico** entre os versionados (checado por
  hash); a confusão de rótulos `P2.x` entre fase 14 e fase 15 foi explicitada na
  documentação em vez de removida.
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
   (ex.: XBEN real não executado, taxa de FP medida com amostra n=2 não
   conclusiva, saturação do benchmark, uso em produção, cobertura de testes de
   83%.)
4. Há algo que **impeça** o uso real em pentest autorizado hoje?
