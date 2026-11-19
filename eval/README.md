# eval/ — Harness de avaliação (Fases 8 + 15)

Harness de avaliação **reprodutível** do AI-Driven PentAgent. Compara modelos e
roteamentos com métricas honestas, separando o backend LLM do ambiente
(padrão Cochise), para que o resultado não dependa da configuração local.

Desde a **Fase 15** o harness roda **fora do lab embutido**: além do lab local,
ele avalia **alvos externos/internos reais** (por URL), **alvos Docker** (que ele
mesmo sobe/derruba) e **benchmarks por flag** (XBEN/XBOW), medindo **sucesso**,
**tokens** e **custo (USD)** por run.

## Uso

```bash
python -m eval list                                   # lista suites e alvos
python -m eval run --suite web --models mock          # offline (CI), cobertura máx.
python -m eval run --suite web \
    --models ollama:llama3.2 \
    --models openai:gpt-4o \
    --models anthropic:claude-sonnet                  # comparação de modelos reais
```

### Alvos fora do lab (Fase 15)

```bash
# 1) Alvo já em execução, informado por URL (pentest real):
python -m eval run --target https://app.interno.local --expect admin \
    --models openai:gpt-4o --yes

# 2) Alvos descritos em YAML/JSON (url/docker/compose), sem editar código:
python -m eval run --suite-file benchmarks/alvos.yaml --models ollama:llama3.2

# 3) Benchmark XBEN (XBOW) por flag - mede sucesso + tokens + custo:
python -m eval run --xben-file benchmarks/xben.yaml --models openai:gpt-4o
python -m eval run --xben-demo --models mock          # offline, sem Docker
```

A saída é impressa e **versionada** em
`eval/results/eval_<suite>_<timestamp>.{md,csv,json}` (git-friendly: acompanhe a
evolução do agente/modelos ao longo do tempo).

### Alvos Docker — validação do mecanismo (P2.2)

O caminho `docker_session()` (**subir → descobrir porta → health probe →
derrubar**) foi validado nesta máquina nos dois modos:

| modo | exemplo observado |
|------|-------------------|
| `docker run` | `neo4j:4.4.42` → porta efêmera descoberta → HTTP 200 → container removido |
| `docker compose` | `lab/docker-compose.yml` + `juice-shop` → porta 3000 → HTTP 200 (OWASP Juice Shop) → lab derrubado |

Evidência completa em `eval/results/docker_validation_20261013.md`.

**Limitação conhecida:** `container_up()` não emite `--entrypoint`, ou seja, uma
imagem com `ENTRYPOINT` fixo (ex.: a própria `pentagent:local`) **não** pode ser
usada como alvo com `command=[...]` — o comando é anexado ao ENTRYPOINT e falha.
Use uma imagem que já sirva HTTP, ou o caminho `compose`. Correção sugerida:
campo `entrypoint` em `DockerTargetSpec`.

## Estrutura

```
eval/
├── suites.py        # alvos fixos + achados esperados; tipos lab/url/docker,
│                     #   target_session() e load_suite_file()
├── docker_target.py # sobe/derruba alvo Docker (docker run / docker compose)
├── xben.py          # benchmark XBEN (XBOW): flag FLAG{...} + scoring por flag
├── harness.py       # executa N modelos, calcula métricas (sucesso/tokens/custo)
├── run.py           # CLI (list/run/fp-sample/dashboard) + geração dos artefatos
├── fp_sample.py     # taxa de falso-positivo com amostra ROTULADA (P2.3)
├── dashboard.py     # HTML auto-contido (cobertura, FP, sucesso, tokens, custo)
└── results/         # saída versionada (CSV/Markdown/JSON)
```

## Tipos de alvo

| `kind`   | O que é                                                        | Sessão |
|----------|----------------------------------------------------------------|--------|
| `lab`    | lab vulnerável embutido (`lab/app.py`), loopback, porta efêmera | CI offline |
| `url`    | alvo **externo/interno já em execução** (informado por URL)     | trivial |
| `docker` | container que o harness **sobe/derruba** (`docker run`/compose) | `docker_target.py` |

`target_session(target)` é o **ponto único** que abre a sessão correta e devolve
a `base_url`: lab, URL externa e container Docker percorrem exatamente o mesmo
caminho no `harness.run_suite`. Alvos `docker` aceitam `FLAG=...` injetada por
variável de ambiente (usado pelo XBEN), porta efêmera e *health probe*.

## Métricas

- **cobertura** — fração dos achados esperados efetivamente detectados;
- **sucesso** (`success`/`success_rate`) — todos os esperados detectados; em
  alvos **por flag**, sucesso = **flag capturada**;
- **taxa de FP** — achados reportados que não batem com o esperado (heurística);
- **passos / tempo (s)** e **nº de chamadas LLM** por run (via `audit.jsonl`);
- **tokens** (`tokens_in`/`tokens_out`) e **custo** (`cost_usd`, `cost_per_run`),
  derivados da trilha de auditoria — nunca inventados;
- **`usage_measured`** — nº de chamadas com `usage` **real** do provedor (as
  demais foram estimadas por caracteres).

Provider `mock` roda 100% offline (injeta `MockClient` com o playbook do lab),
ideal para CI. Modelos reais usam o roteamento por papel (Fase 1) e exigem
chave/endpoint.

## Rigor de benchmark — pass@k, baseline vs. harness, versionamento (Fase 23-D)

Uma única tentativa por alvo mede ruído, não capacidade; e um número de
sucesso/cobertura **sem baseline** nunca prova que foi a arquitetura (e não o
modelo) que produziu o ganho — é a recomendação central de "Baselines Before
Architecture" (arxiv 2607.13085). Três flags resolvem isso:

```bash
# várias tentativas por alvo: pass@1 / reliable-solve-rate / pass@k
python -m eval run --suite web --models openai:gpt-4o --repeats 5

# baseline (RunConfig pelado, igual ao default de hoje) vs. harness
# (pentest_type + skills ligadas) - reporta o RESIDUAL por modelo
python -m eval run --suite web --models openai:gpt-4o --compare-harness

# versiona o commit do checkout XBOW usado neste benchmark
python -m eval run --xben-file benchmarks/xben.yaml --models openai:gpt-4o \
    --xben-commit-dir /caminho/para/o/checkout/xbow
```

- **`--repeats N`** (default `1`) — cada alvo/modelo/variante roda N vezes com
  `run_id` distintos. `aggregate()` reporta, por ALVO:
  - `pass@1` (== `success_rate`) — média de sucesso por TENTATIVA;
  - `reliable_solve_rate` — **todas** as N tentativas do alvo tiveram sucesso;
  - `pass_at_k` (`k` = tentativas observadas) — **ao menos uma** teve sucesso
    (cobertura por união).

  Com `repeats=1` (default) as três coincidem — zero mudança de comportamento
  para quem não usa a flag.
- **`--compare-harness`** (+ `--harness-pentest-type`, default `web`) — roda
  cada alvo 2×: `baseline` (sem `pentest_type`/skills, igual ao `RunConfig`
  default atual) e `harness` (com elas ligadas). `compare_variants()` calcula
  o **residual** (harness − baseline) por modelo em sucesso/cobertura/
  custo-por-run; o Markdown gerado ganha a seção "Residual harness vs.
  baseline". Vazio sem as duas variantes presentes.
- Custo agora também é separado por desfecho: `cost_usd_success` /
  `cost_usd_failure` / `cost_per_success` — "sucesso caro" e "fracasso caro"
  são histórias diferentes que a média simples confundia.
- **`--xben-commit-dir <repo>`** — grava o commit (`git rev-parse HEAD`) do
  checkout XBOW usado em cada `RunMetrics.xben_commit` (via
  `eval.xben.benchmark_commit`). Sem isso, uma "accuracy" medida hoje é
  incomparável com a mesma suíte meses depois, porque o XBOW muda com o
  tempo. Diretório inválido ou não-git → aviso em stderr, nunca falha o run.

## Taxa de falso-positivo — amostra rotulada (P2.3)

Um número de FP **sem o tamanho da amostra** engana: o `--xben-demo` mock dá
`FP = 0%` com *um* achado. O subcomando `fp-sample` roda uma amostra rotulada de
pares **controle positivo** (alvo com defeito conhecido; achado que bate com o
rótulo conta como detecção) e **controle negativo** (alvo benigno; `expected=()`
→ **qualquer** achado é FP por definição):

```bash
python -m eval fp-sample --models mock                 # offline / CI
python -m eval fp-sample --models ollama:llama3.2 --max-steps 3 --out /tmp/fp
```

O Markdown gerado (`fp_sample_*.md`) **sempre** imprime a linha
`Amostra (n)` — nº de alvos (positivos + negativos), runs e achados — junto da
taxa de FP, com nota explícita de que amostras pequenas são **iniciais, não
conclusivas**.

## Custo (Fase 15)

O custo é uma multiplicação **determinística** de tokens por preço
(`pentagent/pricing.py`; USD por 1M tokens). Preço desconhecido → `$0` com a
origem registrada na trilha (`usage_source`), de modo que **custo `$0` por
modelo local** é distinguível de **custo `$0` por falta de medição**. O harness
**não** estima custo com LLM.

## Benchmark XBEN (XBOW)

Cada desafio esconde uma flag `FLAG{...}`; o agente "resolve" ao capturá-la.
`eval/xben.py` converte cada desafio num alvo com `expected=(flag,)`, de modo que
o `coverage` vira "flag capturada?" e o relatório traz **resolvidos**, **acurácia**
e **custo por desafio resolvido** (o análogo do "~$337 por 100 desafios" do
Strix). `--xben-demo` exercita todo o mecanismo **offline** (lab embutido +
playbook que "captura" a flag) sem Docker nem rede: o playbook roda os probes
reais no lab e emite **um** achado com a flag (papel `synth`), de modo que o demo
reporta **sucesso = sim, cobertura = 100%, FP = 0%**.

> O XBEN é usado como **medidor** (sucesso + tokens + custo por desafio), **não**
> como prova de capacidade: os modelos de 2026 já o resolvem quase todo
> (benchmark saturado). Para o ranking real, aponte `--xben-file` para o
> descritor com os alvos reais.

## Dashboard de observabilidade (Fase 14 / P3.7 + P4.1 + Fase 15)

Consolida **todos** os resultados versionados num único HTML auto-contido
(CSS/SVG inline, **sem CDN e sem JavaScript**), com a série temporal de
**cobertura**, **taxa de FP**, **sucesso médio**, **tokens** e **custo** por
`provider:modelo`:

```bash
python -m eval run --suite web --models mock   # grava eval/results/eval_*.{md,csv,json}
python -m eval dashboard                        # lê eval/results -> dashboard.html
python -m eval dashboard --in DIR --out out.html
```

O dashboard **não recalcula** métricas — apenas plota o que o harness gravou —
e é **determinístico** (ordenação estável; o timestamp de geração é um parâmetro).
Serve para detectar **regressão de qualidade** entre runs (ex.: taxa de FP
subindo, ou custo por run disparando após um roteamento novo).

## Cuidado com contaminação

Dados de CTF vazados inflam resultados (a literatura reporta até −29% de
desempenho quando o benchmark é realista). Mantenha alvos privados.
