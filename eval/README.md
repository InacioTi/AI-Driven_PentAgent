# eval/ — Harness de avaliação (Fase 8 — ✅ CONCLUÍDA)

Harness de avaliação **reprodutível** do AI-Driven PentAgent. Compara modelos e
roteamentos com métricas honestas, separando o backend LLM do ambiente
(padrão Cochise), para que o resultado não dependa da configuração local.

## Uso

```bash
python -m eval list                                  # lista suites e alvos
python -m eval run --suite web --models mock         # offline (CI), cobertura máx.
python -m eval run --suite web \
    --models ollama:llama3.2 \
    --models openai:gpt-4o \
    --models anthropic:claude-sonnet                 # comparação de modelos reais
```

A saída é impressa e **versionada** em
`eval/results/eval_<suite>_<timestamp>.{md,csv,json}` (git-friendly: acompanhe a
evolução do agente/modelos ao longo do tempo).

## Estrutura

```
eval/
├── suites.py     # alvos fixos + achados esperados (suite 'web' = lab embutido)
├── harness.py    # executa N modelos, calcula métricas, agrega
├── run.py        # CLI (list/run) + geração dos artefatos
└── results/      # saída versionada (CSV/Markdown/JSON)
```

## Métricas

- **cobertura** — fração dos achados esperados efetivamente detectados;
- **taxa de FP** — achados reportados que não batem com o esperado (heurística);
- **passos / tempo (s)** e **nº de chamadas LLM** por run (via `audit.jsonl`).

Provider `mock` roda 100% offline (injeta `MockClient` com o playbook do lab),
ideal para CI. Modelos reais usam o roteamento por papel (Fase 1) e exigem
chave/endpoint.

## Referências externas (comparação)

- XBOW benchmark (104 desafios web);
- PentestGPT benchmark (13 máquinas HTB/VulnHub);
- GOAD (Active Directory, 5 hosts).

## Dashboard de observabilidade (Fase 14 / P3.7 + P4.1)

Consolida **todos** os resultados versionados num único HTML auto-contido
(CSS/SVG inline, **sem CDN e sem JavaScript**), com a série temporal de
**cobertura** e de **taxa de FP** por `provider:modelo`:

```bash
python -m eval run --suite web --models mock   # grava eval/results/eval_*.{md,csv,json}
python -m eval dashboard                        # lê eval/results -> dashboard.html
python -m eval dashboard --in DIR --out out.html
```

O dashboard **não recalcula** métricas — apenas plota o que o harness gravou —
e é **determinístico** (ordenação estável; o timestamp de geração é um parâmetro).
Serve para detectar **regressão de qualidade** entre runs (ex.: taxa de FP
subindo após um roteamento novo).

## Cuidado com contaminação

Dados de CTF vazados inflam resultados (a literatura reporta até −29% de
desempenho quando o benchmark é realista). Mantenha alvos privados.
