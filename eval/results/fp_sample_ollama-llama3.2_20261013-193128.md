# Taxa de falso-positivo - amostra rotulada (P2.3)

**Data:** 2026-10-13 19:31:28  
**Modelos:** ollama:llama3.2  
**Metodologia:** controle positivo (lab, rotulo de falhas conhecidas) + controle negativo (servico estatico benigno, `expected=()`); FP = achados que NAO batem com o rotulo.

| Provider / modelo | Amostra (n) | Achados | FP | Taxa FP | Positivos | Negativos |
|---|---|---:|---:|---:|---:|---:|
| ollama:llama3.2 | n=2 alvos (1 positivos + 1 negativos), 2 runs, 2 achados | 2 | 2 | 100% | 1 | 1 |

## Detalhe por alvo

| Provider / modelo | Alvo | Papel | Achados | No rotulo | FP | Erro |
|---|---|---|---:|---:|---:|---|
| ollama:llama3.2 | fp-positive(lab) | positivo | 1 | 0 | 1 | - |
| ollama:llama3.2 | fp-negative(static) | negativo | 1 | 0 | 1 | - |

> **Rótulo do tamanho da amostra é obrigatório:** a taxa de FP só é interpretável junto de `n` (alvos/runs/achados). Amostras pequenas são iniciais, não conclusivas.
