# Avaliacao - suite `xben-template`

**Data:** 2026-10-14 11:34:42  
**Modelos:** mock  
**Alvos:** LAB-SMOKE-01

## Resumo por modelo

| Provider / modelo | Runs | Sucesso | Cobertura | FP | Tokens (in/out) | Custo | Custo/run | Chamadas | Tempo (s) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| mock:llama3.2 | 1 | 1/1 (100%) | 100% | 0% | 0/0 | $0 | $0 | 10 | 0.26 |

## Detalhe por run

| Provider / modelo | Alvo | Run ID | Passos | Achados | Detectados | Sucesso | Tokens (in/out) | Custo | LLM | Erro |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| mock:llama3.2 | LAB-SMOKE-01 | `eval-mock-llama3.2-lab-smoke-01` | 4 | 4 | 4/4 | sim | 0/0 | $0 | 10 | - |

> Cobertura = achados esperados detectados / esperados. Sucesso = todos os esperados detectados (alvo por flag = flag capturada). Custo = tokens x tabela de precos (`pentagent/pricing.py`); `$0` pode ser modelo local OU preco desconhecido (`usage_source` fica na trilha de auditoria).
