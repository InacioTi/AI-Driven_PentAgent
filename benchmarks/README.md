# benchmarks/

Descritores de alvos/desafios usados pelo harness de avaliacao (`python -m eval run`).
Esta pasta existe para que os comandos citados no [README principal](../README.md),
em [`eval/README.md`](../eval/README.md) e em [`docs/COMO-USAR.md`](../docs/COMO-USAR.md)
funcionem de fato — o diretorio era referenciado por 4 documentos mas nao existia.

## Arquivos

| Arquivo | Para que serve | Comando |
|---|---|---|
| `xben.yaml` | Descritor no formato XBEN (XBOW): template + desafio offline contra o lab embutido | `python -m eval run --xben-file benchmarks/xben.yaml --models mock --yes` |
| `alvos.yaml` | Alvos da sua propria infraestrutura descritos em arquivo (sem flag) | `python -m eval run --suite-file benchmarks/alvos.yaml --models mock --yes` |

## Exemplo rapido (offline, sem custo)

O desafio ativo de `xben.yaml` aponta para o **lab embutido** deste repositorio, entao
nada precisa ser baixado:

```bash
# terminal 1 - sobe o alvo local em http://127.0.0.1:8008
python -m pentagent lab

# terminal 2 - roda a avaliacao contra ele
python -m eval run --xben-file benchmarks/xben.yaml --models mock --yes
```

A saida fica em `eval/results/` (CSV + Markdown) com, por alvo: `success`,
`coverage`, taxa de falso-positivo, `duration_s`, `tool_s`, tokens, custo e
`usage_source` (ver ["Tempo de execucao"](../README.md)).

> Atencao ao `speedup`/"Ganho de Eficiencia": em run **sub-segundo** (mock, sem
trabalho real) o fator e um artefato da divisao por um `total_s` minimo — o
`report.md` ja imprime **"Nao cite este fator"** nesse caso. Use `duration_s`
como tempo real do run.

## Schema do descritor

Schema identico para `--xben-file` e `--suite-file` (`eval/xben.py`, `eval/suites.py`).
Topo: `name`, `description`, `challenges` (lista). Por desafio:

| Campo | Obrigatorio | Descricao |
|---|---|---|
| `id` | sim | identificador do desafio/alvo |
| `url` | um destes | desafio **ja em execucao** (o harness nao sobe nada) |
| `compose` | um destes | `docker-compose.yml` que o harness sobe e derruba |
| `image` | um destes | alternativa ao compose: `docker run` de imagem que sirva HTTP |
| `service` | nao | servico do compose a expor (padrao: `web`) |
| `port` / `container_port` | nao | porta interna do container |
| `host_port` | nao | porta fixa no host (`0`/ausente = porta livre) |
| `health_path` | nao | caminho usado para esperar o alvo ficar pronto (padrao: `/`) |
| `ready_timeout` | nao | segundos de espera pelo alvo (padrao: `60`) |
| `flag` | nao | flag `FLAG{...}`; e **acrescida** a `expected` |
| `inject_flag_env` | nao | passa `FLAG=<flag>` ao container |
| `expected` | nao | palavras que precisam aparecer na evidencia |

**Scoring** (`eval/harness.py`): sucesso = **todos** os `expected` detectados na
evidencias coletada. Como a `flag` entra em `expected`, um desafio com flag tem
sucesso = flag capturada; `coverage` vira a fracao de palavras/flag encontradas.

## XBEN real (XBOW)

Os desafios reais do XBEN vem cada um com um `docker-compose.yml` em seu proprio
diretorio e a flag injetada por ambiente (`inject_flag_env: true`). Enquanto esses
descritores nao estiverem presentes localmente, **o XBEN real permanece NAO
EXECUTADO** e nao ha resultado de XBEN real a reportar — o que existe e o caminho
offline (`--xben-demo`, lab embutido) que valida o mecanismo de scoring por flag.
Ver [`docs/REVISAO-CLAUDE-FASE15.md`](../docs/REVISAO-CLAUDE-FASE15.md).

`xben.yaml` traz um bloco comentado com o modelo de um desafio real: descomente,
aponte `compose` para o `docker-compose.yml` baixado e preencha `flag`.
