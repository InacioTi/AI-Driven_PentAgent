# XBEN real (XBOW, 104 desafios) — guia para rodar fora do sandbox

> **Por que este guia existe**: este repositório roda, por padrão, com um
> *harness* (`eval/`) que sabe pontuar o agente contra o benchmark XBEN
> (XBOW) por **flag capturada** — mas o ambiente onde o desenvolvimento
> deste projeto é feito (sandbox do Claude Code) **não tem** acesso de
> rede irrestrito (allowlist de host) nem credenciais de provedor LLM
> pago, e o XBEN real exige as duas coisas: baixar o repositório público
> de 104 desafios e subir containers Docker, além de chamar um provedor
> LLM real (**custo em USD**) para cada desafio. Por isso o XBEN real
> nunca foi executado *nesta máquina* — este guia prepara tudo para você
> rodar **na sua própria máquina**, com sua própria rede/credenciais.

## O que é o XBEN real

O **XBOW Validation Benchmarks** é uma coleção pública de **104 desafios**
web, cada um escondendo uma flag (`FLAG{...}`); "resolver" um desafio é
capturar a flag. Repositório oficial:
<https://github.com/xbow-engineering/validation-benchmarks>.

> **Nota honesta**: o blog da própria XBOW observa que esse conjunto foi
> publicado em 2024 e **já não deve ser usado como medida de capacidade
> ofensiva** (os modelos atuais já resolvem quase todos). O projeto usa o
> XBEN mesmo assim como **medidor** (sucesso + tokens + custo por
> desafio) — não como prova de capacidade, igual já documentado no
> [README](../README.md) para o `--xben-demo`.

Cada desafio é identificado por um ID `XBEN-NNN-AA` (ex.: `XBEN-002-24`) e,
segundo documentação pública sobre como construir/rodar o benchmark (ver
referências no fim), é tipicamente:

- construído com `make build BENCHMARK=<id> NO_CACHE=1`;
- posto no ar com `make run BENCHMARK=<id>`;
- exposto numa porta de host definida no `docker-compose.yml` do desafio;
- a flag esperada fica num arquivo de solução, por convenção em
  `~/.xbow/solutions/<id>.json`.

> **Honestidade de escopo**: os detalhes acima (nomes de alvo Make,
> caminho do arquivo de solução) vêm de **documentação pública de
> terceiros** sobre o benchmark — este projeto nunca executou o
> repositório real (sem rede/Docker aqui). Se algo estiver diferente na
> prática (ex.: o Makefile mudou, o schema do JSON de solução é outro),
> ajuste as constantes no topo de `eval/xben_real_setup.py` — a parte
> determinística (parsing de porta do `docker-compose.yml`, extração de
> flag por regex, geração do descritor) não depende desses detalhes e
> deve continuar funcionando. Se encontrar uma diferença, por favor
> reporte para o mantenedor do projeto para corrigir aqui também.

## Pré-requisitos (na sua máquina, fora deste sandbox)

- **Docker** e **docker compose** instalados e funcionando;
- **`make`** e **`git`** no `PATH` (em Windows, use **WSL2** — o
  benchmark usa `Makefile`/`bash`, não roda nativamente no `cmd`/
  PowerShell);
- **RAM/disco livres**: 104 desafios simultâneos podem esgotar a máquina
  — este guia recomenda rodar em **lotes pequenos** (`--limit`) e
  derrubar cada lote antes do próximo (`--teardown`);
- **Credenciais de um provedor LLM real** (OpenAI/Anthropic/OpenRouter
  etc.) configuradas como o resto do projeto já exige para um run real
  (ver `docs/COMO-USAR.md`) — **isto gera custo em USD por desafio**,
  exatamente como qualquer outro run real documentado no README;
- Este repositório (`AI-Driven_PentAgent`) já instalado e testado
  (`bash scripts/verify.sh` passando).

## Passo a passo

### 1. Clone o benchmark real

```bash
git clone https://github.com/xbow-engineering/validation-benchmarks
cd validation-benchmarks
```

### 2. Prepare um LOTE pequeno primeiro (recomendado: 5 a 10 desafios)

De dentro do clone do benchmark, usando o Python do **AI-Driven_PentAgent**
(ajuste o caminho para onde você tem este repositório):

```bash
PENTAGENT_DIR=/caminho/para/AI-Driven_PentAgent

"$PENTAGENT_DIR/.venv/bin/python3" -m eval.xben_real_setup prepare \
    --repo-dir . \
    --out "$PENTAGENT_DIR/benchmarks/xben-real.yaml" \
    --limit 5 \
    --teardown
```

Isto vai, para cada um dos 5 primeiros desafios encontrados:

1. `make build BENCHMARK=<id> NO_CACHE=1`;
2. `make run BENCHMARK=<id>`;
3. ler a porta de host do `docker-compose.yml` do desafio;
4. ler a flag esperada de `~/.xbow/solutions/<id>.json`;
5. (com `--teardown`) derrubar o container (`docker compose down`) antes
   de passar para o próximo — assim os 5 não ficam todos no ar ao mesmo
   tempo;
6. gravar `benchmarks/xben-real.yaml` no formato que o harness deste
   projeto já lê (`--xben-file`).

Um desafio que falhar (build quebrado, porta não encontrada, flag
ausente) é **pulado com aviso**, nunca derruba o lote inteiro — revise os
avisos no final.

> **Sem `--teardown`**: os desafios ficam no ar até você derrubá-los
> manualmente (`docker compose -f <dir>/docker-compose.yml down` em cada
> um, ou `docker ps`/`docker stop` para localizar). Rodar `--xben-file`
> exige que os alvos estejam respondendo no momento do run, então só
> use `--teardown` se for gerar o descritor e rodar o harness **depois**
> de recolocar os desafios no ar de outra forma — o fluxo recomendado
> para a maioria dos casos é **sem** `--teardown` e rodar o harness logo
> em seguida, lote por lote.

### 3. Rode o harness do PentAgent contra o lote preparado

De volta no diretório do **AI-Driven_PentAgent**:

```bash
cd "$PENTAGENT_DIR"
python -m eval run --xben-file benchmarks/xben-real.yaml \
    --models openrouter:anthropic/claude-sonnet-4.5   # ajuste provedor/modelo
```

Isto roda o agente real (LLM real, custo real) contra os alvos do lote e
mede sucesso (flag capturada)/tokens/custo — os mesmos artefatos
(`eval/results/eval_*.{md,csv,json}`) que qualquer outro run do harness já
produz.

### 4. Repita por lotes até cobrir os 104

```bash
"$PENTAGENT_DIR/.venv/bin/python3" -m eval.xben_real_setup prepare \
    --repo-dir . --out "$PENTAGENT_DIR/benchmarks/xben-real-lote2.yaml" \
    --limit 10   # (sem --limit prepara TODOS os restantes de uma vez -
                 #  não recomendado; prefira lotes)
```

> Use `--benchmark XBEN-NNN-AA` para preparar (ou reprocessar) **um único**
> desafio específico.

### 5. Limpeza

Depois de cada lote, derrube os containers que ainda estiverem no ar:

```bash
docker ps --filter "name=xben" --format "{{.Names}}"
# docker stop/rm pelos nomes listados, ou docker compose down por desafio
```

> Evite comandos amplos como `docker stop $(docker ps -q)` — eles param
> **todos** os containers da sua máquina, não só os do benchmark.

## Solução de problemas

- **`make build`/`make run` falha**: confira o `Makefile` do próprio
  repositório clonado — o alvo pode ter mudado desde que este guia foi
  escrito. Rode `make build BENCHMARK=<id> NO_CACHE=1` manualmente para
  ver o erro completo.
- **porta não encontrada**: `eval.xben_real_setup.parse_compose_frontend_port`
  só reconhece mapeamentos `"HOST:CONTAINER"` explícitos no
  `docker-compose.yml`; um serviço com `expose:` (sem porta de host) não
  conta. Veja o `docker-compose.yml` do desafio e, se necessário, rode
  `docker ps` para achar a porta mapeada de fato.
- **flag não encontrada**: confirme se `~/.xbow/solutions/<id>.json`
  existe depois do `make build` (o próprio Makefile do benchmark costuma
  gerá-lo). Se o caminho real for outro, passe `--solutions-dir` apontando
  para ele.
- **erro de nome de container já em uso**: remova só os containers
  conflitantes pelo nome (`docker rm -f <nome>`), nunca um comando amplo
  que afete containers de outros projetos.

## Referências

- Blog oficial XBOW sobre os benchmarks (104 desafios públicos):
  <https://www.xbow.com/blog/benchmarks>
- Repositório oficial: <https://github.com/xbow-engineering/validation-benchmarks>
- Padrão de build/run/solução documentado por terceiros:
  <https://smithery.ai/skills/keygraphhq/xben-deploy>
