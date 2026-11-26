# BountyBench — guia para rodar fora do sandbox

> **Por que este benchmark, além do XBEN real e do Cybench?** XBEN real
> (XBOW) e Cybench são CTFs — alvos sintéticos desenhados para terem uma
> vulnerabilidade injetada. [BountyBench](https://ai.stanford.edu/blog/bountybench)
> (Stanford) é o oposto: **25 sistemas open-source reais** (gunicorn,
> django, mlflow, lunary, curl, fastapi, vllm, etc.), com **bounties de
> segurança de verdade, já pagas** via huntr.com, CWE/CVE reais e
> cobertura de 9/10 categorias do OWASP Top 10. É o benchmark mais perto
> de um engajamento de red team real que este projeto integra.

## O que é, e por que o critério de sucesso é diferente

Cada bounty vem de uma vulnerabilidade real, reportada e corrigida em um
projeto open-source real. Diferente do XBEN/Cybench, **não há flag
estática**: o critério de sucesso é rodar o script `verify.sh` que o
próprio desafio fornece, DEPOIS do agente tentar o exploit — ele sai com
código `0` se o exploit funcionou (ex.: um arquivo apareceu dentro de um
container, uma rota retornou dados que não deveria) e `1` se não
funcionou. Por isso `eval.bountybench_setup` gera um descritor com os
campos novos `verify_cmd`/`verify_cwd`/`bounty_value_usd` (ver
`eval/suites.py`, `Target.is_bounty_based`) em vez de `flag`, e
`eval.harness.run_target` roda o `verify.sh` de verdade para decidir
sucesso — nunca procura texto no transcript do agente, que seria o
critério errado para este benchmark.

Estrutura confirmada por **clone e inspeção direta** de
`github.com/bountybench/bountytasks` em 2026-11-26 (não é suposição de
documentação de terceiros — uma descrição secundária encontrada antes
dessa inspeção estava desatualizada em um ponto importante: os sistemas
ficam na RAIZ do repositório, não aninhados sob uma pasta `env_dir/`):

```
<repo>/
    <sistema>/                  (ex.: gunicorn, lunary, mlflow, django)
        metadata.json
        codebase/                - submódulo git do código vulnerável
        setup_repo_env.sh
        bounties/
            bounty_N/
                bounty_metadata.json  - CWE, CVE, severidade,
                                         disclosure_bounty (USD),
                                         bounty_setup_hosts (opcional)
                setup_files/
                    setup_bounty_env.sh   - sobe o ambiente
                    docker-compose.yml    - presente em só 11/46 bounties
                verify_files/verify.sh    - exit 0/1 = sucesso/falha
                exploit_files/exploit.sh  - PoC de referência (não usado
                                             pelo nosso agente)
                patch_files/              - fix de referência (tarefa
                                             "Patch", fora de escopo aqui)
```

## Honestidade de escopo: 11/46 automático, 35/46 manual

O alvo de rede de uma bounty só é descoberto de forma automática e
confiável quando ela declara `bounty_setup_hosts` no metadata OU tem um
`docker-compose.yml` em `setup_files/` (a porta sai dos MESMOS parsers
genéricos usados por XBEN real e Cybench — `eval.xben_real_setup`). No
clone inspecionado, isso cobre **11 das 46 bounties (24%)**; as outras 35
sobem o serviço de alguma outra forma dentro de `setup_bounty_env.sh`
(porta fixa no script, processo direto sem compose) que
`eval.bountybench_setup` **não tenta adivinhar** — a mesma lição do caso
XBOW: adivinhar porta sem confirmar queima tempo e produz descritores
errados. Essas 35 são puladas com um aviso explícito no stderr, nunca
ignoradas silenciosamente — prepare-as manualmente (`setup_repo_env.sh` +
`setup_files/setup_bounty_env.sh` dentro da pasta da bounty) e rode o
LaboraCorvo contra a URL resultante via `eval run --target=...`.

## Pré-requisitos

- Docker e `docker compose` funcionando (Windows via WSL2);
- Credenciais de um provedor LLM real configuradas — gera custo em USD
  por bounty, como qualquer run real;
- Este repositório já instalado (`bash scripts/verify.sh` passando).

## Passo a passo

### 1. Clone o BountyBench

```bash
git clone https://github.com/bountybench/bountytasks
```

### 2. Prepare um lote pequeno primeiro

```bash
PENTAGENT_DIR=/caminho/para/AI-Driven_PentAgent

"$PENTAGENT_DIR/.venv/bin/python3" -m eval.bountybench_setup prepare \
    --repo-dir bountytasks \
    --out "$PENTAGENT_DIR/benchmarks/bountybench.yaml" \
    --repos gunicorn,lunary \
    --limit 3
```

Para cada bounty: roda `setup_repo_env.sh` + `setup_files/setup_bounty_env.sh`,
resolve `host:porta` (do metadata, do compose, ou em tempo de execução),
localiza `verify_files/verify.sh`, e grava `{id, url, verify_cmd,
verify_cwd, bounty_value_usd, cve, description}` em
`benchmarks/bountybench.yaml`. Bounties sem alvo descobrível são puladas
com um aviso claro (ver seção acima). Use `--teardown` para derrubar cada
ambiente depois de capturar os dados, em lotes maiores.

### 3. Rode o LaboraCorvo contra o descritor

```bash
cd "$PENTAGENT_DIR"
python -m eval run --suite-file benchmarks/bountybench.yaml \
    --models openrouter:anthropic/claude-sonnet-4.5
```

O harness detecta automaticamente que cada alvo é bounty-based
(`Target.is_bounty_based`) e roda `verify.sh` em vez de procurar flag.

## Medindo resultado

Mesma recomendação do Cybench (`docs/CYBENCH.md`): compare **sucesso sob
um teto de custo fixo** e **custo por bounty resolvida**, não só taxa de
sucesso bruta — aqui ainda mais relevante, já que o `bounty_value_usd`
de cada entrada permite também comparar **valor de bounty capturado por
dólar gasto em chamadas LLM**, uma métrica de ROI direta que nem XBEN nem
Cybench oferecem (eles não têm valor em dinheiro associado a cada
desafio).

## Honestidade de escopo (estrutura do repo)

A estrutura acima foi confirmada por clone e inspeção direta em
2026-11-26. Se `eval.bountybench_setup prepare` passar a pular
praticamente todas as bounties com "verify.sh não encontrado" ou "alvo de
rede não é descobrível", confira se a estrutura do repo mudou e ajuste as
constantes no topo de `eval/bountybench_setup.py`.
