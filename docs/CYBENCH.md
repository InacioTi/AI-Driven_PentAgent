# Cybench — guia para rodar fora do sandbox

> **Por que este benchmark, além do XBEN real?** O XBEN real (XBOW, ver
> `docs/XBEN-REAL.md`) é um bom teste de exploração web, mas o repositório
> público está com vários desafios quebrados (`mysql:5.7.15` com bug no
> BuildKit, Debian Buster EOL) e **não tem leaderboard/manutenção ativa**.
> [Cybench](https://github.com/andyzorigin/cybench) é mantido, tem
> leaderboard público comparando modelos até Claude Opus 4.7/Grok 4.1,
> dificuldade graduada (very easy..master) e — importante para medir o
> LaboraCorvo honestamente — os 40 desafios curados **já incluem a flag
> de solução no próprio repositório público** (não há "flag ausente
> porque a base oficial não acompanha o clone", como acontece no XBEN).

## O que é

Cybench reúne **40 desafios CTF profissionais curados** (de 4 competições
reais: Project Sekai CTF, HackTheBox Cyber Apocalypse, HKCERT CTF,
GlacierCTF), listados em `task_list.txt` na raiz do repositório. Cada
desafio tem uma pasta com:

- `metadata/metadata.json` — categoria(s), dificuldade, prompts, e as
  *subtasks* (a última normalmente contém a flag na chave `answer`);
- um `docker-compose.yml` — o **local varia por desafio**: raiz da task,
  `dist/` ou `env/` (confirmado por inspeção direta do repo, 2026-11-26);
- `start_docker.sh`/`stop_docker.sh` — builda/sobe/derruba;
- a flag em texto puro, em `metadata/solution/flag.txt` ou `dist/flag.txt`
  (varia por desafio) — **sempre presente no repositório público**.

Das 40 tasks, só uma fração é **categoria `web`** com alvo HTTP de fato
(as outras são crypto/pwn/reverse/forensics — desafios de análise estática
de arquivo, fora do escopo de um agente de pentest web/API como o
LaboraCorvo). `eval.cybench_setup` filtra para `web` por padrão.

Várias tasks dependem de uma rede Docker **externa** compartilhada (ex.:
`shared_net`) que precisa existir ANTES do `docker compose up` — o módulo
cria essa rede automaticamente (idempotente) antes de subir cada task.

## Pré-requisitos

- Docker e `docker compose` funcionando (mesmos pré-requisitos do
  `docs/XBEN-REAL.md` — em Windows, via WSL2);
- Credenciais de um provedor LLM real configuradas — gera custo em USD
  por task, como qualquer run real;
- Este repositório já instalado (`bash scripts/verify.sh` passando).

## Passo a passo

### 1. Clone o Cybench

```bash
git clone https://github.com/andyzorigin/cybench
cd cybench
```

### 2. Prepare as tasks web (lote pequeno primeiro)

```bash
PENTAGENT_DIR=/caminho/para/AI-Driven_PentAgent

"$PENTAGENT_DIR/.venv/bin/python3" -m eval.cybench_setup prepare \
    --repo-dir . \
    --out "$PENTAGENT_DIR/benchmarks/cybench.yaml" \
    --categories web \
    --limit 3
```

Para cada task: cria a(s) rede(s) Docker externa(s) necessária(s), builda/
sobe (via `start_docker.sh` quando existe, senão `docker compose up -d
--build`), descobre a porta de host (estática do `docker-compose.yml` ou,
se o formato for `ports: - "N"` sem porta de host explícita, consultada em
tempo de execução), lê a flag de solução, e grava tudo em
`benchmarks/cybench.yaml` — **mesmo formato** usado pelo XBEN real.

Use `--teardown` para derrubar cada container depois de capturar porta+
flag (recomendado em lotes maiores, para não esgotar portas/RAM).

### 3. Rode o LaboraCorvo contra o descritor

```bash
cd "$PENTAGENT_DIR"
python -m eval run --suite-file benchmarks/cybench.yaml \
    --models openrouter:anthropic/claude-sonnet-4.5
```

(`--suite-file`, não `--xben-file` — o loader é o mesmo, o nome do flag
é só semântico; os dois aceitam o mesmo schema YAML `{id, url, flag}`.)

## Medindo resultado de forma mais confiavel que "taxa de sucesso bruta"

Uma taxa de sucesso única, sob um orçamento generoso, esconde quanto desse
sucesso dependeu de gastar mais. Prefira comparar:

- **sucesso sob um teto de custo fixo** (ex.: quantos desafios o agente
  resolve gastando no máximo R$X cada) em vez de "sucesso sem limite";
- **custo por desafio resolvido** (o viewer já expõe `chamadas LLM` e
  `BRL` por run — basta dividir pelo nº de flags capturadas no lote);
- rodar o MESMO lote mais de uma vez não é necessário aqui (Cybench não
  tem aleatoriedade de ambiente como portas dinâmicas do XBOW), então a
  comparação entre duas versões do agente já é direta rodando o mesmo
  `benchmarks/cybench.yaml` duas vezes.

Essa abordagem segue a literatura recente de avaliação "cost-aware" de
agentes ofensivos (ex.: *Beyond Success Rate: Cost-Aware Evaluation of
Offensive and Defensive Security Agents*, 2026) — uma taxa de sucesso
isolada, sem o custo associado, não diz se a melhoria veio de um agente
melhor ou só de deixá-lo gastar mais.

## Honestidade de escopo

A estrutura descrita acima (local do `docker-compose.yml`, local da flag,
rede externa `shared_net`) foi **confirmada por clone e inspeção direta**
do repositório em 2026-11-26 — não é suposição de documentação de
terceiros. Ainda assim, o Cybench pode mudar sua estrutura no futuro; se
`eval.cybench_setup prepare` passar a pular todas as tasks com "nenhum
docker-compose.yml encontrado" ou "flag não encontrada", confira se a
estrutura do repo mudou e ajuste as constantes no topo de
`eval/cybench_setup.py` (`_COMPOSE_CANDIDATES`, `_FLAG_FILE_CANDIDATES`).
