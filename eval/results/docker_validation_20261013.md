# Validação de alvos Docker e alvo real (P2.2) — 2026-10-13

Executado nesta máquina (Windows, Git Bash), Docker Desktop **29.2.1** + Compose **v5.0.2**.
Objetivo: provar o mecanismo `eval/docker_target.py` (`docker_session`) de ponta a
ponta — **subir alvo → descobrir porta publicada → health probe → derrubar** — e
rodar o agente contra um alvo web **realmente vulnerável** local.

Status: **mecanismo validado** (container e compose). Os *desafios XBEN reais*
(`--xben-file` com 1–2 desafios) continuam **bloqueados: não existe descritor
XBEN neste repositório**.

---

## 1. Caminho `docker run` (container solto) — VALIDADO

Spec usada:

```python
DockerTargetSpec(
    name="p2-2-validate-http",
    image="neo4j:4.4.42",          # imagem local que publica HTTP em 7474
    env={"NEO4J_AUTH": "none"},
    container_port=7474,
    health_path="/",
    ready_timeout=120.0,
    probe_interval=2.0,
)
```

Saída observada (`docker_session`):

```
docker_available: True
base_url: http://127.0.0.1:42866/
http_status: 200
server_header: None
container derrubado (finally executado)
```

Prova: container subiu, a porta efêmera publicada (**42866**) foi descoberta por
`docker port`, o `wait_ready`/_http_probe retornou pronto e o container foi
removido no `finally`.

## 2. Caminho `docker compose` (lab do repositório) — VALIDADO

```python
DockerTargetSpec(
    name="p22-compose-juiceshop",
    compose_file="lab/docker-compose.yml",
    service="juice-shop",
    container_port=3000,
    health_path="/",
    ready_timeout=120.0,
    probe_interval=2.0,
)
```

Saída observada:

```
docker_available: True
base_url: http://127.0.0.1:3000/
http_status: 200
title_present: True          # HTML = OWASP Juice Shop
lab derrubado (finally executado)
```

Prova: `docker compose up -d juice-shop` → porta publicada 3000 descoberta por
`docker compose port` → health probe OK (HTTP 200, título "OWASP Juice Shop") →
`docker compose down -v --remove-orphans` no `finally` (nenhum container residual
em `docker ps -a`).

## 3. Alvo real: OWASP Juice Shop + agente (run real)

`bkimminich/juice-shop:latest` foi baixado (531 MB) e subido via
`lab/docker-compose.yml`. É um alvo web **realmente vulnerável** (não sintético),
adequado para medir comportamento do agente fora do `--xben-demo`.

Comando (provedor **local real**, sem nuvem):

```bash
docker compose -f lab/docker-compose.yml up -d juice-shop
python -m pentagent run --target http://127.0.0.1:3000 \
    --provider ollama --model llama3.2 --mode auto --yes \
    --max-steps 6 --run-id p22_juiceshop_p6
```

Resultado observado (`runs/p22_juiceshop_p6/`, 2026-10-13):

| métrica | valor |
|---|---|
| duração total (relatório) | **00:10:37** (~637 s) |
| passos executados | 5 |
| chamadas LLM | 12 (`usage_source: provider` em **12/12**) |
| tokens | 28107 entrada / 664 saída |
| custo | US$ 0.0000 (modelo local; origem medida, não "não medida") |
| achados | 1 (`Info` — "Vulnerabilidade de Reconhecimento de Serviços") |
| `stop_reason` | supervisor declarou conclusão |

Observações honestas deste run:

1. **Qualidade do modelo local (3B):** em 4 dos 5 passos o modelo propôs como
   `command` a própria URL crua (`http://127.0.0.1:3000`), que o shell do Windows
   não executa ("`'http:'` não é reconhecido como comando"). Só o caminho
   **tipado** (`http_probe`) funcionou — evidência de que o provider local é
   utilizável para *medir o mecanismo*, mas fraco para conduzir o loop sozinho.
2. **Achado único e pobre:** o agente classificou o reconhecimento como achado
   `Info`, sem explorar o alvo — coerente com o item P3.3 ("capacidade validada"
   ≠ "capacidade real comprovada"). Não é evidência de descoberta real de
   vulnerabilidade no Juice Shop.
3. **Relatório final confirma P3.1 e o tempo:** traz `Tempo total do run:
   00:10:37`, a tabela de `usage_source` ("medido no provedor, usage real
   devolvido pela API") e o custo com origem explícita.

## 4. Limitação encontrada no harness (P2.2)

`container_up()` (linhas ~144–156 de `eval/docker_target.py`) monta
`docker run -d --name <nome> [-p ...] <image> <command>` e **não** oferece
`--entrypoint`. Consequência observada: tentar usar `pentagent:local` como alvo
com `command=["python","-m","http.server","8000"]` **falhou**, porque a imagem
tem `ENTRYPOINT pentagent` e o comando foi interpretado como subcomando da CLI:

```
usage: pentagent [-h] {run,report,lab,demo,types,scope,mcp,engagement,detect} ...
pentagent: error: argument cmd: invalid choice: 'python'
```

ou seja, o container subia e morria, e o health probe expirava:
`DockerError: alvo 'p2-2-validate-http' nao ficou pronto em 40s`.

**Encaminhamento sugerido (não implementado nesta fase):** adicionar
`entrypoint: str = ""` a `DockerTargetSpec` e emitir
`["--entrypoint", spec.entrypoint]` em `container_up()`. Workaround atual: usar
imagens cujo ENTRYPOINT já sirva HTTP (foi o que a validação da seção 1 fez) ou
o caminho `compose`.

## 5. Reprodução

```bash
# alvo real vulnerável local
docker compose -f lab/docker-compose.yml up -d juice-shop
# validação programática do caminho docker/compose: ver seções 1 e 2
```
