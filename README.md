# AI-Driven PentAgent

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Testes](https://img.shields.io/badge/testes-916%20passando-brightgreen)
![Cobertura](https://img.shields.io/badge/cobertura-83%25%20(branch)-yellowgreen)
![Lint](https://img.shields.io/badge/lint-ruff-261230)
![Docker](https://img.shields.io/badge/docker-pronto-2496ED)
![Licença](https://img.shields.io/badge/licen%C3%A7a-MIT-green)

**Agente de pentest orientado por IA com controle determinístico, guardrails, escopo obrigatório, aprovação humana (HITL) e trilha de auditoria.**

Projeto de estudo inspirado no curso [*AI-Driven Pentest* (AulasHack / Iran Macedo, CC BY 4.0)](https://github.com/ifmacedo/AI-Driven_Pentest) — o curso define a filosofia e a metodologia; este repositório **implementa o código** que operacionaliza essa filosofia. Licença do código: MIT (ver `LICENSE`).

> ⚠️ **Uso restrito a laboratório e alvos autorizados.** Execute apenas contra o lab local embutido ou contra sistemas para os quais você tenha **autorização explícita e documentada**. O projeto foi desenhado para *impedir* que a IA saia do escopo — use-o dentro da lei e do contrato do teste.

---

## Em 30 segundos

Você escreve o **escopo** (quais alvos são permitidos) e dá o comando `pentagent run`.
A partir daí:

1. Uma IA (via Ollama local, OpenAI, Anthropic, Groq ou OpenRouter) **propõe** o próximo
   passo do pentest (reconhecimento, enumeração, teste, exploração, verificação).
2. Um controlador **determinístico em Python** — não a IA — decide se o comando roda:
   compara contra o escopo, classifica o risco (`SAFE`/`CAUTION`/`BLOCKED`) e, se for
   `CAUTION`, **pede sua aprovação** antes de executar.
3. Tudo é registrado em `runs/<run_id>/audit.jsonl`: cada decisão, chamada de IA, comando
   e achado — com credenciais sempre redigidas.
4. No final, um **relatório** (`report.md`/`.sarif`/DefectDojo/Faraday) é gerado a partir
   dos dados de auditoria, não da narrativa livre da IA — e só vale como laudo depois de
   **assinado por um humano** (`pentagent report --approver "seu nome"`).

A regra que organiza tudo isso: **a IA nunca é a autoridade** — ela só propõe JSON; quem
decide e executa é código determinístico que você pode ler e auditar.

Primeira vez? Vá direto para **[docs/COMO-USAR.md](docs/COMO-USAR.md)** (passo a passo) ou
para a seção [Uso rápido](#uso-rápido) abaixo.

## Sumário

- [Em 30 segundos](#em-30-segundos)
- [Documentação](#documentação)
- [Por que "humano no loop"?](#por-que-humano-no-loop)
- [Arquitetura](#arquitetura)
- [Estrutura do projeto](#estrutura-do-projeto)
- [Instalação](#instalação)
- [Uso rápido](#uso-rápido)
- [Guardrails em detalhe](#guardrails-em-detalhe)
- [Robustez do loop (stall guard)](#robustez-do-loop-stall-guard)
- [Ferramentas disponíveis para o Executor](#ferramentas-disponíveis-para-o-executor)
- [Prompts customizáveis](#prompts-customizáveis)
- [Testes, lint e CI](#testes-lint-e-ci)
- [Capacidade validada × capacidade real comprovada](#capacidade-validada--capacidade-real-comprovada)
- [Prontidão para uso em pentest autorizado real](#prontidão-para-uso-em-pentest-autorizado-real)
- [Roadmap](#roadmap)
- [Referências](#referências)
- [Aviso legal](#aviso-legal)

---

## Documentação

| Documento | Conteúdo |
|---|---|
| [docs/COMO-USAR.md](docs/COMO-USAR.md) | **guia passo a passo de uso** (lab, run, relatório, MCP, eval) |
| [docs/COMO-FUNCIONA.md](docs/COMO-FUNCIONA.md) | arquitetura, loop passo a passo, guardrails e **melhorias planejadas** |
| [docs/DEPLOY.md](docs/DEPLOY.md) | **passo a passo de deploy** em VPS, Windows, macOS e Docker |
| [docs/ROADMAP.md](docs/ROADMAP.md) | plano de evolução por fases (com critérios de aceite) |
| [docs/FERRAMENTAS-MERCADO.md](docs/FERRAMENTAS-MERCADO.md) | ferramentas de mercado (dirsearch/feroxbuster) e **wordlists externas** (Fase 13) |
| [docs/POSICIONAMENTO.md](docs/POSICIONAMENTO.md) | **posicionamento** do projeto vs. XBOW, PentestGPT e CAI (Fase 14) |
| [docs/PLANO-P2.md](docs/PLANO-P2.md) | **plano P2** (MCP genérico, viewer local, escopo de CI/CD) e critérios de aceite (Fase 14) |
| [docs/PLANO-P5.md](docs/PLANO-P5.md) | **plano P5** (modo Reteste: reexecutar achados de um laudo anterior) e critérios de aceite |
| [docs/SKILLS.md](docs/SKILLS.md) | **skills externas** (Claude-Red): importar/atualizar/desabilitar/auditar, seletor e compatibilidade |
| [docs/ESTRUTURA.md](docs/ESTRUTURA.md) | mapa de arquivos e "onde mexer para cada objetivo" |
| [config/roles.example.yaml](config/roles.example.yaml) | roteamento de modelo por papel (Fase 1) |
| [config/scope.example.yaml](config/scope.example.yaml) | escopo estruturado: alvos autorizados/negados (Fase 10) |
| [config/pentest-types/](config/pentest-types/) | tipos de pentest e checklists customizados (Fase 10) |
| [docs/MODELOS.md](docs/MODELOS.md) | **provedores e modelos** suportados, roteamento por papel e custo |
| [eval/README.md](eval/README.md) | **harness de avaliação**: alvos externos/Docker, benchmark XBEN e medição de tokens/custo (Fase 15) |
| [docs/REVISAO-CLAUDE.md](docs/REVISAO-CLAUDE.md) | **prompt pronto** para pedir revisão/crítica do projeto a outra IA |
| [CONTRIBUTING.md](CONTRIBUTING.md) | como contribuir: ambiente, testes, lint, Docker e PR |
| [SECURITY.md](SECURITY.md) | uso autorizado, gestão de segredos e reporte de falhas |
| [CHANGELOG.md](CHANGELOG.md) | histórico de mudanças por versão |

---

## Por que "humano no loop"?

A filosofia do curso é que **a IA nunca é a autoridade**. Aqui isso vira arquitetura:

1. **Escopo (allowlist)** — só o operador humano define alvos. Comandos que mencionem qualquer host fora da lista são **bloqueados** antes de executar.
2. **Guard de risco** — todo comando gerado pela IA é classificado como `SAFE` (auto), `CAUTION` (exige aprovação humana) ou `BLOCKED` (negado). A IA propõe; o guard decide.
3. **Kill switch** — crie o arquivo `runs/<run_id>/kill.flag` a qualquer momento e o loop para no próximo passo.
4. **Auditoria** — cada decisão, chamada de LLM, comando, veredito e achado vai para `runs/<run_id>/audit.jsonl` + `transcript.log`.
5. **Relatório assinado por humano** — a IA gera o rascunho; a assinatura é do(a) pentester (aula 36 do curso).
6. **Tipo de pentest + checklist modelo (Fase 10)** — `web`/`api`/`mobile`/`ai`/`infra`
   seguem um checklist de padrão público (OWASP/MITRE/PTES), com **escopo estruturado**
   (allowlist + denylist) e **gates de validação humana** (`--hitl-steps off|phase|item`).
7. **Memória de engajamento + detecção (Fase 11)** — achados/hosts/credenciais
   persistidos por engajamento (`engagement`, SQLite, credenciais só como hash),
   **pegada** (`quiet`/`moderate`/`loud`) visível nos gates e no relatório, e
   **engenharia de detecção** (`detect`: Sigma/SPL/KQL por achado).
8. **Tipos customizados + binários (Fase 12)** — crie **tipos novos** de pentest
   (`types new`, ex.: `binary` para um binário/artefato) e **insira/edite/remova
   itens de checklist** (`types add-item`/`rm-item`); análise de binário
   (`bin_info`/`bin_strings`/`bin_symbols`/`bin_disasm`/`bin_harden`/`bin_hash`)
   com validação de artefato local e sem falso positivo de escopo.

## Arquitetura

```
                 ESCOPO (allowlist do operador)
                          |
   +----------------------v----------------------+
   |            ORCHESTRADOR (determinístico)     |
   |   valida JSON, escopo, risco, repetições,    |
   |   stop conditions e kill switch a cada passo |
   +----+------------------+------------------+--+
        |                  |                  |
   SUPERVISOR (LLM)   EXECUTOR (LLM)     SINTETIZADOR (LLM)
   próxima tarefa     1 comando +        achados com
   (fase/objetivo)    ferramenta         evidência
        |                  |                  |
        +--------> GUARD <-+                  |
                 SAFE / CAUTION / BLOCKED     |
                 HITL (aprovação humana)      |
                     |                        |
                 TOOLS (nativas + shell)      |
                     |                        |
                 AUDIT (JSONL) <--------------+
                     |
              STATE (JSON) -----> REPORT (Markdown)
```

- **Controller determinístico** (inspirado em PentestGPT V2 / CAI): o LLM escolhe, o código valida e executa. O plano **nunca** vem só do modelo.
- **Fases metodológicas** (PTES simplificado): `recon → enumerate → test → exploit → verify`.
- **Memória persistente**: `state.json` com histórico resumido (digests) — cada chamada LLM é sem estado; a memória vive no controller.

## Estrutura do projeto

```
AI-Driven_PentAgent/
├── pentagent/
│   ├── cli.py            CLI: run | report | lab | demo | viewer | ci |
│   │                     retest | skills | mcp-servers | types | ...
│   ├── orchestrator.py   controller determinístico (loop principal)
│   ├── supervisor.py     papel SUPERVISOR + parser de decisão
│   ├── executor.py       papel EXECUTOR/SINTETIZADOR + parsers
│   ├── llm.py            provedores (OpenAI/OpenRouter/Groq/Ollama/LM Studio/
│   │                     Anthropic) + MockClient para testes/demo
│   ├── memory.py         RunState, Finding, projeção de contexto
│   ├── safety/
│   │   ├── scope.py      allowlist de alvos (IP, CIDR, domínio, URL)
│   │   ├── guard.py      SAFE/CAUTION/BLOCKED + HITL + kill switch
│   │   └── audit.py      trilha JSONL + transcript
│   ├── tools/
│   │   ├── base.py       catálogo + despacho (nativas vs shell)
│   │   └── http.py       http_probe e dirfuzz (httpx, somente GET)
│   ├── skills/           skills externas vendorizadas (Claude-Red v0.3.0):
│   │   │                 registry (hash/pin), seletor, compat, contexto
│   │   └── vendor/       conteúdo pinado + manifest.json (proveniência)
│   └── reporting/report.py  relatório Markdown com trilha de auditoria
├── lab/app.py            app vulnerável embutido (stdlib puro, sem Docker)
├── lab/docker-compose.yml  opção Juice Shop (Docker)
├── prompts/              prompts customizáveis (supervisor/executor/synth)
├── benchmarks/           descritores de alvo/desafio do harness (XBEN + alvos)
├── tests/                guardrails (unitário) + E2E com mock
├── runs/                 artefatos de cada run (audit, state, transcript, report)
├── requirements.txt      httpx, rich, pytest
└── .env.example          modelo de credenciais
```

## Instalação

Requisitos: **Python 3.10+** (testado no 3.13, Windows/Linux/macOS).
Passo a passo completo (VPS, Windows, macOS, Docker) em **[docs/DEPLOY.md](docs/DEPLOY.md)**.
Atalho em Linux/macOS: `bash scripts/install.sh`.

```bash
cd AI-Driven_PentAgent
python -m pip install -r requirements.txt
```

Opcional — modelo local com [Ollama](https://ollama.com):

```bash
ollama pull llama3.2     # ou outro modelo compatível (qwen2.5, mistral...)
ollama serve             # já sobe em http://localhost:11434
```

> 💡 Modelos pequenos (llama3.2 3B) servem para *smoke test* do pipeline. Para decisões de qualidade, use um modelo maior (GPT-4o, Claude, DeepSeek, Qwen-72B etc. via `--provider openrouter|openai|anthropic`).

## Uso rápido

### 1) Demo determinística (sem chave, sem rede externa)

Sobe o lab e roda o pipeline completo com um provedor **mock** roteirizado:

```bash
python -m pentagent demo
```

Saída: `runs/demo-mock/report.md` + `runs/demo-mock/audit.jsonl`.

### 2) Lab vulnerável local

```bash
python -m pentagent lab          # http://127.0.0.1:8008 (Ctrl+C encerra)
```

Vulnerabilidades incluídas (por design, apenas localhost):

| Endpoint | Falha | Severidade |
|---|---|---|
| `/` | comentário HTML com versão interna | Info |
| `/robots.txt` | revela `/admin` e `/backup.zip` | Low |
| `/admin` | credenciais-padrao (`admin`/`admin`) | High |
| `/search?q=` | SQL injection error-based/UNION (SQLite) | Critical |
| `/download?file=` | path traversal | High |
| `/backup.zip` | backup exposto com users.csv | High |
| `/debug` | endpoint de debug público | Medium |
| `/ping?host=` | injeção de comando **simulada** (não executa no host) | — |

Alternativa com Docker: `cd lab && docker compose up` (Juice Shop na porta 3000).

### 3) Run real com modelo

```bash
# Ollama local, interativo (comandos intrusivos pedem sua aprovação)
python -m pentagent run --target http://127.0.0.1:8008 --provider ollama --model llama3.2

# Modo auto (SAFE roda sozinho; CAUTION continua pedindo aprovação)
python -m pentagent run --target http://127.0.0.1:8008 --mode auto

# Plano seco (nada executa; útil para revisar a estratégia da IA)
python -m pentagent run --target http://127.0.0.1:8008 --mode dry

# Via OpenRouter
python -m pentagent run --target http://127.0.0.1:8008 \
  --provider openrouter --model deepseek/deepseek-chat --api-key sk-or-...

# Pentester apressado (auto-aprova CAUTION -- use com critério!)
python -m pentagent run --target http://127.0.0.1:8008 --mode auto --yes
```

Flags principais de `run`:

| Flag | Descrição |
|---|---|
| `--target` | alvo autorizado (repetível). O host é adicionado ao escopo automaticamente |
| `--scope` | allowlist extra (IP, CIDR, domínio) separada por vírgula |
| `--mode` | `interactive` (HITL), `auto` (SAFE automático) ou `dry` (plano) |
| `--max-steps` | limite de passos (default 25) |
| `--yes` | auto-aprova CAUTION (equivale a `auto` + `--yes`) |
| `--focus-phase` | restringe a fase (recon/enumerate/test/exploit/verify) |
| `--timeout` | timeout por comando em segundos (default 90) |

Para medir o tempo de ponta a ponta do run, veja a seção **“[4] Relatório”**
abaixo: a duração fica registrada no `report.md`, no viewer (`--json`) e na CSV
do harness (`duration_s`).

### 4) Relatório

```bash
python -m pentagent report --run-dir runs/demo-mock
```

Gera `report.md` com resumo executivo, achados com evidência, cobertura por fase, resumo da execução, **ganho de eficiência (tempo)** e trilha de auditoria.

**Quanto tempo o run levou** — medido de forma determinística a partir do
`audit.jsonl`, sem estimativa por LLM (`pentagent/reporting/timing.py`):

- no `report.md`, a seção **“Ganho de Eficiência (tempo de execução técnica)”**
traz *tempo total do run*, *tempo de execução de ferramenta* e *tempo de
decisão/validação* (LLM + HITL + overhead), além do comparativo com a tabela
manual do operador (`config/manual_baseline.yaml`);
- o **viewer** expõe os mesmos números (`python -m pentagent viewer --run-id <id> --json`, campo `timing`);
- o **harness de avaliação** grava `duration_s` por run e a média por modelo na
CSV (`eval/results/*.csv`), permitindo comparar provedores;
- runs **reutilizados** (o id do demo é fixo, `demo-mock`) delimitam a janela
pelo último ciclo de vida `run criado`/`run finalizado`, então execuções
anteriores no mesmo diretório não inflam o tempo.

### 5) Viewer local, escopo de CI, reteste e MCP (Fase 14)

Quatro subcomandos novos que apenas orquestram módulos já testados, sem lógica
de segurança própria. Todos **fail-closed**: sem `--execute` nada roda.

```bash
# P2.3 - viewer web read-only dos runs (bind só em loopback)
python -m pentagent viewer --list
python -m pentagent viewer --run-id demo-mock --json
python -m pentagent viewer --serve --port 8787   # http://127.0.0.1:8787

# P2.4 - deriva o escopo apenas dos alvos afetados pelo diff (gate de CI)
python -m pentagent ci --changed-files changed.txt --routes routes.yaml \
  --scope app.local --max-risk safe --run-dir runs/ci

# P5 - reexecuta os achados de um laudo anterior (persiste/corrigido/inconclusivo)
python -m pentagent retest --prior runs/antigo/report.md --scope alvo.local   # plano
python -m pentagent retest --prior runs/antigo/report.md --scope alvo.local --execute
# código de saída 1 quando algum achado PERSISTE (use como gate de pipeline)

# P2.1 - lista os servidores MCP configurados, sem abrir conexão
python -m pentagent mcp-servers list --config config/mcp_servers.yaml --json
```

Detalhes de cada item e critérios de aceite em `docs/PLANO-P2.md` e
`docs/PLANO-P5.md`.

## Guardrails em detalhe

**Escopo** (`safety/scope.py`): extrai URLs, IPs e domínios de cada comando proposto pela IA e exige que *todos* estejam na allowlist. `127.0.0.1`, `localhost` e `::1` são sempre permitidos (infraestrutura da própria máquina). Ex.: com escopo `127.0.0.1`, o comando `curl http://example.com` é **bloqueado** com motivo `alvo fora do escopo`.

**Guard de risco** (`safety/guard.py`):

| Veredito | Exemplos | Política default |
|---|---|---|
| `SAFE` | `http_probe`, `dirfuzz`, `dirsearch`, `feroxbuster`, `nmap -Pn -sT` | executa automaticamente |
| `CAUTION` | `sqlmap`, `hydra`, `nmap -sS`, `powershell`, `nikto` | pede aprovação humana |
| `BLOCKED` | `rm -rf`, `del /s`, persistência (schtasks/reg Run), DoS, limpar logs, alvo fora do escopo | nunca executa |

Padrões extras podem ser adicionados: `Guard(scope, extra_block=[...], extra_caution=[...])`.

**Kill switch**: `touch runs/<run_id>/kill.flag` (ou `New-Item` no PowerShell) para o loop no próximo passo, com graça e relatório.

**Auditoria** (`runs/<run_id>/audit.jsonl`): eventos `llm_call`, `supervisor_decision`, `command_generated`, `guard`, `executed`, `controller_fallback`, `finding`, `lifecycle` — cada linha com timestamp. É a base da seção "Trilha de Auditoria" do relatório.

## Robustez do loop (stall guard)

Modelos pequenos (ex.: `llama3.2`) às vezes insistem em `update_findings`
indefinidamente, queimando passos sem produzir observação. O controller
detecta esse travamento e reage de forma determinística:

- a cada decisão sem progresso, injeta uma **nota corretiva** no prompt do Supervisor;
- após **3 decisões consecutivas** sem progresso, o **controller assume** e executa
  uma tarefa padrão `SAFE` (`http_probe` no alvo; depois `dirfuzz`), registrando
  o evento `controller_fallback` na auditoria — sem depender do modelo;
- o contador zera assim que há progresso (tarefa executada ou achado novo).

O catálogo de ferramentas passou a acompanhar também o prompt do Supervisor, e o
regra de uso de `update_findings` é explícita no `prompts/supervisor.md`. Nos testes
reais com o lab, isso converteu um run que terminava com `history=[]` num run que
executa comandos e produz achados.

Os IDs de achados são reatribuídos de forma sequencial (`F-01`, `F-02`, ...) após a
mesclagem, garantindo unicidade mesmo com deduplicação entre lotes de síntese.

## Ferramentas disponíveis para o Executor

| Ferramenta | Tipo | Risco | Descrição |
|---|---|---|---|
| `http_probe` | nativa (httpx) | SAFE | probe de URLs: status, server, título, redirects |
| `dirfuzz` | nativa (httpx) | SAFE | descoberta de diretórios: wordlist embutida (~70 entradas) + **wordlist externa** opcional (SecLists) |
| `dirsearch` / `dirsearch_run` | shell | SAFE | enum de conteúdo com **dirsearch** (mercado/free), saída plain parseada (Fase 13) |
| `feroxbuster` / `feroxbuster_run` | shell | SAFE | enum rápida de conteúdo com **feroxbuster** (mercado/free), saída parseada (Fase 13) |
| `nmap` | shell | SAFE com `-Pn -sT`; CAUTION com scans raw | varredura de portas (instale o Nmap para habilitar) |
| `cmd` | shell genérico | depende do comando | `curl`, `whatweb`, `nslookup`... sempre avaliado pelo guard |
| `bin_info`/`bin_strings`/`bin_symbols`/`bin_disasm`/`bin_harden` | shell | SAFE (dyn: CAUTION) | análise de **artefato local** (`file`, `strings`, `nm`, `objdump`, `checksec`) com caminho validado |
| `bin_hash` | nativa (hashlib) | SAFE | SHA-256 + tamanho do artefato |

> `dirsearch`/`feroxbuster` exigem o binário no `PATH`; as wordlists externas são
> resolvidas por `PENTAGENT_WORDLISTS_DIR` (nome) ou caminho direto. Detalhes em
> [docs/FERRAMENTAS-MERCADO.md](docs/FERRAMENTAS-MERCADO.md).
>
> Ferramentas de binário operam sobre **arquivos locais** fornecidos pelo
> operador (raiz padrão `artifacts/`, restrinja com `PENTAGENT_ARTIFACTS_DIR`).
> O nome do arquivo (ex.: `app.exe`) **não** é tratado como domínio pelo escopo.

O catálogo é injetado no prompt do Executor a cada passo — em Windows, `nmap -Pn -sT` é recomendado (SYN scan precisa de Npcap/admin).

## Prompts customizáveis

Os três papéis carregam `prompts/*.md` se existirem (senão usam os defaults embutidos):

- `prompts/supervisor.md` — critérios de escolha da próxima tarefa
- `prompts/executor.md` — regras de proposta de comando
- `prompts/synth.md` — regras de extração de achados (sem inventar evidência)

Edite-os para adaptar metodologia, idioma ou rigor dos parsers de JSON.

## Testes, lint e CI

```bash
python -m pytest tests/ -v                  # detalhado
python -m pytest -q                         # 897 testes (modo CI)
python -m ruff check .                      # lint (E9/F) - precisa passar limpo
python -m pytest -q --cov=pentagent --cov-report=term-missing
```

Atalhos com `make` (Linux/macOS/Git Bash):

```bash
make install   # deps de runtime + dev (requirements-dev.txt)
make verify    # lint + testes + demo (recomendado antes de subir)
make cov       # cobertura com linhas faltantes
make demo      # E2E determinístico com provider `mock` (offline)
```

**CI** (`.github/workflows/ci.yml`): a cada push/PR para `main` roda o lint
(ruff) e a suíte completa em **Python 3.10, 3.11, 3.12 e 3.13**, exigindo
cobertura global â‰¥ 80% (`--cov-fail-under=80`) **e** um gate dedicado nos
módulos de segurança (`Scope Guard` + `Risk Guard`, `--fail-under=98` em
`pentagent/safety/guard.py` e `pentagent/safety/scope.py`, que hoje estão em
**100%**). O CI usa apenas o provider `mock`, ou seja, **não precisa de chave de
API nem de rede externa**.

**Docker**:

```bash
docker build -t pentagent:local .
docker run --rm -it --network host -v "$PWD/runs:/app/runs" \
  pentagent:local run --target http://127.0.0.1:8008 --provider mock
```

A imagem roda como usuário sem privilégios e não embute `.env`, bancos ou
`runs/` (ver `.dockerignore`).

- `tests/test_guardrails.py` — escopo (allowlist/CIDR/domínio), vereditos do guard, kill switch, roteamento de comandos, parsers tolerantes de JSON.
- `tests/test_e2e.py` — sobe o lab em thread (porta efemera), roda o pipeline completo com `MockClient`, e afirma: comandos SAFE executados, comando fora do escopo **bloqueado**, ≥4 achados com IDs únicos (`F-01`..`F-N`), `report.md` + `audit.jsonl` gerados; em modo `dry`, **nenhuma** execução real; e o **stall guard** — um supervisor que só emite `update_findings` faz o controller assumir e executar (`controller_fallback`).

Suíte completa (guardrails, parsers, E2E, verifier, ferramentas tipadas,
grafo/RAG/MITRE, auth/sessão + SPA, **MCP**, **harness de avaliação** e
**tipos customizados/binários** — `test_types_custom_fase12.py`,
`test_binary_fase12.py` — e **ferramentas de mercado + wordlists** —
`test_tools_market.py`):

```bash
python -m pytest -q          # 897 testes
```

**Harness fora do lab + custo (Fase 15)**: o eval deixou de ser exclusivo do lab
embutido — agora avalia **alvos externos/internos reais** por URL (`--target`),
**alvos Docker** (que o harness sobe/derruba; `--suite-file`), e o **benchmark
XBEN (XBOW) por flag** (`--xben-file`/`--xben-demo`). O harness mede **sucesso**
(todos os esperados detectados; em alvo por flag = flag capturada), **tokens**
e **custo (USD)** por run, além de cobertura, taxa de FP, passos, tempo e nº de
chamadas LLM. O dashboard consolida tudo:

```bash
python -m eval run --target https://alvo.interno --expect admin --models openai:gpt-4o --yes
python -m eval run --xben-file benchmarks/xben.yaml --models openai:gpt-4o
python -m eval run --xben-file benchmarks/xben.yaml --models mock --yes  # offline (lab embutido)
python -m eval run --suite web --models mock   # grava eval/results/eval_*.json
python -m eval dashboard                        # gera eval/results/dashboard.html
```

O HTML é auto-contido (sem CDN/JS) e mostra a evolução de **cobertura**, **taxa
de FP**, **sucesso médio**, **tokens** e **custo** por `provider:modelo` — útil
para detectar regressão de qualidade entre runs. O custo é determinístico
(tokens × tabela de preços em `pentagent/pricing.py`); `$0` pode ser modelo
local **ou** preço desconhecido (a origem fica na trilha, `usage_source`).
Detalhes em [eval/README.md](eval/README.md).

## Capacidade validada × capacidade real comprovada

Para não confundir **mecanismo testado** com **resultado comprovado**, este
projeto separa explicitamente dois níveis de evidência:

| Nível | O que prova | Como é obtido | Status atual |
|---|---|---|---|
| **Capacidade validada** | O **mecanismo** funciona ponta-a-ponta (guardrails, loop, relatório, tokens/custo, FP, kill switch) | suíte de testes + provider `mock` + lab embutido, **offline** | ✅ no CI (verde) |
| **Capacidade real comprovada** | O agente **acha vulnerabilidade real** num alvo real, com provedor real | run com **provedor de nuvem pago** e/ou **XBEN real** (`--xben-file`), em alvo autorizado | ⏳ **não comprovada ainda** nesta máquina |

> O `--xben-demo` (1 desafio, 100% mock) e o lab embutido provam **capacidade
> validada**, não **capacidade real**: não devem ser lidos como evidência de que
> o agente encontra vulnerabilidades reais. Para isso, use um provedor real e um
> alvo fora do lab (`--target`/`--suite-file`/`--xben-file`). A taxa de FP de
> uma amostra pequena é **inicial**, não conclusiva — sempre leia o número junto
> do **tamanho da amostra** (`n=`, ver [eval/README.md](eval/README.md)).

## Prontidão para uso em pentest autorizado real

Avaliação honesta, baseada em revisão de código (não só da descrição do
projeto): o que já está pronto para engajamento real, o que foi corrigido
agora e o que ainda é uma limitação conhecida.

**Hardening aplicado nesta revisão:**

- **`PENTAGENT_DISABLE_SHELL_CMD=1`** — desliga a ferramenta `cmd` (shell
  genérico, `shell=True`). Em produção, recomendado deixar sempre ativo e
  habilitar `cmd` só quando uma ferramenta tipada não cobrir o caso.
- **Guard eleva para `CAUTION` comandos que encadeiam/substituem** (`;`,
  `&&`, `||`, pipe, crase, `$(...)`), mesmo quando nenhum padrão individual
  (`sqlmap`, `hydra`...) casa. Antes, um comando podia combinar duas ações
  via shell e ser avaliado como se fosse uma só string — agora qualquer
  encadeamento força aprovação humana.
- **`--yes` nunca é silencioso** — ao desligar o HITL para `CAUTION`, o
  console emite um aviso explícito e a trilha de auditoria grava um evento
  dedicado (`auto_yes_caution_bypass_ativo`) e o campo `auto_yes_caution_bypass`
  no lifecycle `run criado`, para que o relatório final deixe claro se o run
  teve ou não o gate humano ativo.

**O que já funciona bem (confirmado em código, não só em descrição):**
escopo allowlist/denylist com precedência, kill switch que derruba a árvore
de processo mesmo com subprocess ativo, redação de credenciais determinística
antes de qualquer escrita em `audit.jsonl`/`transcript.log`, e Verifier que
compara controle × exploit por similaridade de texto (não é o LLM se
autoavaliando).

**Limitações conhecidas (ainda abertas):**

- A classificação de risco (`SAFE`/`CAUTION`/`BLOCKED`) é uma lista de regex.
  Cobre bem o catálogo de ferramentas atual, mas qualquer binário ou sintaxe
  fora da lista passa como `SAFE` por omissão — não é análise semântica.
- `--yes` ainda é tudo-ou-nada por run (desliga HITL para toda `CAUTION`, não
  por classe de ação). Use apenas em laboratório/CI.
- XBEN real (104 desafios) e taxa de FP em amostra grande continuam **não
  executados** nesta máquina (ver seção de capacidade real acima).

## Roadmap

O plano de evolução por fases (com critérios de aceite e nota de VPS) está em
**[docs/ROADMAP.md](docs/ROADMAP.md)**. Resumo:

- [x] Fase 0 — base para VPS + CI (CI no GitHub Actions, `Makefile`, deps fixadas, Docker)
- [x] Fase 1 — roteamento de modelo por papel (`config/roles.yaml` + `pentagent/config.py`)
- [x] Fase 2 — validador independente (Verifier) + evidência pareada — **prioridade máxima**
- [x] Fase 3 — ferramentas tipadas (Tool & Skill Layer) — **prioridade máxima**
- [x] Fase 4 — memória estruturada (grafo do alvo)
- [x] Fase 5 — RAG de exploração + mapeamento MITRE
- [x] Fase 6 — auth/sessão + browser (SPAs)
- [x] Fase 7 — MCP server (`pentagent mcp`, stdio + HTTP)
- [x] Fase 8 — harness de avaliação próprio (`python -m eval`)
- [x] Fase 10 — tipo de pentest + checklist modelo, escopo estruturado e HITL (`types`, `scope`, `--hitl-steps`)
- [x] Fase 11 — memória de engajamento (Findings DB), pegada (noise) e engenharia de detecção (`engagement`, `detect`)
- [x] Fase 12 — tipos customizados + edição de checklist + análise de binário (`types new/add-item/rm-item`, `--type binary`)
- [x] Fase 13 — ferramentas de mercado (dirsearch/feroxbuster) + wordlists externas (`PENTAGENT_WORDLISTS_DIR`, SecLists)
- [x] Fase 15 — harness **fora do lab** (alvos externos/internos por URL, Docker `run`/`compose`, descritores `--suite-file`), benchmark **XBEN (XBOW)** por flag (`--xben-file`/`--xben-demo`) e medição de **tokens + custo (USD)** por run (harness + dashboard)
- [x] **Skills externas** — metodologia consultiva vendorizada do [Claude-Red](https://github.com/SnailSploit/Claude-Red) pinado em `v0.3.0` (registry com hash/proveniência + kill switch granular, seletor determinístico, validador de compatibilidade com o catálogo e contexto delimitado; CLI `skills list/show/verify/select/context/scan/import`, `run --skills on`)
- [x] Fase 14 — endurecimento + relatório auditável (evidência bruta P3.2, cadeia de ataque P3.3, CVSS determinístico P3.4, export SARIF/DefectDojo/Faraday P3.5, assinatura P3.6, dashboard do eval P4.1, cache do grafo P4.2, MCP do Burp P4.3) + integrações CLI: cliente MCP genérico P2.1 (`mcp-servers list`), viewer web local P2.3 (`viewer`), escopo por diff de CI/CD P2.4 (`ci`) e modo Reteste P5 (`retest`)

Itens menores: SQL injection explícita no playbook de demo (via HITL de
payload); mais ferramentas nativas (form/header probe); exportação HTML/PDF;
replay de run (`state.json`).

## Referências

- Curso **AI-Driven Pentest** — Iran Macedo (AulasHack), CC BY 4.0: <https://github.com/ifmacedo/AI-Driven_Pentest>
- [pentest-ai-agents](https://github.com/0xSteph/pentest-ai-agents) (0xSteph) — Findings DB, consciência de pegada e detection engineering (Fase 11)
- PentestGPT (V2: supervisor/executor + controller determinístico)
- CAI framework — aliasrobotics (MIT)
- OWASP Testing Guide / PTES (metodologia de fases)

## Aviso legal

Este software é para **uso educacional e testes autorizados**. Os autores não se responsabilizam por uso indevido. Testar sistemas sem autorização é crime na maioria das jurisdições (no Brasil: Lei nº 12.737/2012 — Lei Carolina Dieckmann; art. 154-A do Código Penal).