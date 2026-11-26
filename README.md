# LaboraCorvo

*Pentest autônomo guiado por IA, com controlador determinístico, escopo obrigatório, classificação de risco e aprovação humana — **a IA nunca é a autoridade.***

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Testes](https://img.shields.io/badge/testes-1368%20passando-brightgreen)
![Cobertura](https://img.shields.io/badge/cobertura-83%25%20(branch)-yellowgreen)
![Lint](https://img.shields.io/badge/lint-ruff-261230)
![Docker](https://img.shields.io/badge/docker-pronto-2496ED)
![Licença](https://img.shields.io/badge/licen%C3%A7a-MIT-green)

Um agente de IA propõe os passos de um pentest (reconhecimento, enumeração,
teste, exploração, verificação); um controlador em Python — determinístico,
sem IA nenhuma — decide o que realmente roda, com base em escopo, risco e,
quando necessário, aprovação sua. Tudo fica registrado numa trilha de
auditoria, e o relatório final só vale como laudo depois de assinado por um
humano. Licença: **MIT** (ver `LICENSE`).

> ⚠️ **Uso restrito a laboratório e alvos autorizados.** Execute apenas
> contra o lab local embutido ou contra sistemas para os quais você tenha
> **autorização explícita e documentada**. O projeto foi desenhado para
> *impedir* que a IA saia do escopo — use-o dentro da lei e do contrato do
> teste.

---

## O que é, em 30 segundos

Você escreve o **escopo** (quais alvos são permitidos) e dá o comando
`pentagent run`. A partir daí:

1. Uma IA (via Ollama local, OpenAI, Anthropic, Groq ou OpenRouter)
   **propõe** o próximo passo do pentest.
2. Um controlador **determinístico em Python** — não a IA — decide se o
   comando roda: compara contra o escopo, classifica o risco
   (`SAFE`/`CAUTION`/`BLOCKED`) e, se for `CAUTION`, **pede sua aprovação**
   antes de executar. Você pode aprovar só aquele comando, a tarefa inteira
   ou o run inteiro — sem nunca abrir mão do controle sobre o que é
   destrutivo ou fora de escopo.
3. Tudo é registrado em `runs/<run_id>/audit.jsonl`: cada decisão, chamada
   de IA, comando e achado — com credenciais sempre redigidas.
4. No final, um **relatório** (`report.md`/`.sarif`/DefectDojo/Faraday) é
   gerado a partir dos dados de auditoria, não da narrativa livre da IA — e
   só vale como laudo depois de **assinado por um humano**
   (`pentagent report --approver "seu nome"`).

A regra que organiza tudo isso: **a IA nunca é a autoridade** — ela só
propõe JSON; quem decide e executa é código determinístico que você pode
ler e auditar linha por linha.

Primeira vez? Vá direto para **[docs/COMO-USAR.md](docs/COMO-USAR.md)**
(passo a passo) ou para a seção [Uso rápido](#uso-rápido) abaixo.

## Sumário

- [O que é, em 30 segundos](#o-que-é-em-30-segundos)
- [Documentação](#documentação)
- [Por que "humano no loop"?](#por-que-humano-no-loop)
- [Arquitetura](#arquitetura)
- [Estrutura do projeto](#estrutura-do-projeto)
- [Instalação](#instalação)
- [Uso rápido](#uso-rápido)
- [Checklist de exposição segura (viewer / MCP server)](#checklist-de-exposição-segura-viewer--mcp-server)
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
| [docs/COMO-FUNCIONA.md](docs/COMO-FUNCIONA.md) | arquitetura, loop passo a passo, guardrails e melhorias planejadas |
| [docs/DEPLOY.md](docs/DEPLOY.md) | **passo a passo de deploy** em VPS, Windows, macOS e Docker |
| [docs/ROADMAP.md](docs/ROADMAP.md) | plano de evolução por fases (com critérios de aceite) |
| [docs/FERRAMENTAS-MERCADO.md](docs/FERRAMENTAS-MERCADO.md) | ferramentas de mercado (dirsearch/feroxbuster) e wordlists externas |
| [docs/POSICIONAMENTO.md](docs/POSICIONAMENTO.md) | posicionamento do projeto vs. XBOW, PentestGPT e CAI |
| [docs/PLANO-P2.md](docs/PLANO-P2.md) | plano P2 (MCP genérico, viewer local, escopo de CI/CD) e critérios de aceite |
| [docs/PLANO-P5.md](docs/PLANO-P5.md) | plano P5 (modo Reteste: reexecutar achados de um laudo anterior) e critérios de aceite |
| [docs/SKILLS.md](docs/SKILLS.md) | skills externas (Claude-Red): importar/atualizar/desabilitar/auditar, seletor e compatibilidade |
| [docs/ESTRUTURA.md](docs/ESTRUTURA.md) | mapa de arquivos e "onde mexer para cada objetivo" |
| [config/roles.example.yaml](config/roles.example.yaml) | roteamento de modelo por papel |
| [config/scope.example.yaml](config/scope.example.yaml) | escopo estruturado: alvos autorizados/negados |
| [config/pentest-types/](config/pentest-types/) | tipos de pentest e checklists customizados |
| [docs/MODELOS.md](docs/MODELOS.md) | provedores e modelos suportados, roteamento por papel e custo |
| [eval/README.md](eval/README.md) | harness de avaliação: alvos externos/Docker, benchmark XBEN e medição de tokens/custo |
| [docs/REVISAO-CLAUDE.md](docs/REVISAO-CLAUDE.md) | prompt pronto para pedir revisão/crítica do projeto a outra IA |
| [CONTRIBUTING.md](CONTRIBUTING.md) | como contribuir: ambiente, testes, lint, Docker e PR |
| [SECURITY.md](SECURITY.md) | uso autorizado, gestão de segredos e reporte de falhas |
| [CHANGELOG.md](CHANGELOG.md) | histórico de mudanças por versão |

---

## Por que "humano no loop"?

**A IA nunca é a autoridade.** Isso é arquitetura, não uma promessa de
prompt:

1. **Escopo (allowlist)** — só o operador humano define alvos. Comandos que
   mencionem qualquer host fora da lista são **bloqueados** antes de
   executar.
2. **Guard de risco** — todo comando gerado pela IA é classificado como
   `SAFE` (auto), `CAUTION` (exige aprovação humana) ou `BLOCKED` (negado).
   A IA propõe; o guard decide.
3. **Aprovação granular, não tudo-ou-nada** — ao aprovar um comando
   `CAUTION`, você escolhe o escopo: só aquele comando, toda a tarefa atual
   (até o objetivo mudar ou um teto de reusos ser atingido) ou o run
   inteiro. `BLOCKED` e o escopo continuam absolutos em qualquer caso.
4. **Kill switch** — crie o arquivo `runs/<run_id>/kill.flag` a qualquer
   momento e o loop para no próximo passo.
5. **Auditoria** — cada decisão, chamada de LLM, comando, veredito e achado
   vai para `runs/<run_id>/audit.jsonl` + `transcript.log`.
6. **Relatório assinado por humano** — a IA gera o rascunho; a assinatura é
   do(a) pentester.
7. **Tipo de pentest + checklist modelo** — `web`/`api`/`mobile`/`ai`/`infra`
   seguem um checklist de padrão público (OWASP/MITRE/PTES), com **escopo
   estruturado** (allowlist + denylist) e **gates de validação humana**
   (`--hitl-steps off|phase|item`).
8. **Memória de engajamento + detecção** — achados/hosts/credenciais
   persistidos por engajamento (`engagement`, SQLite, credenciais só como
   hash), **pegada** (`quiet`/`moderate`/`loud`) visível nos gates e no
   relatório, e **engenharia de detecção** (`detect`: Sigma/SPL/KQL por
   achado).
9. **Tipos customizados + binários** — crie **tipos novos** de pentest
   (`types new`, ex.: `binary` para um binário/artefato) e **insira/edite/
   remova itens de checklist** (`types add-item`/`rm-item`); análise de
   binário (`bin_info`/`bin_strings`/`bin_symbols`/`bin_disasm`/`bin_harden`/
   `bin_hash`) com validação de artefato local e sem falso positivo de
   escopo.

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

- **Controller determinístico**: o LLM escolhe, o código valida e executa.
  O plano **nunca** vem só do modelo.
- **Fases metodológicas** (PTES simplificado): `recon → enumerate → test → exploit → verify`.
- **Memória persistente**: `state.json` com histórico resumido (digests) —
  cada chamada LLM é sem estado; a memória vive no controller.

## Estrutura do projeto

```
LaboraCorvo/
├── pentagent/
│   ├── cli.py            CLI: run | report | lab | demo | viewer | ci |
│   │                     retest | skills | mcp-servers | types | ...
│   ├── orchestrator.py   controller determinístico (loop principal)
│   ├── supervisor.py     papel SUPERVISOR + parser de decisão
│   ├── executor.py       papel EXECUTOR/SINTETIZADOR + parsers
│   ├── llm.py            provedores (OpenAI/OpenRouter/Groq/Ollama/LM Studio/
│   │                     Anthropic) + MockClient para testes/demo
│   ├── memory.py         RunState, Finding, projeção de contexto
│   ├── pricing.py        tabela de preços (USD/1M tokens) por provedor/modelo
│   ├── safety/
│   │   ├── scope.py      allowlist de alvos (IP, CIDR, domínio, URL)
│   │   ├── guard.py      SAFE/CAUTION/BLOCKED + HITL (por comando/tarefa/
│   │   │                 run) + kill switch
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
Passo a passo completo (VPS, Windows, macOS, Docker) em
**[docs/DEPLOY.md](docs/DEPLOY.md)**. Atalho em Linux/macOS:
`bash scripts/install.sh`.

```bash
cd LaboraCorvo
python -m pip install -r requirements.txt
```

Opcional — modelo local com [Ollama](https://ollama.com):

```bash
ollama pull llama3.2     # ou outro modelo compatível (qwen2.5, mistral...)
ollama serve             # já sobe em http://localhost:11434
```

> 💡 Modelos pequenos (llama3.2 3B) servem para *smoke test* do pipeline.
> Para decisões de qualidade, use um modelo maior (GPT-4o, Claude, DeepSeek,
> Qwen-72B etc. via `--provider openrouter|openai|anthropic`).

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
| `--yes-tools` | escopa `--yes` por ferramenta (ex.: `nmap,http_probe`) - so essas pulam o HITL quando CAUTION; qualquer outra continua pedindo aprovacao. Vazio = `--yes` tudo-ou-nada (legado) |
| `--creds` | credenciais CONHECIDAS do operador para login (`usuario:senha`) - DICA pro executor propor `auth_login`/`browser_login` com os valores certos; NUNCA é auto-aprovado, o comando proposto continua passando pelo Guard/HITL normalmente |
| `--session-cookies` | arquivo JSON com cookies de uma sessão JÁ AUTENTICADA, capturada manualmente pelo operador (útil quando o login tem MFA/captcha/SSO e não dá pra reproduzir via `auth_login`) - carregados no `SessionStore` no início do run e reusados por `http_probe`/`dirfuzz`/`http_request`/`browser`; valores de cookie nunca são logados |
| `--noise-profile` | `off` (default) / `quiet` / `balanced` / `aggressive` - governor de ruído por host para as ferramentas HTTP nativas: espaçamento mínimo + recuo automático em `429`/`503`. Não afeta Guard/Scope nem o shell genérico |
| `--workers` | número de workers concorrentes dentro de uma mesma fase (default `1` = sequencial legado). `>1` executa em paralelo os itens do checklist liberados na mesma fase - cada worker continua passando pelo Guard/HITL individualmente; desativado automaticamente (com aviso) se `--hitl-steps item` |
| `--focus-phase` | restringe a fase (recon/enumerate/test/exploit/verify) |
| `--timeout` | timeout por comando em segundos (default 90) |
| `--task-approval-cap` | quantas vezes uma aprovação "por tarefa" (`t`) pode ser reaproveitada antes de perguntar de novo (default 15) |

No modo `interactive`, ao ser perguntado se aprova um comando `CAUTION`, você
pode responder:

| Resposta | Efeito |
|---|---|
| `s` | aprova só este comando |
| `n` (ou Enter) | recusa este comando |
| `t` | aprova **toda a tarefa atual** (fase+objetivo) — próximos comandos `CAUTION` da mesma tarefa executam sem perguntar de novo |
| `a` | aprova **todo `CAUTION` do run** a partir de agora |

`BLOCKED` e alvos fora de escopo nunca passam por essa decisão — são negados
antes, pelo Guard.

Para medir o tempo de ponta a ponta do run, veja a seção **"[4] Relatório"**
abaixo: a duração fica registrada no `report.md`, no viewer (`--json`) e na CSV
do harness (`duration_s`).

### 4) Relatório

```bash
python -m pentagent report --run-dir runs/demo-mock
```

Gera `report.md` com resumo executivo, achados com evidência, cobertura por fase, resumo da execução, **ganho de eficiência (tempo)** e trilha de auditoria.

**Quanto tempo o run levou** — medido de forma determinística a partir do
`audit.jsonl`, sem estimativa por LLM (`pentagent/reporting/timing.py`):

- no `report.md`, a seção **"Ganho de Eficiência (tempo de execução técnica)"**
traz *tempo total do run*, *tempo de execução de ferramenta* e *tempo de
decisão/validação* (LLM + HITL + overhead), além do comparativo com a tabela
manual do operador (`config/manual_baseline.yaml`);
- o **viewer** expõe os mesmos números (`python -m pentagent viewer --run-id <id> --json`, campo `timing`);
- o **harness de avaliação** grava `duration_s` por run e a média por modelo na
CSV (`eval/results/*.csv`), permitindo comparar provedores;
- runs **reutilizados** (o id do demo é fixo, `demo-mock`) delimitam a janela
pelo último ciclo de vida `run criado`/`run finalizado`, então execuções
anteriores no mesmo diretório não inflam o tempo.

### 5) Viewer local, escopo de CI, reteste e MCP

Quatro subcomandos que apenas orquestram módulos já testados, sem lógica de
segurança própria. Todos **fail-closed**: sem `--execute` nada roda.

```bash
# viewer web read-only dos runs (bind só em loopback)
python -m pentagent viewer --list
python -m pentagent viewer --run-id demo-mock --json
python -m pentagent viewer --serve --port 8787   # http://127.0.0.1:8787

# Fase 23-B: grafo de ativos (SVG inline, derivado de state.graph - nunca
# mostra o segredo de uma credencial, só o usuário) em /run/<id>/graph

# Fase 23-B: aprovar/negar os portões HITL pela própria página do run, em
# vez do stdin do terminal - precisa das DUAS flags (run + viewer):
python -m pentagent run --target https://alvo.local --type web --hitl-ui ...
python -m pentagent viewer --hitl-ui --port 8787   # read-only por padrão;
# --hitl-ui habilita só UMA rota de escrita (POST /api/run/<id>/approve),
# que responde exatamente o portão que o agente já abriu - nunca um
# comando arbitrário

# Fase 25: iniciar um run NOVO pelo navegador (GET /launch + POST
# /api/launch) - exige --token SEMPRE, mesmo em loopback (diferente de
# todas as outras rotas); liga --hitl-ui automaticamente e NUNCA aceita
# auto-aprovação (--yes) vinda do formulário - todo CAUTION continua
# exigindo aprovação humana pela mesma página. Fase 47: o formulário
# também deixa escolher provider/modelo/base-url/chave de API direto
# pela página - sem chave preenchida, o subprocesso herda o ambiente
# do próprio viewer (ex.: OPENROUTER_API_KEY já exportada); com chave,
# ela vai só para o env do subprocesso, nunca para argv nem disco.
# Fase 48: esses defaults (provider/modelo/base-url/chave) podem ser
# salvos em /settings (mesmo token/opt-in de /launch) para não
# precisar redigitar a cada run - a chave salva nunca volta ao
# navegador em texto puro, só mascarada. Fase 49: com uma chave da
# OpenRouter salva em /settings, /usage mostra consumo/créditos
# (uso total/diário/semanal/mensal, limite e limite restante) - única
# rota do viewer que faz uma chamada de rede de verdade, nunca aceita
# chave por query string/formulário (usa só a já salva) e só consulta
# quando o provider salvo é exatamente "openrouter". Fase 50: /dashboard
# agrega sucesso/custo ENTRE todos os runs - "sucesso" = run concluído
# com achado já confirmado; custo em USD é o mesmo já medido/estimado
# por chamada (Fase 15), agora também quebrado por provider/modelo -
# útil pra comparar custo x eficácia entre modelos. Leitura pura, sem
# exigir --launch-ui/token (mesma classe de / /inbox /history). Fase 51:
# depois de acertar o token uma vez (?token= ou header), o viewer grava
# um cookie de sessão (HttpOnly, SameSite=Lax) - dá pra navegar pelos
# links da sidebar e usar os formulários sem repetir ?token= em toda
# URL. Fase 52: tema claro por padrão (inspirado no visual do ARTEX -
# cards brancos, badges sólidos, tabelas com hover), escuro automático
# via prefers-color-scheme do navegador - sem JS, sem toggle manual,
# mesma arquitetura HTML+CSS puro de sempre. Fase 53: troca o token único
# por login usuário/senha (operador único, sem cadastro de várias contas) -
# GET /login (sem credencial válida, uma rota HTML agora REDIRECIONA pra lá
# em vez de 401 cru) cria uma sessão por cookie (HttpOnly/SameSite=Lax,
# validade de 12h); scripts/automação usam Basic Auth com as MESMAS
# credenciais em vez de embutir um segredo na URL. Fase 54: /inbox (achados
# cross-run, Fase 36) ganha cards Total/Pendentes/Critical/High/Medium/Low
# (estilo ARTEX) e link "Achados" na sidebar fixa - a página já existia,
# só não aparecia na navegação. Fase 55: /llm mostra, por papel do
# agente (supervisor/executor/synth/verifier/reporter), qual
# provider/modelo seria usado numa execução nova, de onde vem essa
# escolha e se uma chave foi detectada - nunca a chave em si. Fase
# 56: /ativos agrega por host todos os runs/achados ja vistos
# (reusando o mesmo agrupamento por host do /history, Fase 34) -
# util pra ver de relance qual ativo concentra mais achados
# confirmados entre campanhas diferentes. Fase 57: /trafego junta
# command_generated+guard+executed do mesmo passo de cada
# audit.jsonl conhecido (mesma trilha do feed de raciocinio) numa
# visao cross-run de requisicoes - fecha as quatro paginas
# inspiradas no ARTEX pedidas pelo operador:
python -m pentagent viewer --launch-ui --username $PENTAGENT_VIEWER_USER \
    --password $PENTAGENT_VIEWER_PASSWORD --port 8787

# deriva o escopo apenas dos alvos afetados pelo diff (gate de CI)
python -m pentagent ci --changed-files changed.txt --routes routes.yaml \
  --scope app.local --max-risk safe --run-dir runs/ci

# reexecuta os achados de um laudo anterior (persiste/corrigido/inconclusivo)
python -m pentagent retest --prior runs/antigo/report.md --scope alvo.local   # plano
python -m pentagent retest --prior runs/antigo/report.md --scope alvo.local --execute
# código de saída 1 quando algum achado PERSISTE (use como gate de pipeline)

# lista os servidores MCP configurados, sem abrir conexão
python -m pentagent mcp-servers list --config config/mcp_servers.yaml --json

# Fase 23-E/F: nosso proprio MCP server (stdio e o default; http exige auth
# por padrao - sem --token/--no-auth, gera um token e imprime no stderr)
python -m pentagent mcp --transport http --port 8765
python -m pentagent mcp --transport http --port 8765 --token $PENTAGENT_MCP_TOKEN
python -m pentagent mcp --transport http --port 8765 --no-auth   # so loopback

# Fase 23-E/F: empacotamento - SBOM (CycloneDX-lite) + assinatura hash+HMAC
# do release, no mesmo esquema de runs/<id>/report.{json,md}.sig
python -m pentagent release sbom --dir dist
python -m pentagent release sign --dir dist --file pentagent.whl --file sbom.json
python -m pentagent release verify --dir dist   # scripts/install.sh roda isso sozinho
```

Detalhes de cada item e critérios de aceite em `docs/PLANO-P2.md` e
`docs/PLANO-P5.md`.

## Checklist de exposição segura (viewer / MCP server)

O caso **ARTEX** (alerta do FBI
[FLASH-20261113-001](https://www.ic3.gov/CSA/2026/261113.pdf)) é a
referência concreta por trás destas regras: mais de 1.600 consoles do
agente ficaram expostos na internet **sem autenticação nenhuma**, e depois
que o repositório original saiu do ar, *forks* continuaram circulando sem
nenhuma verificação de integridade — qualquer um podia rodar um binário
alterado sem saber. O LaboraCorvo trata essas duas falhas como motivação
de projeto, não como nota de rodapé:

- [ ] **Nunca** faça bind do viewer (`pentagent viewer --serve`) ou do MCP
      server (`pentagent mcp --serve`) em um host que não seja loopback
      (`127.0.0.1`/`localhost`/`::1`) sem um token explícito. Ambos são
      *fail-closed* por padrão: tentar um bind não-loopback sem
      `--token`/`PENTAGENT_MCP_TOKEN` encerra o processo com erro em vez de
      subir sem autenticação.
- [ ] Trate `--hitl-ui` (viewer) e `--no-auth` (MCP server) como opt-ins
      deliberados e auditados, nunca como padrão de ambiente. `--hitl-ui`
      habilita a única rota de escrita do viewer (aprovar/negar um portão
      que o próprio agente já abriu); `--no-auth` só é aceito em bind
      loopback e exige decisão consciente do operador, nunca silenciosa.
- [ ] **`--launch-ui` (Fase 25) merece cuidado redobrado**: é a única rota
      do viewer que inicia uma ação ofensiva NOVA (`pentagent run`), em vez
      de só ler ou aprovar algo que o agente já pediu — é o ponto mais
      parecido com o padrão que tornou o ARTEX perigoso. Por isso exige
      `--token` **sempre**, mesmo em bind loopback (única rota com essa
      exigência extra, fail-closed em tempo de configuração), liga
      `--hitl-ui` automaticamente e nunca aceita auto-aprovação do
      formulário — todo comando CAUTION do run lançado continua exigindo
      aprovação humana pela mesma página. Ainda assim, trate o token desse
      viewer como credencial de produção: qualquer um com ele pode disparar
      um pentest de verdade contra o alvo que digitar no formulário.
- [ ] Prefira sempre um token explícito (`--token`/`PENTAGENT_MCP_TOKEN`)
      a depender do token gerado automaticamente: o token automático é
      impresso uma única vez no stderr do processo — se você perdê-lo,
      reinicie o servidor. **Rotacione** tokens periodicamente e sempre
      que suspeitar de vazamento.
- [ ] **Nunca** exponha o viewer ou o MCP server diretamente à internet
      pública (sem VPN, túnel SSH ou reverse proxy autenticado na frente).
      Os dois executam ações reais sobre um run em andamento
      (`start_run`/`kill_run`, aprovação de portões HITL) — exatamente o
      tipo de superfície que, no caso ARTEX, deu controle total a quem
      apenas encontrasse o console aberto.
- [ ] Antes de instalar um pacote/release baixado (e não um `git clone`
      direto do repositório), **verifique a assinatura**:
      `python -m pentagent release verify --dir <pasta-do-pacote>`.
      `scripts/install.sh` já faz essa verificação automaticamente quando
      encontra `release.signature.json`; sem o manifesto, ele avisa que a
      verificação foi pulada em vez de falhar silenciosamente.
- [ ] Gere o SBOM (`python -m pentagent release sbom`) a cada release e
      publique-o junto do pacote, para que quem instala saiba exatamente
      quais dependências (e versões fixadas) estão entrando no ambiente —
      o oposto de um *fork* sem proveniência.

## Guardrails em detalhe

**Escopo** (`safety/scope.py`): extrai URLs, IPs e domínios de cada comando proposto pela IA e exige que *todos* estejam na allowlist. `127.0.0.1`, `localhost` e `::1` são sempre permitidos (infraestrutura da própria máquina). Ex.: com escopo `127.0.0.1`, o comando `curl http://example.com` é **bloqueado** com motivo `alvo fora do escopo`.

**Guard de risco** (`safety/guard.py`):

| Veredito | Exemplos | Política default |
|---|---|---|
| `SAFE` | `http_probe`, `dirfuzz`, `dirsearch`, `feroxbuster`, `nmap -Pn -sT` | executa automaticamente |
| `CAUTION` | `sqlmap`, `hydra`, `nmap -sS`, `powershell`, `nikto`, qualquer comando encadeado/substituído (`;`, `&&`, `||`, pipe, crase, `$(...)`) | pede aprovação humana (por comando, tarefa ou run) |
| `BLOCKED` | `rm -rf`, `del /s`, persistência (schtasks/reg Run), DoS, limpar logs, alvo fora do escopo | nunca executa, em nenhum modo |

Padrões extras podem ser adicionados: `Guard(scope, extra_block=[...], extra_caution=[...])`.

**Kill switch**: `touch runs/<run_id>/kill.flag` (ou `New-Item` no PowerShell) para o loop no próximo passo, com graça e relatório.

**Auditoria** (`runs/<run_id>/audit.jsonl`): eventos `llm_call`, `supervisor_decision`, `command_generated`, `guard`, `executed`, `controller_fallback`, `finding`, `task_approval_granted`/`task_approval_reused`, `lifecycle` — cada linha com timestamp. É a base da seção "Trilha de Auditoria" do relatório.

## Robustez do loop (stall guard)

Modelos pequenos (ex.: `llama3.2`) às vezes insistem em `update_findings`
indefinidamente, queimando passos sem produzir observação. O controller
detecta esse travamento e reage de forma determinística:

- a cada decisão sem progresso, injeta uma **nota corretiva** no prompt do Supervisor;
- após **3 decisões consecutivas** sem progresso, o **controller assume** e executa
  uma tarefa padrão `SAFE` (`http_probe` no alvo; depois `dirfuzz`), registrando
  o evento `controller_fallback` na auditoria — sem depender do modelo;
- o contador zera assim que há progresso (tarefa executada ou achado novo).

O catálogo de ferramentas acompanha o prompt do Supervisor, e a regra de uso
de `update_findings` é explícita em `prompts/supervisor.md`. Nos testes
reais com o lab, isso converteu um run que terminava com `history=[]` num
run que executa comandos e produz achados.

Os IDs de achados são reatribuídos de forma sequencial (`F-01`, `F-02`, ...) após a
mesclagem, garantindo unicidade mesmo com deduplicação entre lotes de síntese.

## Ferramentas disponíveis para o Executor

| Ferramenta | Tipo | Risco | Descrição |
|---|---|---|---|
| `http_probe` | nativa (httpx) | SAFE | probe de URLs: status, server, título, redirects |
| `dirfuzz` | nativa (httpx) | SAFE | descoberta de diretórios: wordlist embutida (~70 entradas) + **wordlist externa** opcional (SecLists) |
| `dirsearch` / `dirsearch_run` | shell | SAFE | enum de conteúdo com **dirsearch** (mercado/free), saída plain parseada |
| `feroxbuster` / `feroxbuster_run` | shell | SAFE | enum rápida de conteúdo com **feroxbuster** (mercado/free), saída parseada |
| `nmap` | shell | SAFE com `-Pn -sT`; CAUTION com scans raw | varredura de portas (instale o Nmap para habilitar) |
| `cmd` | shell genérico | depende do comando | `curl`, `whatweb`, `nslookup`... sempre avaliado pelo guard; pode ser desligado com `PENTAGENT_DISABLE_SHELL_CMD=1` |
| `bin_info`/`bin_strings`/`bin_symbols`/`bin_disasm`/`bin_harden` | shell | SAFE (dyn: CAUTION) | análise de **artefato local** (`file`, `strings`, `nm`, `objdump`, `checksec`) com caminho validado |
| `bin_hash` | nativa (hashlib) | SAFE | SHA-256 + tamanho do artefato |
| `cloud_s3_probe` | nativa (boto3, anônimo) | SAFE | enumeração **anônima** (sem credenciais AWS) de bucket S3 público (`list_objects_v2`) |
| `cloud_azure_blob_probe` | nativa (httpx, REST) | SAFE | enumeração **anônima** de container Azure Blob Storage público (sem SDK) |
| `cloud_gcs_probe` | nativa (httpx, REST) | SAFE | enumeração **anônima** de bucket GCP Cloud Storage público (API XML compatível com S3, sem SDK) |
| `cloud_aad_tenant_probe` | nativa (httpx, REST) | SAFE | reconhecimento **anônimo** de tenant Azure AD/Entra ID a partir de um domínio (existência, tenant_id, federação) |
| `cloud_aad_user_probe` | nativa (httpx, REST) | SAFE | enumeração **anônima** de existência de usuário/UPN via `GetCredentialType` — sem testar senha |
| `cloud_iam_policy_lint` | nativa (análise local, zero rede) | SAFE | análise **estática/heurística** de documento de política IAM AWS local (admin efetivo, privilege escalation, Principal público) |
| `header_probe` | nativa (httpx, REST) | SAFE | análise determinística de cabeçalhos de segurança HTTP (HSTS/CSP/X-Frame-Options/etc) + flags de Set-Cookie |
| `form_probe` | nativa (httpx + `html.parser`) | SAFE | extração de formulários HTML (action/method/campos) — mapeia CSRF/mass assignment/upload |
| `cors_probe` | nativa (httpx, REST) | SAFE | testa a política CORS com um `Origin` arbitrário e `null` — detecta reflexo de Origin + `Access-Control-Allow-Credentials: true` (CORS misconfig de alto impacto), somente leitura |
| `bbot_run` | nativa (shell: binário `bbot`) | CAUTION | recon multi-fonte (OSINT) via **bbot** — DNS passivo, certificados, subdomain enum, módulos de terceiros (Shodan/IntelX/Censys etc.) |
| `nuclei_run` | shell (binário `nuclei`) | CAUTION | varredura de vulnerabilidades conhecidas via **templates da comunidade** (CVE/exposição/misconfig) — mercado/free (ProjectDiscovery) |
| `inject_fuzz` | nativa (httpx) | CAUTION | fuzzer determinístico de parâmetros (SQLi/NoSQLi/XSS/SSTI): corpus embutido + payload externo opcional (ex.: SecLists `Fuzzing/`), detecção por assinatura/reflexo |
| `ad_ldap_probe` | nativa (ldap3) | SAFE | reconhecimento **anônimo** (bind sem credenciais) de AD on-premise via LDAP: RootDSE + teste de leitura anônima de objetos (ALERTA se permitida) |

> `dirsearch`/`feroxbuster` exigem o binário no `PATH`; as wordlists externas são
> resolvidas por `PENTAGENT_WORDLISTS_DIR` (nome) ou caminho direto. Detalhes em
> [docs/FERRAMENTAS-MERCADO.md](docs/FERRAMENTAS-MERCADO.md).
>
> Ferramentas de binário operam sobre **arquivos locais** fornecidos pelo
> operador (raiz padrão `artifacts/`, restrinja com `PENTAGENT_ARTIFACTS_DIR`).
> O nome do arquivo (ex.: `app.exe`) **não** é tratado como domínio pelo escopo.
>
> `cloud_s3_probe`/`cloud_azure_blob_probe`/`cloud_gcs_probe` cobrem **cobertura
> cloud** (tipo de pentest `cloud`, aliases `aws`/`azure`/`gcp`/`gcs`/`s3`/`nuvem`):
> enumeração anônima de armazenamento de objetos publicamente exposto nos 3
> provedores. O recurso (bucket, ou `account/container` no caso do Azure) é o
> alvo e precisa estar na allowlist de escopo (`--scope`), mesmo quando o nome
> não tem formato de domínio (ex.: `meu-bucket-prod`).
>
> `cloud_aad_tenant_probe`/`cloud_aad_user_probe` cobrem **identidade/AD**
> (tipo de pentest `identity`, aliases `ad`/`aad`/`entra`/`iam`/`identidade`):
> `cloud_aad_tenant_probe` é reconhecimento anônimo de TENANT Azure AD/Entra
> ID (existe? tenant_id? é federado com AD on-prem via ADFS?);
> `cloud_aad_user_probe` é enumeração anônima de USUÁRIO/UPN específico via
> `GetCredentialType` (a conta existe no tenant? é federada?) — **sem
> testar nenhuma senha**, igual em espírito ao probe de tenant.
>
> `ad_ldap_probe` (Fase 24-C) cobre o caso ON-PREMISE: bind ANÔNIMO (sem
> credenciais) contra um controlador de domínio via LDAP — RootDSE
> (domínio DNS, nível funcional, hostname do DC) e um teste de leitura
> anônima de objetos de usuário (`sAMAccountName` de até 5 contas, nunca
> senha/hash). Num AD corretamente configurado isso é **BLOQUEADO**
> (resultado esperado); quando **PERMITIDO**, é uma falha real e conhecida
> (acesso anônimo ao LDAP habilitado) reportada como ALERTA explícito.
> Depende da biblioteca `ldap3` (pura-Python, já em `requirements.txt`) e
> de alcance de rede à porta 389/636 do controlador de domínio.
>
> `cloud_iam_policy_lint` (tipo `cloud`) analisa ESTATICAMENTE um documento
> de política IAM AWS **local** (fornecido pelo operador — exportado do
> console/Terraform/CloudFormation), sem chamar nenhuma API de nuvem nem
> exigir credenciais: admin efetivo (`Action "*"` + `Resource "*"`),
> privilege escalation conhecido (`iam:PassRole`, `sts:AssumeRole` etc.),
> wildcard de serviço sensível (`s3:*`, `iam:*`...), `Principal "*"` sem
> `Condition` e uso de `NotAction`/`NotResource`. É heurística — sempre um
> ponto de partida para revisão humana, nunca um veredito definitivo.
> Azure RBAC/GCP IAM ainda **não** estão cobertos — próximo incremento.
>
> `bbot_run` integra o [bbot](https://github.com/blacklanternsecurity/bbot)
> (requer o binário no `PATH`: `pipx install bbot`) e aparece no recon de
> `web`/`infra`/`cloud`/`identity`. **Segredos de terceiro** (API keys de
> Shodan/IntelX/etc.) ficam na config do **próprio bbot**
> (`~/.bbot/secrets.yml` ou `BBOT_MODULES_<NOME>_API_KEY`) — o LaboraCorvo
> nunca lê, grava ou loga essas chaves, e nunca adiciona ativos descobertos
> ao escopo automaticamente: eles aparecem no relatório como **sugestão**
> para revisão humana, e qualquer comando subsequente contra eles continua
> bloqueado pelo Guard até entrarem explicitamente na allowlist (`--scope`).

> `nuclei_run` integra o [nuclei](https://github.com/projectdiscovery/nuclei)
> (binário no `PATH`, templates já baixados previamente pelo operador — o
> PentAgent **nunca** atualiza/baixa templates por conta própria). CAUTION
> por padrão: os templates da comunidade incluem checagens ATIVAS de CVE
> (enviam payload real contra o alvo), não é leitura passiva. Saída
> `-jsonl` parseada em `{template_id, name, severity, matched_at}`; um
> achado é sempre um INDÍCIO — passa pelo Verifier como qualquer outro
> resultado, nunca é promovido a "confirmado" automaticamente. Aparece no
> checklist de `web`/`api`/`infra` (`WSTG-VULN-01`/`API-VULN-01`/
> `CIS-VULN-01`).

> `inject_fuzz` (Fase 24-B) testa um corpus DETERMINÍSTICO de payloads
> (SQLi/XSS/SSTI, sem nenhum payload baseado em timing/SLEEP — nada
> dependente de latência de rede) contra um ou mais parâmetros de query
> string, com detecção por ASSINATURA: erro de banco conhecido no corpo
> (SQLi), payload refletido sem escaping (XSS) ou avaliação heurística de
> template (`{{7*7}}` → `49`, sempre marcada como heurística). Aceita
> `--payload-file` com um payload por linha, resolvido pela MESMA
> infraestrutura de wordlists da Fase 13 (`PENTAGENT_WORDLISTS_DIR`) —
> aponta direto para listas de mercado como as pastas `Fuzzing/` do
> SecLists. **Todo achado é um INDÍCIO**, nunca confirmação automática —
> passa pelo Verifier como qualquer outro resultado. CAUTION por padrão
> (`safety/guard.py`).

> `search_exploit` consulta a base de conhecimento de exploração offline (`pentagent/knowledge/data/exploits.jsonl`, BM25 puro-Python, sem GPU/internet), hoje com **41 técnicas** mapeadas para MITRE ATT&CK — cobrindo desde classes classicas (SQLi, XSS, IDOR, SSRF) até CSRF, HTTP Parameter Pollution, SSTI, XXE, deserialização insegura, JWT (alg=none/kid), mass assignment, rate limiting, GraphQL introspection, upload irrestrito, clickjacking, LDAP/NoSQL injection, subdomain takeover, AXFR/SNMP/SSH mal configurados e a cadeia SSRF→IMDS→roubo de credenciais cloud (`EXP-CLOUD-IMDS-SSRF`, técnica T1552.005). Extensível com corpus próprio via `PENTAGENT_RAG_PATH`.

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
python -m pytest -q                         # suite completa (modo CI)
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
cobertura global ≥ 80% (`--cov-fail-under=80`) **e** um gate dedicado nos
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
grafo/RAG/MITRE, auth/sessão + SPA, MCP, harness de avaliação, tipos
customizados/binários, ferramentas de mercado + wordlists, aprovação HITL
por tarefa):

```bash
python -m pytest -q
```

**Harness fora do lab + custo**: o eval avalia **alvos externos/internos
reais** por URL (`--target`), **alvos Docker** (que o harness sobe/derruba;
`--suite-file`), e o **benchmark XBEN (XBOW) por flag**
(`--xben-file`/`--xben-demo`). O harness mede **sucesso** (todos os esperados
detectados; em alvo por flag = flag capturada), **tokens** e **custo (USD)**
por run, além de cobertura, taxa de FP, passos, tempo e nº de chamadas LLM.
O dashboard consolida tudo:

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

**Rigor de benchmark (Fase 23-D)** — resposta direta à recomendação central da
literatura "Baselines Before Architecture" (arxiv 2607.13085: nunca creditar
um ganho à arquitetura sem comparar contra o mesmo modelo "pelado"):

```bash
# pass@1 / reliable-solve-rate / pass@k: roda cada alvo N vezes
python -m eval run --suite web --models openai:gpt-4o --repeats 5

# baseline (RunConfig sem engajamento/skills) vs. harness (com elas) - reporta
# o RESIDUAL (harness - baseline) por modelo, nunca só o número absoluto
python -m eval run --suite web --models openai:gpt-4o --compare-harness

# versiona o commit do checkout XBOW usado (comparável meses depois)
python -m eval run --xben-file benchmarks/xben.yaml --models openai:gpt-4o \
    --xben-commit-dir /caminho/para/o/checkout/xbow
```

- `--repeats N` (default `1`, preserva o comportamento anterior) — `pass@1` =
  média de sucesso por tentativa (igual a `success_rate` histórico);
  *reliable solve rate* = **todas** as `N` tentativas do alvo tiveram sucesso;
  `pass@k` = **ao menos uma** teve sucesso (cobertura por união);
- `--compare-harness` (+ `--harness-pentest-type`, default `web`) — roda cada
  alvo 2×: uma vez `baseline` (igual ao `RunConfig` default de hoje, sem
  `pentest_type`/skills) e uma vez `harness` (com elas ligadas); o relatório
  Markdown ganha uma seção "Residual harness vs. baseline" com a diferença de
  sucesso/cobertura/custo-por-run entre as duas;
- custo agora também é separado por desfecho (`cost_usd_success` /
  `cost_usd_failure` / `cost_per_success`) — "sucesso caro" e "fracasso caro"
  são histórias diferentes que a média simples confundia;
- `--xben-commit-dir <repo>` grava o commit (`git rev-parse HEAD`) do checkout
  XBOW usado em cada resultado — sem isso, uma "accuracy" medida hoje é
  incomparável com a mesma suíte meses depois (o XBOW muda com o tempo).

Detalhes em [eval/README.md](eval/README.md).

## Capacidade validada × capacidade real comprovada

Para não confundir **mecanismo testado** com **resultado comprovado**, este
projeto separa explicitamente dois níveis de evidência:

| Nível | O que prova | Como é obtido | Status atual |
|---|---|---|---|
| **Capacidade validada** | O **mecanismo** funciona ponta-a-ponta (guardrails, loop, relatório, tokens/custo, FP, kill switch) | suíte de testes + provider `mock` + lab embutido, **offline** | ✅ no CI (verde) |
| **Capacidade real comprovada** | O agente **acha vulnerabilidade real** num alvo real, com provedor real | run com **provedor de nuvem pago** e/ou **XBEN real** (`--xben-file`), em alvo autorizado | ✅ validado em campo (run 2026-10-16, OpenRouter/Claude Sonnet 4.5) |

> O `--xben-demo` (1 desafio, 100% mock) e o lab embutido provam **capacidade
> validada**, não **capacidade real**: não devem ser lidos como evidência de que
> o agente encontra vulnerabilidades reais. A taxa de FP de uma amostra pequena
> é **inicial**, não conclusiva — sempre leia o número junto do **tamanho da
> amostra** (`n=`, ver [eval/README.md](eval/README.md)). Veja também a seção
> seguinte, que resume o que esse primeiro run de campo revelou (inclusive
> três bugs reais que ele expôs e que já foram corrigidos).

## Prontidão para uso em pentest autorizado real

Avaliação honesta, baseada em revisão de código (não só da descrição do
projeto) e em um run de validação real contra um alvo autorizado.

**Hardening aplicado até agora:**

- **`PENTAGENT_DISABLE_SHELL_CMD=1`** — desliga a ferramenta `cmd` (shell
  genérico, `shell=True`). Em produção, recomendado deixar sempre ativo e
  habilitar `cmd` só quando uma ferramenta tipada não cobrir o caso.
- **Guard eleva para `CAUTION` comandos que encadeiam/substituem** (`;`,
  `&&`, `||`, pipe, crase, `$(...)`), mesmo quando nenhum padrão individual
  (`sqlmap`, `hydra`...) casa.
- **`--yes` nunca é silencioso** — ao desligar o HITL para `CAUTION`, o
  console emite um aviso explícito e a trilha de auditoria grava um evento
  dedicado (`auto_yes_caution_bypass_ativo`).
- **Aprovação HITL por tarefa** (`t`) em vez de só por comando, e `a`
  (aprovar todo o run) agora tem efeito real — antes era só texto no prompt
  e nunca era lido pelo chamador. Reduz a fadiga de clique sem abrir mão de
  controle: `BLOCKED` e escopo continuam absolutos em qualquer modo.
- **Comando malformado não derruba mais o run inteiro** — um
  `ToolValidationError` de uma ferramenta tipada (parâmetro obrigatório
  ausente, sintaxe inválida) agora falha só aquele passo, não o processo.
- **Preço de modelos Anthropic via OpenRouter** passou a ser reconhecido —
  antes todo run nesse provedor reportava custo `US$ 0,0000` mesmo com
  tokens reais medidos.
- **Falso positivo de login bem-sucedido corrigido** — `auth_login` não
  declara mais "autenticado" só pela ausência de um campo de senha na
  resposta, sem cookie e sem evidência textual.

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
- ~~`--yes` ainda é tudo-ou-nada por run~~ **Resolvido:** `--yes-tools` escopa `--yes` por ferramenta (ex.: `--yes-tools nmap,http_probe`) - só as ferramentas listadas pulam o HITL quando `CAUTION`; qualquer outra continua pedindo aprovação pela política normal. Sem `--yes-tools`, `--yes` continua tudo-ou-nada (comportamento legado preservado). Use apenas em laboratório/CI/engajamento já aprovado para aquelas ferramentas.
- ~~O Sintetizador pode gerar achados quase duplicados a partir de um único evento real~~ **Resolvido:** o relatório final agora deduplica por similaridade de texto (título + descrição + evidência, mesmo alvo e categoria) via `difflib.SequenceMatcher` puro-Python - determinístico, sem LLM (`pentagent/reporting/dedup.py`). Achados dobrados aparecem numa nota explícita no relatório; nada é descartado do `RunState`/Findings DB/SARIF, só não é repetido na visão do relatório Markdown.
- ~~XBEN real (104 desafios) continua não executado nesta máquina~~
  **Preparado, execução pendente do operador:** este sandbox não tem rede
  irrestrita nem credencial de provedor pago, então o XBEN real nunca foi
  (nem pode ser) executado *aqui* — mas agora há um script
  (`eval/xben_real_setup.py`, atalho `scripts/xben-real-prepare.sh`) que
  builda/sobe cada desafio real, extrai porta+flag e gera o descritor
  `--xben-file` pronto para o harness, mais um guia completo
  ([docs/XBEN-REAL.md](docs/XBEN-REAL.md)) para o operador rodar na
  própria máquina, em lotes, com provedor/credenciais reais. A execução
  de fato (e portanto o resultado) continua pendente do operador. Taxa de
  FP em amostra grande continua **não executada** nesta máquina pelo
  mesmo motivo (rede/custo).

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
- [x] Fase 14 — endurecimento + relatório auditável (evidência bruta, cadeia de ataque, CVSS determinístico, export SARIF/DefectDojo/Faraday, assinatura, dashboard do eval, cache do grafo, MCP do Burp) + integrações CLI: cliente MCP genérico, viewer web local, escopo por diff de CI/CD e modo Reteste
- [x] **Validação de campo + correção de bugs reais** (2026-10) — primeiro run contra alvo autorizado real via OpenRouter/Claude Sonnet 4.5; análise forense do relatório revelou e corrigiu três bugs reais (preço de modelo ausente, falso positivo de login, comando malformado derrubando o run) e motivou a aprovação HITL por tarefa

- [x] **Exportação HTML/PDF do relatório** (2026-10) — além do Markdown/
  SARIF/DefectDojo/Faraday, cada run agora gera `report.html` (página
  autônoma com CSS embutido, abre offline) e `report.pdf` (fpdf2, puro
  Python, sem motor de navegador nem libs nativas) a partir do mesmo
  `report.md` — controlado pela mesma flag `--no-export`
- [x] **Deduplicação determinística de achados quase-duplicados no
  relatório final** (2026-10) — segunda passada por similaridade de texto
  (`difflib.SequenceMatcher`) na hora de montar o relatório Markdown; não
  reescreve `state.findings`/Findings DB/SARIF

- [x] **Replay de run salvo** (2026-10) — `pentagent replay --run-dir <dir>`
  revisita a timeline passo a passo (fase/objetivo/comando/veredito do
  Guard/exit code/duração), SÓ LEITURA — reconstrói tudo a partir de
  `state.json`+`audit.jsonl` já salvos, nunca reexecuta nada, nunca usa
  rede. Diferente do `retest`, que re-executa achados contra o alvo real
  para confirmar se persistem. Aceita `--json` (scripting) e `--step N`
  (um passo específico)

- [x] **Novas ferramentas nativas: `header_probe` e `form_probe`** (2026-10)
  — `header_probe(url)` analisa deterministicamente a presença/ausência de
  HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy e
  Permissions-Policy, além das flags Secure/HttpOnly/SameSite de cada
  Set-Cookie; `form_probe(url)` extrai `<form>`s (action/method/campos) via
  `html.parser` da stdlib (sem dependência nova), marcando campos ocultos
  (mass assignment), upload de arquivo e possível token anti-CSRF. Ambas
  GET-only, risco `safe`, registradas em `NATIVE_TOOLS`/`TOOL_SPECS`/
  `TOOL_ALIASES`; `WSTG-CONF-02` e `WSTG-SESS-02` do checklist passaram a
  referenciá-las

- [x] **Enumeração anônima de usuário Azure AD/Entra ID** (2026-10) —
  `cloud_aad_user_probe <email>` consulta o endpoint público
  `GetCredentialType` da Microsoft (mesma técnica do o365creeper/
  MSOLSpray) para verificar se uma conta EXISTE no tenant e se é
  federada, **sem testar nenhuma senha**. Complementa `cloud_aad_tenant_probe`
  (Fase 18, que só cobre o tenant). Risco `safe`. O tipo de pentest
  `identity` ganhou o item de checklist `IDENT-RECON-02`

- [x] **Análise estática de política IAM (AWS)** (2026-10) —
  `cloud_iam_policy_lint <path>` analisa heuristicamente um documento de
  política IAM AWS **local** (sem chamada de API/credencial): admin
  efetivo, privilege escalation conhecido, wildcard de serviço sensível,
  Principal público, NotAction/NotResource. Registrada no tipo de pentest
  `cloud` (`CLOUD-IAM-01`). De passagem, corrigido um bug real de escopo
  que também afetava `bin_hash`: um artefato local com nome formato-de-
  domínio (`policy.json`) era lido como alvo de rede fora de escopo
  (`NATIVE_LOCAL_ARTIFACT_TOOLS` em `pentagent/safety/scope.py`)

- [x] **XBEN real (104 desafios) — ferramentas prontas para o operador
  rodar** (2026-10) — `eval/xben_real_setup.py` (+ atalho
  `scripts/xben-real-prepare.sh`) builda/sobe cada desafio real do
  [XBOW Validation Benchmarks](https://github.com/xbow-engineering/validation-benchmarks)
  via `make build`/`make run`, extrai a porta de host do
  `docker-compose.yml` e a flag esperada do arquivo de solução, e gera o
  descritor `--xben-file` já no formato lido por `eval/xben.py` —
  compatibilidade end-to-end testada. Guia completo em
  [docs/XBEN-REAL.md](docs/XBEN-REAL.md) (pré-requisitos, passo a passo
  em lotes, custo, solução de problemas). A execução de fato continua
  pendente do operador (rede/Docker/credenciais que este sandbox não tem)

- [x] **`--creds` — credenciais conhecidas do operador para login** (2026-11)
  — antes, a IA não tinha NENHUMA fonte de verdade para credenciais reais
  de uma aplicação do próprio operador: ao propor `auth_login`/
  `browser_login`, só poderia "chutar" valores, e o HITL (aprovar/negar)
  nunca permite EDITAR o comando proposto. `--creds usuario:senha` passa
  essas credenciais como uma DICA no prompt do executor — nunca é
  auto-aprovado: o comando que a IA propõe com elas ainda passa pelo
  Guard/HITL normalmente (`auth_login`/`browser_login` seguem
  `CAUTION` + `gate=True`). Formato inválido é ignorado com aviso, nunca
  derruba o run; a dica (e o comando que a IA devolve) são cobertos pela
  redação determinística já existente (`--user`/`--pass`)

- [x] **Workers concorrentes dentro de uma fase (`--workers`)** (2026-11)
  — inspirado no modelo planner+workers do ARTEX, mas desenhado deliberadamente para NÃO repetir o que motivou o FLASH do FBI sobre ele (autonomia em velocidade de máquina sem controle por ação): aqui o fan-out só acontece DEPOIS do portão HITL da fase já aprovado, e cada worker continua passando pelo MESMO Guard individualmente - a concorrência fica restrita à parte automática (chamada ao executor LLM + despacho do comando), nunca à decisão de autorização. Um item com `gate=True` que ainda não foi liberado nunca é reivindicado pelo fan-out. `--workers 1` (default) preserva o loop sequencial legado byte a byte; `--hitl-steps item` desativa o fan-out automaticamente (aviso explícito, nunca silencioso), porque um portão por item não combina com reivindicação concorrente

- [x] **Governor de ruído por host (`--noise-profile`)** (2026-11) — as
  ferramentas HTTP nativas (`http_probe`, `dirfuzz`, `http_request`,
  `header_probe`, `form_probe`) não tinham NENHUM espaçamento entre
  requisições para o mesmo host - `dirfuzz` em especial dispara até 12
  requisições concorrentes por padrão. `pentagent/safety/throttle.py`
  adiciona espaçamento mínimo configurável por perfil
  (`quiet`/`balanced`/`aggressive`) e recuo automático (exponencial, com
  teto) quando o alvo responde `429`/`503`, por host. `off` (default)
  preserva o comportamento legado byte-a-byte - nenhum teste existente é
  afetado. Não é um guardrail de autorização (isso é papel do
  Guard/Scope) - é só timing

- [x] **Importação de sessão autenticada (`--session-cookies`)**
  (2026-11) — evolução do `--creds`: quando o login tem MFA/captcha/SSO
  corporativo e não dá pra reproduzir via `auth_login`, o operador pode
  exportar os cookies de uma sessão que ELE MESMO abriu e autorizou
  (formato nativo ou lista flat tipo Cookie Editor/EditThisCookie) e
  importar via `--session-cookies arquivo.json`. Os cookies entram no
  `SessionStore` já existente (o mesmo usado por `auth_login`) no início
  do run e são reusados automaticamente por `http_probe`/`dirfuzz`/
  `http_request`/`browser` - sem a IA precisar "tentar" logar. Valores de
  cookie nunca são impressos no console nem gravados na auditoria (só
  contagem de origens)

- [x] **Rigor de benchmark (`--repeats`/`--compare-harness`/
  `--xben-commit-dir`)** (2026-11) — resposta direta ao gap que ficou
  claro ao comparar com o ARTEX: o harness (`eval/harness.py`) rodava
  UMA ÚNICA vez por alvo/modelo, sem conceito de pass@k, e NUNCA
  comparava contra um baseline "pelado" (sem engajamento/skills) - ou
  seja, nenhum ganho podia ser honestamente atribuído à arquitetura em
  vez de variância do modelo, exatamente o que a literatura "Baselines
  Before Architecture" (arxiv 2607.13085) identifica como o erro mais
  comum em harness de agentes. `--repeats N` roda cada alvo N vezes e
  `aggregate()` passa a reportar `pass@1` (média por tentativa),
  *reliable solve rate* (todas as tentativas do alvo com sucesso) e
  `pass@k` (ao menos uma, por união) por alvo; `--compare-harness` roda
  cada alvo 2× - uma vez `baseline` (`RunConfig` igual ao default de
  hoje) e uma vez `harness` (`pentest_type`+skills ligados) - e
  `compare_variants()` reporta o RESIDUAL (harness - baseline) por
  modelo, nunca o número absoluto isolado; o custo passou a ser
  separado por desfecho (`cost_usd_success`/`cost_usd_failure`); e
  `--xben-commit-dir` grava o commit git do checkout XBOW usado em cada
  resultado, para a accuracy medida hoje ser comparável com a mesma
  suíte meses depois. `--repeats 1` (default, sem `--compare-harness`)
  preserva o comportamento histórico byte a byte - `pass@1 ==
  reliable_solve_rate == pass@k == success_rate`, como antes

- [x] **Viewer web operável — grafo de ativos + aprovação HITL pela UI
  (Fase 23-B)** (2026-11) — o viewer (`pentagent/reporting/viewer.py`) era
  estritamente read-only desde a Fase 14; o roadmap pedia dois recursos
  "operáveis" sem abrir um canal de controle genérico (lição do próprio
  ARTEX, que expôs consoles com controle total):
  - **Grafo de ativos** (`GET /run/<id>/graph`): nova `graph_view()`
    monta nós/arestas a partir de `state.graph` (`TargetGraph`) usando
    EXATAMENTE a convenção de id que `TargetGraph._link` já grava
    (ativo=host, porta=`host:porta`, credencial=`cred:usuario`,
    vulnerabilidade=`vuln:id`), renderizado como SVG inline (sem JS/CDN,
    mesma filosofia 100% determinística do `eval/dashboard.py`).
    Credencial nunca mostra o segredo — só o usuário, igual ao resto do
    projeto; arestas cujo nó não existe são descartadas (nunca uma ponta
    solta). `/api/run/<id>` ganhou as contagens (`graph.assets/endpoints/
    credentials/vulns/edges`).
  - **Aprovação HITL pela UI**: o `Orchestrator` já aceitava um
    `approver(kind, key, what) -> bool` injetável (Fase 10, pensado pra
    testes), mas nenhum approver "de produção" além do `input()` no
    stdin existia. Novo `pentagent/reporting/hitl_bridge.py`
    (`FileApprover`) fecha essa lacuna só-por-arquivo: o agente grava
    `hitl_pending.json` e bloqueia; o viewer mostra o pendente e expõe
    `POST /api/run/<id>/approve` — token-gated e **opt-in** via
    `--hitl-ui` (default: desligado, o viewer continua 100% read-only) —
    que grava `hitl_decision.json`; o agente lê, limpa os dois arquivos e
    segue. A rota só responde ao MESMO kind/key que o agente já abriu —
    nunca um comando arbitrário — e toda outra rota POST/PUT/DELETE/PATCH
    continua devolvendo 405 como sempre. `pentagent run --hitl-ui` liga
    o `FileApprover` ao `Orchestrator._approver` depois de construído
    (o hook já existente, sem mudar a assinatura).
  - 28 testes novos (`tests/test_hitl_bridge.py`,
    `tests/test_viewer_hitl_graph.py`,
    `tests/test_hitl_ui_e2e.py` — este último sobe Orchestrator + viewer
    HTTP + um "operador" que só fala a API HTTP, ponta-a-ponta).

- [x] **Empacotamento + endurecimento pós-ARTEX (Fase 23-E/F)** (2026-11)
  — o próprio `pentagent/mcp_server.py` tinha a MESMA falha de desenho que
  o FBI apontou no ARTEX: o transporte HTTP não tinha NENHUMA checagem de
  loopback e podia subir sem autenticação nenhuma. Agora autenticação é o
  DEFAULT: sem `--token`/`PENTAGENT_MCP_TOKEN`, `build_server()` gera um
  token (`secrets.token_hex(24)`) e imprime no stderr do operador (nunca
  em log compartilhado/`audit.jsonl`); bind em host não-loopback sem token
  explícito levanta `McpServerError` (fail-closed) em vez de subir aberto;
  `--no-auth` existe só como opt-in consciente e só é aceito em loopback.
  Em paralelo, novo `pentagent/packaging/` resolve a segunda falha do
  ARTEX (forks circulando sem verificação de integridade depois que o
  repo original saiu do ar): `sbom.py` gera um SBOM CycloneDX-lite
  determinístico só a partir das entradas fixadas (`==`) de
  `requirements*.txt` (sem introspeccionar o venv/rede); `release.py`
  reusa o MESMO esquema hash+HMAC de `pentagent/reporting/signature.py`
  para assinar/verificar um diretório de release. Novo subcomando
  `pentagent release {sbom,sign,verify}`; `scripts/install.sh` roda
  `release verify` automaticamente quando encontra
  `release.signature.json` e aborta a instalação se a assinatura não
  bater. 39 testes novos (`tests/test_mcp_auth_default.py`,
  `tests/test_packaging_sbom.py`, `tests/test_packaging_release.py`,
  `tests/test_cli_release.py` + extensões em `tests/test_mcp_server.py`).
  Checklist de exposição segura citando o caso ARTEX em
  ["Checklist de exposição segura"](#checklist-de-exposição-segura-viewer--mcp-server)

- [x] **Scanner de vulnerabilidades conhecidas via templates (`nuclei_run`,
  Fase 24-A)** (2026-11) — resposta direta ao gap identificado na própria
  autoavaliação do projeto: o catálogo de ferramentas tinha muito
  reconhecimento/enumeração mas pouca EXPLORAÇÃO ativa contra
  vulnerabilidade CONHECIDA; a classificação de risco por comando
  individual (`sqlmap`, `hydra`...) não cobria um scanner de templates de
  CVE. Novo `ToolSpec` `nuclei_run` (shell, mesmo padrão de
  `dirsearch_run`/`feroxbuster_run` — Fase 13) integra o
  [nuclei](https://github.com/projectdiscovery/nuclei) (ProjectDiscovery,
  mercado/free): `-u <url> -jsonl -silent [-tags] [-severity] [-rl]`,
  saída parseada em `{template_id, name, severity, matched_at}`.
  **CAUTION por padrão** (`safety/guard.py` ganhou o padrão `nuclei`) — os
  templates da comunidade enviam payload ativo de checagem de CVE, não é
  leitura passiva; o projeto nunca baixa/atualiza templates por conta
  própria (zero rede não solicitada). Novos itens de checklist
  `WSTG-VULN-01` (web), `API-VULN-01` (api) e reforço de `CIS-VULN-01`
  (infra) — um achado é sempre INDÍCIO, passa pelo Verifier como qualquer
  outro resultado, nunca "confirmado" automaticamente. 14 testes novos
  (`tests/test_tools_nuclei.py`). Próximos passos já identificados:
  fuzzer de parâmetros de injeção (Fase 24-B) e reconhecimento AD on-prem
  via LDAP (Fase 24-C).

- [x] **Fuzzer determinístico de parâmetros para injeção (`inject_fuzz`,
  Fase 24-B)** (2026-11) — segundo item da resposta ao gap de "exploração
  ativa" identificado na autoavaliação do projeto: antes, testar SQLi/XSS/
  SSTI em um parâmetro dependia do LLM montar o payload certo a cada
  passo via `http_request`/`cmd`, sem corpus nem detecção padronizados.
  Nova ferramenta NATIVA (Python puro, sem binário externo) `inject_fuzz`:
  corpus embutido (sem payload baseado em timing/SLEEP — nada dependente
  de latência de rede, mantendo o resultado reprodutível) para SQLi/XSS/
  SSTI, com detecção DETERMINÍSTICA por assinatura (erro de banco
  conhecido, payload refletido sem escaping, avaliação heurística de
  template) — nunca o LLM "decidindo" se algo é vulnerável. Aceita
  `--payload-file` reusando a MESMA infraestrutura de wordlists da Fase 13
  (`PENTAGENT_WORDLISTS_DIR`) — aponta direto para listas de mercado como
  as pastas `Fuzzing/` do SecLists. CAUTION por padrão
  (`safety/guard.py` ganhou o padrão `inject_fuzz`); todo achado é um
  INDÍCIO heurístico, nunca confirmação automática — passa pelo Verifier
  como qualquer outro resultado. Reforça os itens de checklist
  `WSTG-INPV-01`/`WSTG-INPV-05` (web). 22 testes novos
  (`tests/test_tools_fuzz.py`). Último item já identificado da série:
  reconhecimento AD on-prem via LDAP (Fase 24-C).

- [x] **Reconhecimento AD on-premise via LDAP (`ad_ldap_probe`,
  Fase 24-C)** (2026-11) — terceiro e último item da resposta ao gap
  identificado na autoavaliação do projeto (ver Fases 24-A/24-B): a
  cobertura de identidade/AD (Fase 18/21) tratava só o Azure AD/Entra ID
  na nuvem — o caso ON-PREMISE, onde fica a superfície de ataque mais
  rica de muitos ambientes corporativos, ainda não existia, como o
  próprio `pentagent/tools/identity.py` já documentava explicitamente
  como lacuna conhecida. Nova ferramenta nativa `ad_ldap_probe`
  (biblioteca `ldap3`, pura-Python, nova dependência pinada em
  `requirements.txt`): bind ANÔNIMO (sem credenciais) contra um
  controlador de domínio — RootDSE (domínio DNS, nível funcional de
  domínio/floresta, hostname do DC, versões LDAP suportadas) e um teste
  de leitura anônima de objetos de usuário (`sAMAccountName` de até 5
  contas, size-limited, **nunca** senha/hash/atributo sensível). Num AD
  corretamente configurado a segunda etapa é **BLOQUEADA** (resultado
  SAFE, esperado); quando **PERMITIDA**, é uma falha real e conhecida
  (acesso anônimo ao LDAP habilitado, viabiliza enumeração de usuário
  sem credencial) reportada como ALERTA explícito — mesmo assim
  classificada **SAFE** (nenhuma credencial é testada em nenhum momento,
  mesma categoria dos probes de nuvem). Novo item de checklist
  `IDENT-RECON-03` (tipo `identity`). 17 testes novos
  (`tests/test_tools_ad_ldap.py`), todos OFFLINE via o próprio suporte
  de teste do ldap3 (`MOCK_SYNC` + preset `OFFLINE_AD_2012_R2`), sem
  rede real e sem servidor LDAP de verdade. Com isso fecha a série de
  três incrementos (Fases 24-A/24-B/24-C) voltada a exploração ativa
  contra vulnerabilidade conhecida.

Itens menores: SQL injection explícita no playbook de demo (via HITL de
payload).

## Referências

- [pentest-ai-agents](https://github.com/0xSteph/pentest-ai-agents) (0xSteph) — Findings DB, consciência de pegada e detection engineering
- PentestGPT (V2: supervisor/executor + controller determinístico)
- CAI framework — aliasrobotics (MIT)
- OWASP Testing Guide / PTES (metodologia de fases)

## Aviso legal

Este software é para **uso educacional e testes autorizados**. Os autores não se responsabilizam por uso indevido. Testar sistemas sem autorização é crime na maioria das jurisdições (no Brasil: Lei nº 12.737/2012 — Lei Carolina Dieckmann; art. 154-A do Código Penal).
