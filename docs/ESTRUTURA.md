# Estrutura do projeto

```
AI-Driven_PentAgent/
│
├── README.md                 # entrada do repositório (visão geral + links)
├── LICENSE                   # MIT (com atribuição ao curso)
├── requirements.txt          # dependências Python
├── .env.example              # modelo de credenciais (copie para .env)
├── .gitignore
├── conftest.py               # configuração do pytest
│
├── docs/                     # documentação
│   ├── COMO-FUNCIONA.md      # arquitetura, loop, guardrails e melhorias
│   ├── COMO-USAR.md          # guia passo a passo de uso
│   ├── DEPLOY.md             # passo a passo: VPS e qualquer máquina
│   ├── ESTRUTURA.md          # este arquivo (mapa do projeto)
│   ├── FERRAMENTAS-MERCADO.md# dirsearch/feroxbuster + wordlists externas (Fase 13)
│   ├── ANALISE-GRAPH-OF-AGENTS.md # análise crítica do desenho multiagente
│   ├── GRAU-DE-LIBERDADE.md  # limites de autonomia da IA vs. controle determinístico
│   ├── MODELOS.md            # provedores, modelos e custo
│   ├── POSICIONAMENTO.md     # posicionamento do produto/público-alvo
│   ├── PROMPT-ARQUITETURA.md # prompt para gerar os DIAGRAMAS de arquitetura
│   ├── PROMPT-DOCUMENTACAO.md # prompt (com contexto do sistema) para gerar a documentacao completa
│   ├── REVISAO-CLAUDE.md     # prompt pronto para revisão por outra IA (histórico, fases 1-13)
│   ├── REVISAO-CLAUDE-FASE15.md # resumo de status ATUAL para revisão externa (substitui o acima)
│   ├── PLANO-P2.md           # plano de design da PRIORIDADE 2 (MCP client / alvo por spec)
│   ├── PLANO-P5.md           # plano de design da PRIORIDADE 5 (modo de reteste)
│   ├── SKILLS.md             # skills externas: importar/atualizar/desabilitar/auditar
│   ├── ROADMAP.md            # plano de evolução por fases
│   └── (mapa completo nesta árvore)
│
├── config/                   # configuração (não-secreta)
│   └── roles.example.yaml    # roteamento de modelo por papel (Fase 1)
│
├── scripts/                  # automação de instalação/execução
│   ├── install.sh            # instala dependências em Linux/macOS
│   ├── run-lab.sh            # sobe o lab em background
│   ├── verify.sh             # valida a instalação (roda a demo + testes)
│   └── pentagent-lab.service # unit systemd do lab (VPS)
│
├── eval/                     # harness de avaliação (Fase 8 + Fase 15)
│   ├── README.md             # uso, tipos de alvo, métricas, FP rotulado, custo
│   ├── suites.py             # alvos fixos (lab/url/docker) + achados esperados
│   ├── docker_target.py      # sobe/derruba alvo Docker (docker run / compose)
│   ├── xben.py               # benchmark XBEN/XBOW (flag FLAG{...} + scoring)
│   ├── xben_real_setup.py    # prepara o XBEN REAL (104 desafios) p/ rodar fora do sandbox (Fase 21)
│   ├── harness.py            # executa N modelos e calcula métricas
│   ├── run.py                # CLI: list | run | fp-sample | dashboard
│   ├── fp_sample.py          # taxa de falso-positivo com amostra ROTULADA (P2.3)
│   ├── dashboard.py          # HTML auto-contido (cobertura/FP/tokens/custo)
│   └── results/              # artefatos versionados (md/csv/json) das avaliações
│
├── benchmarks/               # descritores de alvo/desafio (--suite-file/--xben-file)
│   ├── README.md             # schema do descritor + regra de scoring
│   ├── xben.yaml             # formato XBEN (XBOW): template + desafio offline
│   ├── xben-real.yaml        # (gerado) descritor do XBEN real - ver docs/XBEN-REAL.md
│   └── alvos.yaml            # alvos próprios (url/docker) — template
│
├── pentagent/                # pacote principal (código do agente)
│   ├── __init__.py           # versão do pacote
│   ├── __main__.py           # entrypoint: python -m pentagent
│   ├── cli.py                # comandos: run, report, lab, demo
│   ├── llm.py                # LLMClient (OpenAI-compat + Anthropic) e MockClient
│   ├── memory.py             # RunState/Finding: estado persistente + projeção
│   ├── orchestrator.py       # controller determinístico (loop + stall guard)
│   ├── supervisor.py         # papel SUPERVISOR (escolhe a próxima tarefa)
│   ├── executor.py           # papel EXECUTOR + SINTETIZADOR (parsers)
│   ├── reporting/
│   │   ├── report.py         # gerador do relatório markdown
│   │   └── detections.py     # MITRE ATT&CK -> Sigma/SPL/KQL (Fase 11)
│   ├── engagements/
│   │   ├── profiles.py       # tipos de pentest + checklists (Fase 10) e gestão de tipos customizados (Fase 12)
│   │   ├── scope_file.py     # escopo estruturado allowlist/denylist (Fase 10)
│   │   └── store.py          # SQLite persistente por engajamento (Fase 11)
│   ├── safety/
│   │   ├── scope.py          # allowlist de alvos (escopo)
│   │   ├── guard.py          # veredito SAFE/CAUTION/BLOCKED + HITL
│   │   └── audit.py          # auditoria JSONL + transcript
│   ├── tools/
│   │   ├── __init__.py       # catálogo + dispatch
│   │   ├── base.py           # contrato de ferramenta + shell genérico + bin_hash
│   │   ├── spec.py           # ToolSpec: ferramentas tipadas, pegada (noise) e binário (Fases 3/11/12)
│   │   └── http.py           # http_probe e dirfuzz (nativas, httpx)
│   └── skills/               # skills externas (metodologia consultiva)
│       ├── registry.py       # carga: manifesto, hash, kill switch, resumo
│       ├── selector.py       # seletor determinístico (relevância + fase)
│       ├── compat.py         # skill -> ferramentas reais do catálogo
│       ├── context.py        # bloco delimitado + scan de manipulação
│       ├── importer.py       # vendoriza fonte externa por tag/commit
│       ├── frontmatter.py    # parser tolerante de frontmatter
│       ├── model.py          # Skill/SkillCompat/RegistryError + sha256
│       └── vendor/           # conteúdo pinado + manifest.json (proveniência)
│
├── prompts/                  # prompts sobrescrevíveis (mesmo nome = override)
│   ├── supervisor.md
│   ├── executor.md
│   └── synth.md
│
├── lab/                      # laboratório vulnerável (por design, só localhost)
│   ├── app.py                # app stdlib (porta 8008) sem Docker
│   ├── docker-compose.yml    # alternativa: Juice Shop na 3000
│   ├── lab.db                # SQLite (gerado no 1º uso)
│   └── files/                # arquivos semeados (segredo, notas, chave)
│
├── tests/                    # testes automatizados
│   ├── test_guardrails.py    # escopo, guard, kill switch, parsers
│   ├── test_e2e.py           # pipeline completo (auto, dry, stall guard)
│   ├── test_binary_fase12.py # análise de binário/artefato (Fase 12)
│   ├── test_tools_market.py  # dirsearch/feroxbuster + wordlists (Fase 13)
│   └── test_p44_skills.py    # skills externas: registry/seletor/compat/CLI
│
└── runs/                     # artefatos gerados por execução (não versionar)
    └── <run_id>/
        ├── report.md         # relatório do run
        ├── state.json        # estado persistente
        ├── audit.jsonl       # trilha de auditoria
        └── transcript.log    # log bruto das chamadas
```

## Onde mexer para cada objetivo

| Quero... | Arquivo |
|---|---|
| mudar o critério de escolha de tarefa da IA | `prompts/supervisor.md` |
| mudar como a IA propõe comandos | `prompts/executor.md` |
| mudar como os achados são extraídos | `prompts/synth.md` |
| adicionar/ajustar regras de risco | `pentagent/safety/guard.py` |
| mudar a política de escopo | `pentagent/safety/scope.py` |
| adicionar uma ferramenta nativa | `pentagent/tools/http.py` + `tools/__init__.py` |
| mudar o formato do relatório | `pentagent/reporting/report.py` |
| ajustar o loop / stop conditions | `pentagent/orchestrator.py` |
| mudar a persistência/memória por engajamento | `pentagent/engagements/store.py` |
| ajustar níveis de pegada (noise) das ferramentas | `pentagent/tools/spec.py` |
| ajustar regras de detecção (Sigma/SPL/KQL) | `pentagent/reporting/detections.py` |
| criar/editar tipos de pentest e checklists | `config/pentest-types/` + `pentagent/engagements/profiles.py` (CLI `types new/add-item/rm-item`) |
| adicionar ferramentas de análise de binário/artefato | `pentagent/tools/spec.py` + `pentagent/safety/scope.py` |
| usar/ajustar ferramentas de mercado (dirsearch/feroxbuster) ou wordlists externas | `pentagent/tools/spec.py` + `pentagent/safety/scope.py` (ver `docs/FERRAMENTAS-MERCADO.md`) |
| rotear modelo por papel (planejado) | `config/roles.example.yaml` + `pentagent/config.py` |
| adicionar/atualizar/desabilitar skills externas | `pentagent/skills/` (CLI `skills import/list/show/verify`; ver `docs/SKILLS.md`) |
| mudar a relevância/teto da seleção de skills | `pentagent/skills/selector.py` (`MIN_SCORE`, `MAX_SKILLS`, política v1) |
| mudar o mapeamento skill -> ferramentas | `pentagent/skills/compat.py` |
| mudar o texto/limites do bloco consultivo | `pentagent/skills/context.py` (preâmbulo, caps, `SKILL_SYSTEM_RULE`) |
| preparar/rodar o XBEN real (104 desafios) fora do sandbox | `eval/xben_real_setup.py` + `scripts/xben-real-prepare.sh` (ver `docs/XBEN-REAL.md`) |

## Regras de organização

- **`runs/` nunca é versionado** (está no `.gitignore`): contém dados de execução.
- **`artifacts/`** guarda artefatos locais (binários) para análise; restringível
  por `PENTAGENT_ARTIFACTS_DIR`. Templates de tipo em **`config/pentest-types/`**.
- **`prompts/*.md` é a fonte viva** dos prompts; os defaults embutidos no código
  são idênticos e servem de _fallback_.
- **`lab/` é intencionalmente vulnerável** — não use padrões daqui em produção.
- **`benchmarks/`** guarda os **descritores de alvo/desafio** usados por
  `--suite-file`/`--xben-file` (versionados, sem segredos); as evidências de cada
  avaliação ficam em `eval/results/`.
- **`.env` nunca é versionado**; use `.env.example` como modelo.
