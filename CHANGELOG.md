# Changelog

Todas as mudanças relevantes deste projeto são registradas aqui.
O formato segue [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/)
e o projeto adota [Versionamento Semântico](https://semver.org/lang/pt-BR/).

## [Não lançado]

### Adicionado

- **Fase 13 — ferramentas de mercado e wordlists externas**: enumeração de
  conteúdo com **`dirsearch`** e **`feroxbuster`** (ambos free) como `ToolSpec`
  tipadas — `dirsearch_run` e `feroxbuster_run` (risco `SAFE`, pegada
  `moderate`), com builders que geram comandos determinísticos e parsers
  tolerantes (`parse_dirsearch`, `parse_feroxbuster`). Aliases `dirsearch` e
  `feroxbuster` resolvem para os nomes canônicos.
- **Wordlists externas (SecLists)**: variável `PENTAGENT_WORDLISTS_DIR` resolve
  nomes de wordlist dentro de uma raiz autorizada; o parâmetro `wordlist`
  (novo em `dir_fuzz`, `dirsearch_run` e `feroxbuster_run`) aceita nome ou
  caminho direto. Validações: bloqueio de metacaracteres de shell, contenção
  contra *path traversal* (`realpath`) e `ToolValidationError` em falha.
- **Escopo ciente de wordlists**: em `pentagent/safety/scope.py`, o valor do
  argumento de wordlist (`-w`/`--wordlist`/`--wordlists`/`--wordlist-path`) é
  removido do texto antes da extração de hosts (`URL_ONLY_SCOPE_TOOLS` +
  `_WORDLIST_ARG_RE`), evitando falso positivo de "fora do escopo" em nomes de
  arquivo como `common.txt`, sem relaxar a checagem de URL/IP/domínio.
- **`dir_fuzz` nativo reforçado**: `dirfuzz(base_url, ..., wordlist=None)` funde
  a wordlist embutida com a externa (dedup preservando a ordem); `_run_dirfuzz`
  extrai `--wordlist "..."` do comando e o repassa.
- **Testes**: `tests/test_tools_market.py` (30 testes) cobrindo resolução/carga
  de wordlist, rejeição de injeção e de fuga de raiz, builders/parsers
  (dirsearch, feroxbuster e dir_fuzz) e escopo/guard/aliases. Suíte total: **276
  testes**.
- **Documentação**: `docs/FERRAMENTAS-MERCADO.md` (uso das ferramentas de mercado
  e wordlists externas) e `docs/REVISAO-CLAUDE.md` (prompt pronto para revisão
  crítica do projeto por outra IA).
- **Infra de qualidade e CI**: workflow único do GitHub Actions
  (`.github/workflows/ci.yml`) com job de lint (ruff) + matriz de testes
  (Python 3.10–3.13), cobertura mínima de 75% e artefato `coverage.xml`;
  `pyproject.toml` com configuração de ruff/pytest/coverage; `Makefile`
  (`install`, `test`, `lint`, `cov`, `demo`, `lab`, `verify`, `clean`).
- **Imagem Docker**: `Dockerfile` (base `python:3.12-slim`, usuário sem
  privilégios, diretórios `runs/artifacts/engagements` graváveis) e
  `.dockerignore` que mantém `.env`, bancos, `runs/` e artefatos **fora** da imagem.
- **Dependências reproduzíveis**: `requirements.txt` com versões fixadas (`==`)
  e `requirements-dev.txt` (runtime + `pytest`, `pytest-cov`, `ruff`).
- **Documentação**: `docs/MODELOS.md` (provedores, modelos, roteamento por
  papel e custos), `CONTRIBUTING.md`, `SECURITY.md` e este `CHANGELOG.md`.

### Alterado

- Limpeza de lint: **31 avisos do ruff** (`E9`/`F`) zerados, incluindo imports
  não usados em `pentagent/`, `eval/` e `tests/`. As reexportações públicas de
  `pentagent.tools.base` (`parse_output`, `build_command`,
  `ToolValidationError`) foram preservadas de forma explícita (`X as X`), sem
  quebrar consumidores como o `orchestrator`.
- `scripts/install.sh` passou a instalar `requirements-dev.txt` (runtime + dev),
  permitindo rodar a suíte logo após a instalação.
- README, `docs/COMO-USAR.md` e `docs/ESTRUTURA.md` atualizados para a Fase 13
  (ferramentas de mercado, `PENTAGENT_WORDLISTS_DIR`, contagem de testes
  246 → 276 e roadmap).

### Corrigido

- Nada até o momento.

## [0.1.0] — 2026-10-08

Primeira versão funcional: pipeline completo de agente de pentest com controle
determinístico (fases 1 a 12 do ROADMAP). Fase 0 (base de VPS/CI) foi concluída
junto com esta entrega.

### Adicionado

- **Núcleo do agente**: orquestrador com 5 fases (`recon`, `enumerate`, `test`,
  `exploit`, `verify`), loop passo a passo, stop conditions e **stall guard**
  (controller determinístico assume após 3 decisões sem progresso).
- **Guardrails**: escopo obrigatório por allowlist (`safety/scope.py`), guard de
  risco `SAFE`/`CAUTION`/`BLOCKED` (`safety/guard.py`), kill switch por
  `kill.flag` e trilha de auditoria (`audit.jsonl` + `transcript.log`).
- **HITL**: aprovação humana por comando (`interactive`/`auto`) e gates de
  validação por etapa (`--hitl-steps off|phase|item`).
- **Roteamento de modelo por papel** (Fase 1): `config/roles.yaml`
  (supervisor/executor/synth/verifier) com precedência por variáveis de ambiente.
- **Verifier independente** (Fase 2): validação de achados com evidência pareada
  (baseline vs. exploit) e taxa de false positive.
- **Camada de ferramentas tipadas** (Fase 3): `ToolSpec` com schema, validação,
  `build_command` e parsers — `http_probe`, `dirfuzz`, `http_request`, `nmap`,
  `sqlmap`, `auth_login`, `browser`, `search_exploit` etc.
- **Memória estruturada** (Fase 4): grafo do alvo (`TargetGraph`) com ativos,
  portas, endpoints, credenciais, sessões, vulnerabilidades e arestas.
- **RAG + MITRE** (Fase 5): índice BM25 **offline** (`search_exploit`) e
  mapeamento achado → técnica ATT&CK / kill-chain.
- **Auth/sessão + browser** (Fase 6): login, reuso de sessão e navegação em SPAs.
- **MCP server** (Fase 7): `pentagent mcp --transport stdio|http`, tools
  `start_run`, `get_report`, `list_findings`, `kill_run`, `list_runs`.
- **Harness de avaliação** (Fase 8): `python -m eval run --suite web --models ...`
  com cobertura, taxa de FP, passos, tempo e nº de chamadas LLM.
- **Tipos de pentest + checklist modelo** (Fase 10): `web`, `api`, `mobile`,
  `ai`, `infra` com checklists OWASP/PTES/MITRE e escopo estruturado
  (allowlist + denylist).
- **Engajamento, pegada e detecção** (Fase 11): `EngagementStore` (SQLite,
  credenciais só como hash), nível de ruído por ferramenta e geração
  determinística de regras Sigma / Splunk SPL / KQL.
- **Tipos customizados, edição de checklist e binários** (Fase 12):
  `types list|show|new|validate|add-item|rm-item`, perfil `binary` e ferramentas
  `bin_info`, `bin_strings`, `bin_symbols`, `bin_disasm`, `bin_harden`,
  `bin_hash` com allowlist de artefatos (`PENTAGENT_ARTIFACTS_DIR`).
- **Provedores LLM**: OpenAI, OpenRouter, Groq, Ollama, LM Studio, Anthropic
  (direto) e `mock` (determinístico, offline, usado no CI).

### Testes

- 246 testes (`python -m pytest -q`), **todos verdes**, com cobertura global de
  ~77% (com *branch coverage*) sobre `pentagent/`.
