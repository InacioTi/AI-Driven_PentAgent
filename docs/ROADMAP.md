# ROADMAP — Evolução do AI-Driven PentAgent

Plano de implementação **em fases**, ordenado por dependência e valor.
Cada fase tem: objetivo, passos concretos, critério de aceite e nota de VPS.
Regra de ouro: **não avance de fase sem a anterior verde nos testes.**

> Fonte da metodologia: curso *AI-Driven Pentest* (base) + estado da arte
> 2026 (Excalibur/arXiv 2602.17622, XBOW, PentestGPT, AutoSec-Agent,
> survey de LLM-pentest 2026). O objetivo é ir **além** do curso.

---

## Visão geral das fases

| # | Fase | Valor | Esforço | Depende de |
|---|---|---|---|---|
| 0 | Preparar base para VPS + PR/CI ✅ | alto | baixo | — |
| 1 | Roteamento de modelo por papel | alto | baixo | 0 |
| 2 | Validador independente (Verifier) | **máximo** | médio | 1 |
| 3 | Ferramentas tipadas (Tool & Skill Layer) | **máximo** | alto | 0 |
| 4 | Memória estruturada (grafo do alvo) | alto | médio | 3 |
| 5 | RAG de exploração + mapeamento MITRE | médio | médio | 3 |
| 6 | Auth/sessão + browser (SPAs) | alto | alto | 3 |
| 7 | MCP server (expor o agente) | médio | baixo | 0 |
| 8 | Harness de avaliação próprio | alto | médio | 2,3 |
| 10 | Tipo de pentest + checklist modelo + HITL | alto | médio | 3 |
| 11 | Memória de engajamento + pegada + detecção | alto | médio | 4,5,10 |
| 12 | Tipos customizados + edição de checklist + binários | alto | médio | 10,11 |

Ordem recomendada de execução: **0 → 1 → 2 → 3 → 4 → 5 → 7 → 6 → 8**.
(7 antes de 6 porque é barato e destrava integração com IDEs.)

---

## Fase 0 — Base para VPS + CI  ✅ CONCLUÍDA

**Objetivo:** garantir que o projeto roda reproduzível no VPS e que toda
mudança passa pelos testes antes de ir para produção.

Passos:
1. Criar `config/roles.yaml` (ver Fase 1) e ler via `pentagent/config.py`. ✅
2. Adicionar `Makefile` ou `scripts/` com: `install`, `test`, `run`, `deploy`. ✅
   (`Makefile` com `install/test/lint/cov/demo/lab/verify/clean` + `scripts/install.sh`)
3. Criar `.github/workflows/ci.yml` (ou GitLab CI) rodando `pytest -q`. ✅
4. Fixar versões em `requirements.txt` (hoje usa `>=`; use `==` no lock). ✅
   (`requirements.txt` fixado em `==` + `requirements-dev.txt` para teste/lint)
5. `DEPLOY_VPS.md` já existe — adicionar seção "atualizar deploy" (`git pull` + restart systemd). ✅
   (ver `docs/DEPLOY.md`)
6. Secrets do VPS via `systemd EnvironmentFile` (não `.env` solto em serviço). ✅

**Entregas de apoio** (além dos passos): `pyproject.toml` (ruff/pytest/coverage),
`Dockerfile` + `.dockerignore` (imagem sem privilégios, sem segredos) e
`docs/MODELOS.md` (provedores/modelos).

Critério de aceite: `pytest -q` verde no CI; deploy repetível só com `git pull`.
Status: **246 testes verdes**, lint (ruff `E9`,`F`) limpo, cobertura 77%
(branch, piso do CI em 75%) e matriz Python 3.10–3.13 no GitHub Actions.
VPS: usar usuário `pentest`, `.env` `chmod 600`; nada além do SSH exposto.

---

## Fase 1 — Roteamento de modelo por papel

**Objetivo:** supervisor, executor e sintetizador usam modelos diferentes
(qualidade onde importa, custo onde é volume).

Passos:
1. Criar `pentagent/config.py` com dataclass `RolesConfig`
   (`supervisor`, `executor`, `synth`, `verifier`), lida de
   `config/roles.yaml` **ou** variáveis de ambiente
   (`PENTAGENT_MODEL_SUPERVISOR=...`).
2. `RunConfig` passa a aceitar `role_models: dict[str, str]` e
   `role_providers: dict[str, str]`.
3. Em `orchestrator.py`, trocar `self.llm` único por `self.llm_for(role)`
   com cache de clientes (1 cliente por provedor).
4. Manter `--provider/--model` como **default** para todos os papéis
   (compatibilidade retroativa).
5. Atualizar `_synthesize`, loop do supervisor e executor para usar o
   cliente do papel; registrar o modelo usado no evento de auditoria
   `llm_call` (já existe campo? senão, adicionar).

Exemplo de `config/roles.yaml`:
```yaml
supervisor: { provider: anthropic, model: claude-opus-5.5 }
executor:   { provider: openrouter, model: deepseek/deepseek-v4.1-flash }
synth:      { provider: openrouter, model: deepseek/deepseek-v4.1-flash }
verifier:   { provider: anthropic, model: claude-sonnet-5.5 }
```

Critério de aceite: um run usa modelos distintos por papel (visível no
`audit.jsonl`); teste novo `test_role_routing` com 2 mocks confirma o roteamento.
VPS: só trocar as variáveis de ambiente do serviço; sem mudança de código.

---

## Fase 2 — Validador independente (Verifier)  ★ prioridade máxima

**Objetivo:** nenhum achado é `confirmado` sem um validador independente
(re-executa o POC / checa a evidência). Resposta arquitetural à alucinação.

Passos:
1. Novo papel `pentagent/verifier.py` (`VERIFIER_SYSTEM`) — recebe o achado
   candidato + a evidência e devolve `{ "reproducible": bool, "confidence":
   float, "counterevidence": str }`.
2. Nova regra determinística em `safety/verify.py`: para achados HTTP,
   **re-executar** a requisição e comparar com a baseline (código de
   status/corpo/header). Reusar o padrão de "preservar evidência pareada".
3. Em `_synthesize`: todo achado nasce `status="candidato"`. Só vira
   `confirmado` se `verify()` aprovar; senão fica `precisa_validacao`.
4. Evento de auditoria `verify` (achado, veredito, evidência pareada).
5. Relatório: seção separada para "não confirmados / precisam validação".
6. Guardar os artefatos de evidência (baseline + exploit) em
   `runs/<run_id>/evidence/<F-id>/`.

Critério de aceite: teste `test_verifier_rejects_fake_finding` (achado sem
evidência real não fica `confirmado`); teste `test_verifier_confirms_real`
(raciocínio do lab vira `confirmado`).
VPS: validação de HTTP é leve; browser (Fase 6) é o único pesado.

---

## Fase 3 — Ferramentas tipadas (Tool & Skill Layer)  ★ prioridade máxima

**Objetivo:** eliminar as falhas "Type A" (guia errado/flags erradas/parse
ruim) com interfaces tipadas e schema explícito, em vez de shell genérico.

Passos:
1. Definir `pentagent/tools/base.py` já existe — evoluí-lo para um
   `ToolSpec` com `name`, `params_schema` (dataclass/pydantic),
   `risk`, `preconditions`, `postconditions`, `parse(output)->dict`.
2. Implementar tools tipadas, cada uma com validação de argumentos ANTES de
   montar o comando:
   - `nmap_scan(host, ports, profile)` (profile ∈ safe|full|syn)
   - `http_request(method, url, headers, body, follow)` (nativa httpx)
   - `dir_fuzz(base, wordlist, extensions, threads)`
   - `sqlmap_run(url, param, technique, level)` (CAUTION, via HITL)
   - `auth_login(url, user_field, pass_field, creds)` (Fase 6)
3. `dispatch()` resolve por `ToolSpec`, não por string de shell. O `cmd`
   genérico continua, mas vira *fallback* e sempre CAUTION/AUTO conforme risco.
4. `catalog_text()` passa a gerar o catálogo a partir dos `ToolSpec`
   (nome + params + risco + exemplo), injetado em **supervisor e executor**.
5. `parse()` estruturado (nmap XML `-oX`, httpx → dict) alimenta a memória
   (Fase 4), não só texto.
6. Testes: para cada tool, validar rejeição de argumento inválido e parsing.

Critério de aceite: `test_tools_typed` monta comando correto e rejeita
argumentos fora do schema; o agente não emite `nmap` com flag inválida.
VPS: nmap já instalado; tools nativas não dependem de binário.

---

## Fase 4 — Memória estruturada (grafo do alvo)

**Objetivo:** o agente lembra de ativos, credenciais, endpoints e estados —
não reprojeta só digests de texto.

Passos:
1. Novo módulo `pentagent/knowledge.py` com `TargetGraph`:
   `assets[]`, `endpoints[]`, `credentials[]`, `sessions[]`, `vulns[]`,
   `edges[]` (host→serviço→endpoint→vuln).
2. Serde em `state.json` (retrocompatível: ler formato antigo e migrar).
3. Todos os `parse()` da Fase 3 escrevem no grafo.
4. `project()` do supervisor passa a incluir um **resumo do grafo**
   comprimido (relevance-aware: só o relevante para a fase atual).
5. `merge_findings` passa a deduplicar por (tipo, alvo, parâmetro).
6. Log de credenciais obtidas → reuso em fases seguintes (não re-testar login).

Critério de aceite: teste em que o agente autentica (Fase 6) e depois **usa a
sessão** numa fase seguinte sem relogar.
VPS: puramente CPU/RAM leve (JSON), sem mudança de infra.

---

## Fase 5 — RAG de exploração + mapeamento MITRE

**Objetivo:** aumentar relevância/valor: buscar conhecimento (CVE/PoC) e
classificar achados.

Passos:
1. `pentagent/knowledge/` com índice local (BM25/embeddings) sobre
   writeups/PoCs/CVE (SQLite + `sqlite-vec` ou FAISS).
2. Tool `search_exploit(query)` (SAFE, retrieval) para o executor.
3. Mapear cada achado → técnica **MITRE ATT&CK**; incluir no relatório.
4. Relatório: kill-chain + cobertura por técnica (visão de negócio).
5. Manter fontes offline por padrão (VPS sem internet opcional).

Critério de aceite: relatório traz coluna MITRE; `search_exploit` retorna
k resultados com fonte citada.
VPS: índice em disco (~1 GB); construível no deploy, sem GPU.

---

## Fase 6 — Auth/sessão + browser (SPAs)  ✅ CONCLUÍDA

**Objetivo:** tratar autenticação, sessão e apps modernas (React/FastAPI).

Passos:
1. Tool `auth_login` que detecta form, faz POST, guarda cookies no grafo.
2. Injetar cookies/headers de sessão em `http_request` e `dir_fuzz`.
3. `browser` (Playwright) para SPAs: novo backend opcional
   (`PENTAGENT_BROWSER=playwright`).
4. No VPS: `python -m playwright install --with-deps chromium` no deploy
   (Baixa ~150 MB; declarar no install.sh/systemd).
5. Modo headless por padrão; sem exportar display.

Critério de aceite: contra o lab, o agente loga em `/admin`, mantém sessão
e acessa recurso autenticado; teste com app SPA (fixture) passa.
VPS: único passo com dependência de sistema (libs do Chromium) — documentar.

### Status: CONCLUÍDA

Implementado:
- `pentagent/tools/session.py` — `SessionStore` (singleton `SESSION`):
  `add`/`headers_for`/`cookies_for`/`hydrate`/`clear`, chave canônica por
  **origem** (`scheme://host:port`).
- `pentagent/tools/auth.py` — `auth_login` (detecta form, POST, captura
  `Set-Cookie`, `--check`), `parse_auth_login`.
- Injeção automática de sessão em `http_probe`/`http_request`/`dirfuzz`
  (header explícito sempre prevalece sobre o cookie da sessão).
- `pentagent/tools/browser.py` — `browser` (render + extração de rotas de API)
  e `browser_login` (Playwright quando disponível; fallback **static**
  determinístico: form HTML ou endpoint JSON de login detectado no JS).
  Backend: `PENTAGENT_BROWSER` = `auto`|`playwright`|`static`
  (`PENTAGENT_BROWSER_HEADLESS=0` abre janela).
- Grafo do alvo: `sessions`/`credentials` persistidos (chave por origem),
  rotas de SPA viram `endpoints`; reuso automático nas fases seguintes.
- Guard: `auth_login` e `browser_login` = **CAUTION** (submissão de
  credenciais exige aprovação humana); `browser` = SAFE.
- Fixture SPA no lab: `/app`, `/static/app.js`, `POST /api/login`,
  `GET /api/data` (exige cookie `sessao=admin_ok`).
- Testes: `tests/test_auth_session.py` (20) + `tests/test_browser_spa.py` (21).

Nota Playwright: **opcional**. Sem ele, o agente degrada para o backend
`static` e informa o motivo no resultado; nunca falha em silêncio.
Em VPS, instalar só se quiser render JS real:
`pip install playwright && python -m playwright install --with-deps chromium`.

---

## Fase 7 — MCP server  ✅ CONCLUÍDA

**Objetivo:** expor o agente como servidor MCP para IDEs (Claude Code,
Cursor, etc.) e permitir consumir MCP servers de segurança.

Passos:
1. `pentagent/mcp_server.py` com o SDK MCP (stdio + HTTP).
2. Expor tools: `start_run`, `get_report`, `list_findings`, `kill_run`.
3. Registrar no cliente (`.mcp.json` / config do editor).
4. Opcional: consumir MCP servers existentes (Burp, etc.) como tools.
5. No VPS: rodar via systemd com transporte HTTP (SSE/streamable).

Critério de aceite: um cliente MCP lista as tools e `list_findings` retorna
o último run.
VPS: serviço adicional no systemd; considerar autenticação do endpoint.

### Status: CONCLUÍDA

Implementado (MCP **próprio**, sem o SDK `mcp` — o projeto é OFFLINE-first e
as deps são só httpx/rich/pytest; o transporte é o mesmo JSON-RPC 2.0):
- `pentagent/mcp_server.py` — subconjunto do protocolo MCP em JSON-RPC 2.0:
  `initialize`, `ping`, `tools/list`, `tools/call`, `resources/list`,
  `prompts/list` (notificações não respondem).
- Tools expostas: `start_run` (sync com `wait=true` ou **background** em
  thread), `get_report` (Markdown), `list_findings` (JSON com filtros
  `status`/`severity`), `kill_run` (grava `kill.flag` no run dir — kill switch
  gracioso do Guard) e `list_runs`.
- Erros de tool viram `isError=true` (nunca derrubam o servidor); métodos
  desconhecidos viram erro JSON-RPC (-32601); tool inválida no `tools/call`
  vira -32602.
- `provider=mock` injeta `MockClient` com playbook embutido (recon + achado
  Info), permitindo runs 100% offline/CI sem tocar rede/modelo.
- **Transportes**: stdio (`serve_stdio`, 1 resposta por linha) e HTTP
  (`serve_http`, `POST /mcp` + `GET /healthz`), bind **127.0.0.1** por padrão;
  auth opcional por `Authorization: Bearer <token>` (env
  `PENTAGENT_MCP_TOKEN`). O console do orquestrador é redirecionado para
  **stderr** durante runs MCP para não corromper o stream JSON-RPC do stdio.
- CLI: `pentagent mcp --transport stdio|http --host --port --runs-dir --token`.
- Segurança: o servidor **não amplia escopo** — reusa `RunConfig`/`Orchestrator`
  (Guard + Scope + AuditLog); `auto_yes` segue opt-in explícito por chamada.
- Testes: `tests/test_mcp_server.py` (19) — handshake, tools/list, erros,
  E2E mock contra o lab (start_run→get_report→list_findings→kill_run),
  transporte HTTP (healthz/list/call) e auth por token.

Nota VPS: recomenda-se rodar o transporte HTTP sob systemd com
`PENTAGENT_MCP_TOKEN` definido; exponha apenas por túnel/VPN (o endpoint não
tem TLS próprio).

---

## Fase 8 — Harness de avaliação próprio  ✅ CONCLUÍDA

**Objetivo:** medir de forma reprodutível (Cochise: separar backend LLM do
ambiente) e comparar modelos com honestidade.

Passos:
1. `eval/` com alvos fixos (lab + alvos sintéticos) e métrica por fase.
2. Rodar o mesmo alvo com cada modelo/roteamento (usa Fase 1).
3. Benchmark público como referência: XBOW (104 web), GOAD (AD multi-host).
4. Relatório de eval: taxa de sucesso, taxa de FP, custo por run.
5. Atenção a **contaminação** (CTF vazado infla resultado): manter alvos
   privados no VPS.

Critério de aceite: `python -m eval run --suite web --models ...` gera
tabela comparativa versionada.

### Status: CONCLUÍDA

Implementado:
- `eval/` (pacote) — `python -m eval list` / `python -m eval run`.
- `eval/suites.py` — alvos fixos e reprodutíveis; suite `web` usa o lab embutido
  (loopback, porta efêmera) com 4 achados esperados (robots, backup, /admin,
  /debug). Alvos sobem/descem por context manager.
- `eval/harness.py` — executa o **mesmo alvo** sobre N `provider[:modelo]`
  (padrão Cochise: separa backend LLM do ambiente) e calcula: **cobertura**
  (achados esperados detectados / esperados), **taxa de FP** (reportados que não
  batem com o esperado), passos, tempo e nº de chamadas LLM (via `audit.jsonl`).
  Provider `mock` injeta `MockClient` com o playbook do lab (offline/CI).
- `eval/run.py` — CLI que grava tabela comparativa **versionada** em
  `eval/results/eval_<suite>_<timestamp>.{md,csv,json}` (git-friendly).
- Testes: `tests/test_eval_harness.py` (8) — registry, run mock com cobertura
  máxima, agregação e artefatos da CLI.

Exemplo real (mock, offline):

```
python -m eval run --suite web --models mock
# -> mock:llama3.2 | cobertura 100% | FP 0% | 4 achados | 10 chamadas LLM
```

Para comparar modelos reais, informe `--models openai:gpt-4o
--models anthropic:claude-sonnet ...` (requer chave/endpoint). Benchmarks
públicos (XBOW, GOAD) servem de referência; alvos privados evitam contaminação.

---

## Fase 11 — Memória de engajamento, pegada (noise) e detecção  ✅ CONCLUÍDA

**Objetivo:** dar continuidade entre sessões (memória persistente por
engajamento), tornar explícita a **pegada** de cada ferramenta e transformar os
achados em **regras de detecção** para o time blue. Melhorias inspiradas no
[pentest-ai-agents (0xSteph)](https://github.com/0xSteph/pentest-ai-agents).

**Entregas**

- `pentagent/engagements/store.py` — `EngagementStore` (SQLite): tabelas
  `engagements/hosts/services/findings/credentials/runs`; `sync_state(state)`
  deduplica por chave natural (alvo+titulo/categoria+parametro) e conta
  **ocorrências** entre runs; credenciais somente como **hash SHA-256**; SQL
  sempre parametrizado; `export()` JSON e `handoff_markdown()`.
- `pentagent/tools/spec.py` — campo `noise` (`quiet`/`moderate`/`loud`) por
  ferramenta + helpers `noise_of` / `max_noise`; catálogo e prompt exibem o nível.
- `pentagent/safety/guard.py` — prompt de aprovação mostra `pegada=<nível>`.
- `pentagent/reporting/detections.py` — MITRE ATT&CK → **Sigma / Splunk SPL /
  KQL** determinista (sem LLM); mapa técnica → logsource/campos.
- `pentagent/reporting/report.py` — coluna **Pegada** no resumo + seção
  **Engenharia de Detecção**.
- `pentagent/cli.py` — `engagement init|list|stats|show|export|handoff`, comando
  `detect`, e **auto-sync** do engajamento ao fim de `run`.

**Critérios de aceite**

- Deduplicação com ocorrências acumuladas e credenciais nunca em texto claro.
- `detect` gera pacote Sigma/SPL/KQL (JSON + Markdown) a partir de run ou store.
- Suíte verde com testes novos (`tests/test_store_fase11.py`,
  `tests/test_detections_fase11.py`).

---

## Fase 12 — Tipos de pentest customizados, edição de checklist e binários  ✅ CONCLUÍDA

**Objetivo:** permitir que o operador **crie tipos novos** de pentest (ex.: teste
que envolve um **binário/artefato**) e **insira/edite/remova itens de checklist**
sem tocar no código, com validação e sem falsos positivos de escopo.

**Entregas**

- `pentagent/engagements/profiles.py` — perfil embutido **`binary`** (PTES reversing
  + OWASP MASVS-RESILIENCE + MITRE ATT&CK; itens BIN-RECON/ENUM/STATIC/DYN/DEP/
  CRYPTO/EXPL/VERIF) e helpers de gestão de tipos: `list_all_types`,
  `scaffold_type`, `validate_type_data`, `read_type_file`, `write_type_file`,
  `add_item_to_type`, `remove_item_from_type`, `engagement_to_type_dict`.
- `pentagent/cli.py` — subcomandos `types list|show|new|validate|add-item|rm-item`
  (`new` clona um tipo base com `--from` e aceita `--format json|yaml`).
- `pentagent/tools/spec.py` — ferramentas tipadas de binário `bin_info`,
  `bin_strings`, `bin_symbols`, `bin_disasm`, `bin_harden`, `bin_xrefs`,
  `bin_debug` + `resolve_artifact` (existência + allowlist
  `PENTAGENT_ARTIFACTS_DIR` + bloqueio de metacaracteres de shell) e parsers.
- `pentagent/safety/scope.py` — `LOCAL_FILE_TOOLS`: análise de **artefato local**
  valida apenas URLs explícitas, evitando bloquear `app.exe` como “domínio fora
  do escopo”, mas ainda barrando alvos embutidos fora do escopo.
- `pentagent/tools/base.py` — ferramenta nativa `bin_hash` (SHA-256 do artefato).

**Critérios de aceite**

- Criar/validar/editar tipos e checklists pela CLI, com override de um tipo
  embutido por arquivo em `config/pentest-types/`.
- Comando de binário passa pelo Guard/Scope e não gera falso positivo de domínio.
- Suíte verde com testes novos (`tests/test_types_custom_fase12.py`,
  `tests/test_binary_fase12.py`).

---

## Config de modelo sugerida (out/2026)

| Papel | Modelo | Justificativa |
|---|---|---|
| supervisor | Claude Opus 5.5 | líder em agentes complexos e coding |
| supervisor (custo) | Claude Sonnet 5.5 | lidera coding com custo menor |
| executor | DeepSeek V4.1 Flash / Gemini 3.8 Flash | alto volume, 1M ctx, baratos |
| synth | modelo barato | tarefa estruturada |
| verifier | Claude Sonnet 5.5 | rigor razoável, custo médio |
| local/open | Qwen3.8-27B / DeepSeek V4 Pro | roda no VPS sem chave |

> `llama3.2` (3B) serve **apenas** para smoke test — não use como backend de decisão.

---

## Definition of Done (global)

- `pytest -q` verde (mínimo 1 teste novo por fase).
- Nenhuma fase quebra retrocompatibilidade de `state.json` sem migração.
- Toda mudança de infra documentada em `DEPLOY_VPS.md`.
- Auditoria (`audit.jsonl`) registra o novo comportamento.
- Deploy no VPS: `git pull && systemctl restart pentagent-*`.
