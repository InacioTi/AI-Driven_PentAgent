# COMO USAR — AI-Driven PentAgent

Guia passo a passo, do zero ao uso avançado (lab, run com modelo, relatório,
servidor MCP para IDEs e harness de avaliação).

> ⚠️ **Somente laboratório e alvos autorizados.** O agente só executa contra o
> que estiver na allowlist de escopo. Ver "Aviso legal" no `README.md`.

---

## 0) Pré-requisitos

- **Python 3.10+**.
- Opcional: um backend de modelo — **Ollama** local (grátis, offline) **ou** uma
  chave de API (OpenAI / OpenRouter / Groq / Anthropic).
- Opcional: **Nmap** (habilita a ferramenta `nmap`; as ferramentas nativas não
  dependem de binário).
- Opcional: **Playwright** (só para render JS real de SPAs; sem ele o agente
  degrada para o backend `static`).

---

## 1) Instalação

**Linux / macOS**

```bash
cd AI-Driven_PentAgent
bash scripts/install.sh        # cria .venv, instala deps e roda a demo de validação
source .venv/bin/activate
```

**Windows (PowerShell)**

```powershell
cd AI-Driven_PentAgent
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m pentagent demo        # valida a instalação
```

Instalação manual (todos os SOs):

```bash
python -m pip install -r requirements.txt
```

---

## 2) Passo 1 — Subir o lab vulnerável local

```bash
python -m pentagent lab          # http://127.0.0.1:8008  (Ctrl+C encerra)
```

O lab expõe falhas conhecidas (robots, `/admin` credenciais-padrão, `/search`
SQL injection, `/download` path traversal, `/backup.zip`, `/debug`, e a SPA
`/app` com `POST /api/login`). Tudo **somente** em `127.0.0.1`.

> Deixe este terminal aberto e use **outro** terminal para os próximos passos.

---

## 3) Passo 2 — Demo determinística (sem chave, sem rede externa)

Valida o pipeline inteiro com um provedor **mock** roteirizado:

```bash
python -m pentagent demo
```

Saída:
- `runs/demo-mock/report.md` — relatório com achados e evidências;
- `runs/demo-mock/audit.jsonl` — trilha de auditoria completa;
- `runs/demo-mock/state.json` — estado/grafo do alvo (replay).

---

## 4) Passo 3 — Run real com modelo

Escolha o backend:

**Ollama local (offline)**

```bash
ollama pull llama3.2
python -m pentagent run --target http://127.0.0.1:8008 \
    --provider ollama --model llama3.2 --mode auto --max-steps 10
```

**OpenRouter / OpenAI / Anthropic**

```bash
python -m pentagent run --target http://127.0.0.1:8008 \
    --provider openrouter --model deepseek/deepseek-chat --api-key sk-or-...
```

Modos de execução:

| Modo | Comportamento |
|---|---|
| `interactive` (default) | `SAFE` automático; `CAUTION` (intrusivo) pede **sua** aprovação |
| `auto` | `SAFE` roda sozinho; `CAUTION` continua pedindo aprovação |
| `dry` | **nada executa** — só gera o plano, útil para revisar a estratégia |
| `--yes` | auto-aprova `CAUTION` (use com critério) |

Flags úteis: `--target` (repetível), `--scope` (allowlist extra, CSV),
`--focus-phase recon|enumerate|test|exploit|verify`, `--timeout`,
`--run-id`.

> **Roteamento por papel (Fase 1):** para usar modelos diferentes por papel
> (supervisor/executor/synth/verifier), copie `config/roles.example.yaml` para
> `config/roles.yaml` e ajuste. Sem esse arquivo, vale `--provider/--model`.

---

## 4.1) Fase 10 — Tipo de pentest, escopo estruturado e validação humana (HITL)

O **tipo de pentest** define um checklist modelo (padrão público) que o agente
segue; o **escopo estruturado** declara alvos autorizados e não autorizados; e a
**validação humana (HITL)** garante que etapas importantes sejam confirmadas por
você antes de prosseguir.

**Tipos disponíveis** (`web`, `api`, `mobile`, `ai`, `infra`):

```bash
python -m pentagent types                 # tabela de tipos + nº de itens
python -m pentagent types --id web        # checklist completo (marca itens HITL)
```

| Tipo | Padrão de referência |
|---|---|
| `web` | OWASP Web Security Testing Guide (WSTG v4.2) |
| `api` | OWASP API Security Top 10 (2023) |
| `mobile` | OWASP MASVS / MASTG |
| `ai` | OWASP Top 10 for LLM Applications (2025) + MITRE ATLAS |
| `infra` | PTES + CIS Benchmarks |

**Escopo estruturado** (authorized / out_of_scope em YAML ou JSON):

```bash
# valide o escopo e teste alvos (PERMITIDO/NEGADO) sem executar nada
python -m pentagent scope --file config/scope.example.yaml \
    --check https://app.exemplo.com --check http://10.20.0.5/

# rode já com o escopo e o tipo definidos pelo arquivo
python -m pentagent run --target https://app.exemplo.com \
    --scope-file config/scope.example.yaml --hitl-steps phase
```

A **denylist tem precedência** sobre a allowlist: um alvo em `out_of_scope` é
bloqueado pelo guard mesmo que esteja dentro de um CIDR autorizado. Chaves em
pt/en são aceitas (`alvos_autorizados`, `nao_autorizados`, `tipo`, etc.).

**Validação humana (HITL)** — `--hitl-steps`:

| Valor | Comportamento |
|---|---|
| `off` | sem gates (o checklist ainda avança como progresso) |
| `phase` (default) | confirma o **início de cada fase** antes de executá-la |
| `item` | confirma **cada item** do checklist antes de executá-lo |

Itens marcados como `(HITL)` no checklist também pedem confirmação mesmo em
`phase`. Recusar uma fase/item fica registrado no `state.json` e no
`audit.jsonl` (`hitl_gate`), e o item aparece como `pulado`/`recusado` no
relatório.

**Tipos customizados:** coloque um `.json`/`.yaml` em
`config/pentest-types/<id>.json` (ver `config/pentest-types/exemplo-custom.json`).
Se o `id` coincidir com um tipo embutido, ele **sobrescreve** o padrão.

**No relatório** (`report.md`) passam a constar: tipo/padrão de referência, a
denylist, a **cobertura do checklist** (item a item, com status por fase) e os
**gates HITL** (aprovados/recusados).

---

## 4.2) Fase 11 — Memória de engajamento, pegada (noise) e detecção

Três melhorias inspiradas no [pentest-ai-agents (0xSteph)](https://github.com/0xSteph/pentest-ai-agents):
continuidade entre sessões (**Findings DB**), consciência de **pegada** das
ferramentas e **engenharia de detecção** (regras para o time blue).

### Banco persistente por engajamento (`engagement`)

Cada run sincroniza automaticamente seus achados, hosts, serviços e credenciais
em um SQLite (`engagements/engagements.db`), deduplicando por chave natural e
contando **ocorrências** entre sessões. Credenciais **nunca** são gravadas em
texto claro — apenas o hash SHA-256.

```bash
# cria/atualiza um engajamento (tipo + escopo + denylist)
python -m pentagent engagement init --name acme --type web \
    --standard "OWASP WSTG" --scope "app.exemplo.com,10.20.0.0/24" \
    --out-of-scope "10.20.0.5"

python -m pentagent engagement list                 # todos os engajamentos
python -m pentagent engagement stats --name acme     # contadores e severidade
python -m pentagent engagement show  --name acme     # achados persistidos
python -m pentagent engagement show  --name acme --json
python -m pentagent engagement export --name acme    # JSON para integração
python -m pentagent engagement handoff --name acme    # handoff.md (próxima sessão)
```

Rode com o mesmo `--engagement` para acumular histórico entre sessões:

```bash
python -m pentagent run --target https://app.exemplo.com \
    --type web --engagement acme
```

O banco pode ser trocado por `--db <caminho>` ou pela variável de ambiente
`PENTAGENT_ENGAGEMENTS_DB`. O `handoff.md` resume escopo, achados, hosts/serviços
e próximos passos — feito para retomar o trabalho em outro dia.

### Pegada (noise) das ferramentas

Cada ferramenta tem um nível de **pegada** — `quiet`, `moderate` ou `loud` —
visível no catálogo de tipos e nos prompts de aprovação:

| Ferramenta | Pegada |
|---|---|
| `http_request`, `http_probe`, `browser`, `search_exploit` | quiet |
| `dir_fuzz`, `dirsearch_run`, `feroxbuster_run`, `auth_login`, `browser_login`, `nmap_scan` | moderate |
| `sqlmap_run` | loud |

O prompt de aprovação HITL exibe `pegada=<nível>` para você decidir com
consciência do rastro deixado no alvo, e o relatório inclui uma coluna **Pegada**
no resumo da execução.

### Engenharia de detecção (Sigma / Splunk SPL / KQL)

Para cada achado, o mapeamento MITRE ATT&CK vira regras de detecção acionáveis
para o time blue (deterministas, sem LLM):

```bash
python -m pentagent detect --run-dir runs/<run_id>     # a partir de um run
python -m pentagent detect --engagement acme           # a partir do store
```

Gera um `detections.json` (Sigma/SPL/KQL por achado) e um `.md` correspondente.
As regras são **pontos de partida**: ajuste logsource, campos e limiares ao seu
ambiente (SIEM/EDR) antes de produção. O `report.md` também inclui a seção
**Engenharia de Detecção** automaticamente.

---

## 4.3) Fase 12 — Tipos customizados, checklists e análise de binário

Você pode **criar tipos novos** de pentest e **editar checklists** sem mexer no
código. Os tipos ficam em `config/pentest-types/<id>.json|.yaml` e um arquivo com o
mesmo id de um tipo embutido o **sobrescreve**.

### Gerenciar tipos e checklists (`types`)

```bash
# listar tipos (embutidos + customizados)
python -m pentagent types list
python -m pentagent types list --json

# ver o checklist de um tipo (ex.: o novo tipo 'binary')
python -m pentagent types show --id binary

# criar um tipo novo (do zero, ou clonando um existente com --from)
python -m pentagent types new --id iot --name "IoT/Embarcados" --standard "OWASP IoT Top 10"
python -m pentagent types new --id meu-bin --from binary --format yaml

# validar sem executar nada
python -m pentagent types validate --file config/pentest-types/iot.json

# inserir/editar um item de checklist (mesmo id substitui)
python -m pentagent types add-item --id iot --item-id IOT-RECON-01 \
  --phase recon --title "Inventário de dispositivos" --tools "nmap,bin_info" \
  --risk caution --gate

# remover um item
python -m pentagent types rm-item --id iot --item-id IOT-RECON-01
```

Depois é só rodar apontando para o tipo: `python -m pentagent run --type iot ...`.

### Pentest que envolve um binário/artefato

O tipo embutido **`binary`** cobre recon → enumeração → estática → dinâmica → POC
(PTES reversing + OWASP MASVS-RESILIENCE). Coloque o artefato em `artifacts/`
(ou aponte a raiz autorizada por `PENTAGENT_ARTIFACTS_DIR`) e use o tipo:

```bash
python -m pentagent run --type binary --target 127.0.0.1 --mode interactive
```

Ferramentas disponíveis ao Executor (todas validam o caminho do artefato antes de
executar e **não** tratam nomes como `app.exe` como domínio fora do escopo):

| Ferramenta | O que faz |
|---|---|
| `bin_info` | `file`/`readelf`: formato, arquitetura, cabeçalhos |
| `bin_strings` | `strings`: segredos/URLs/caminhos embutidos |
| `bin_symbols` | `nm`: funções importadas/exportadas |
| `bin_disasm` | `objdump -d`: desmontagem e chamadas notáveis |
| `bin_harden` | `checksec`: RELRO/Canary/NX/PIE |
| `bin_hash` | nativa: SHA-256 + tamanho do artefato |

> Segurança: o caminho é validado (existe, dentro da raiz autorizada, sem
> metacaracteres de shell). Um comando de artefato que embuta uma **URL fora do
> escopo** continua sendo bloqueado.

---

## 4.4) Fase 13 — Ferramentas de mercado (dirsearch/feroxbuster) e wordlists externas

Enumeração de conteúdo com as ferramentas livres mais usadas do mercado, com
wordlists externas (SecLists) e validações de segurança.

### Wordlists externas (`PENTAGENT_WORDLISTS_DIR`)

```bash
git clone --depth 1 https://github.com/danielmiessler/SecLists.git /opt/SecLists
export PENTAGENT_WORDLISTS_DIR=/opt/SecLists/Discovery/Web-Content
```

No **Windows** (PowerShell):

```powershell
$env:PENTAGENT_WORDLISTS_DIR = "C:\SecLists\Discovery\Web-Content"
```

O parâmetro `wordlist` aceita **nome** (resolvido dentro dessa raiz) ou **caminho
direto**. Sem a variável, só caminhos diretos são aceitos.

### Ferramentas tipadas

| Ferramenta | Aliases | Risco | Pegada | Requisito |
|---|---|---|---|---|
| `dirsearch_run` | `dirsearch` | SAFE | moderate | `dirsearch` no `PATH` |
| `feroxbuster_run` | `feroxbuster` | SAFE | moderate | `feroxbuster` no `PATH` |
| `dir_fuzz` (reforçado) | `dirfuzz` | SAFE | moderate | nativa (httpx), wordlist embutida + externa |

Exemplos de chamada (metadata do Executor):

```json
{"tool":"dirsearch_run","params":{"url":"http://ALVO","wordlist":"common.txt","extensions":"php,html","threads":20}}
{"tool":"feroxbuster_run","params":{"url":"http://ALVO","wordlist":"common.txt","threads":25}}
{"tool":"dir_fuzz","params":{"base":"http://ALVO","wordlist":"common.txt","threads":12}}
```

Segurança embutida: nomes de wordlist com metacaracteres de shell (`;`, `|`, `&`,
backtick, `$` etc.) são rejeitados, o caminho precisa ficar contido em
`PENTAGENT_WORDLISTS_DIR` (sem *path traversal*) e o valor do argumento de
wordlist é removido do texto antes da checagem de escopo (evita falso positivo em
nomes como `common.txt`).

> Detalhes completos (builders, parsers e checklist) em
> **[FERRAMENTAS-MERCADO.md](FERRAMENTAS-MERCADO.md)**.

---

## 5) Passo 4 — Relatório

```bash
python -m pentagent report --run-dir runs/<run_id>
```

Gera `report.md` (resumo executivo, achados com evidência pareada, cobertura por
fase, mapeamento MITRE, resumo da execução e trilha de auditoria).

---

## 6) Passo 5 — Servidor MCP (usar o agente de dentro da IDE)

O agente expõe um servidor **MCP** (JSON-RPC 2.0, sem dependência externa) com as
tools `start_run`, `get_report`, `list_findings`, `kill_run` e `list_runs`.

**stdio (recomendado para IDEs)**

```bash
python -m pentagent mcp --transport stdio
```

**HTTP (recomendado para VPS/serviço)**

```bash
export PENTAGENT_MCP_TOKEN="um-token-forte"     # auth opcional (Bearer)
python -m pentagent mcp --transport http --host 127.0.0.1 --port 8765
# health:  curl http://127.0.0.1:8765/healthz
# JSON-RPC: POST http://127.0.0.1:8765/mcp
```

### Registrar no Claude Code / Cursor (`.mcp.json`)

```json
{
  "mcpServers": {
    "pentagent": {
      "command": "python",
      "args": ["-m", "pentagent", "mcp", "--transport", "stdio"],
      "cwd": "/caminho/para/AI-Driven_PentAgent"
    }
  }
}
```

Pronto: a IDE lista as tools e você pode, por exemplo, pedir
“**start_run** em `http://127.0.0.1:8008` com provider `mock` e `wait=true`,
depois **list_findings**”.

---

## 7) Passo 6 — Harness de avaliação (Fases 8 + 15)

Mede o agente de forma reprodutível e compara modelos:

```bash
python -m eval list                               # suites/alvos disponíveis
python -m eval run --suite web --models mock      # offline (CI); cobertura máx.
python -m eval run --suite web \
    --models ollama:llama3.2 \
    --models openai:gpt-4o                        # comparação real
```

**Alvos fora do lab (Fase 15)** — rode contra alvos reais, não só o lab
embutido:

```bash
# alvo externo/interno já em execução (informe a URL e o esperado)
python -m eval run --target https://app.interno.local --expect admin \
    --models openai:gpt-4o --yes
# alvos descritos em YAML/JSON (url/docker/compose) — o harness sobe/derruba
python -m eval run --suite-file benchmarks/alvos.yaml --models ollama:llama3.2
# benchmark XBEN (XBOW) por flag: sucesso = flag capturada
python -m eval run --xben-file benchmarks/xben.yaml --models openai:gpt-4o
python -m eval run --xben-demo --models mock       # offline, sem Docker
```

Gera tabela comparativa **versionada** em
`eval/results/eval_<suite>_<timestamp>.{md,csv,json}` (cobertura, taxa de FP,
**sucesso**, **tokens** e **custo USD** por run, passos, tempo e nº de chamadas
LLM). O custo é determinístico (tokens × `pentagent/pricing.py`); para o HTML,
rode `python -m eval dashboard`. Alvos privados evitam contaminação.

---

## 8) Guardrails e segurança operacional

- **Escopo (allowlist):** comandos com qualquer host fora da lista são
  **bloqueados** antes de executar (`--target`/`--scope`).
- **Guard de risco:** `SAFE` (auto) / `CAUTION` (aprovação humana) / `BLOCKED`
  (negado) para **todo** comando gerado pela IA.
- **Kill switch:** crie o arquivo para parar no próximo passo:
  ```bash
  touch runs/<run_id>/kill.flag          # Linux/macOS
  # New-Item runs\<run_id>\kill.flag      # PowerShell
  ```
  (o `kill_run` do MCP faz isso por você)
- **Auditoria:** `runs/<run_id>/audit.jsonl` + `transcript.log`.

---

## 9) Deploy em VPS

Passo a passo completo (systemd, usuário `pentest`, `EnvironmentFile`, Playwright
opcional, firewall) em **[DEPLOY.md](DEPLOY.md)**. Resumo:

```bash
git clone <repo> && cd AI-Driven_PentAgent
bash scripts/install.sh
# serviço MCP HTTP via systemd (defina PENTAGENT_MCP_TOKEN) — ver DEPLOY.md
```

Para atualizar um deploy existente: `git pull && systemctl restart pentagent-*`.

---

## 10) Testes

```bash
python -m pytest -q          # suíte completa (verde)
```

Cobre guardrails, parsers, E2E, verifier, ferramentas tipadas, grafo/RAG/MITRE,
auth/sessão + SPA, **MCP server** e **harness de avaliação**.

---

## Resolução de problemas rápidos

| Sintoma | Causa provável | Ação |
|---|---|---|
| `nmap: comando não encontrado` | Nmap ausente | instale o Nmap ou ignore (tools nativas bastam) |
| browser afirma `backend=static` | Playwright ausente | normal; instale Playwright só p/ render JS real |
| run sem achados | modelo pequeno travou | use modelo maior ou `--mode auto`/`--yes`; há *stall guard* |
| `403/401` no endpoint MCP | token | envie `Authorization: Bearer <PENTAGENT_MCP_TOKEN>` |
| alvo bloqueado | fora do escopo | adicione via `--target`/`--scope` |
