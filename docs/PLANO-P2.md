# Plano de design — PRIORIDADE 2 (adaptações seletivas inspiradas no Strix)

> **Status:** PLANO PARA VALIDAÇÃO — nenhum código foi escrito ainda (por pedido
> explícito do operador). Este documento cobre os 4 itens de P2, os **schemas de
> dados novos**, os **conflitos com guardrails existentes** e como cada conflito
> é resolvido. Ajuste o que quiser e depois eu implemento item a item.

Princípio central preservado em todos os itens: **a IA nunca é a autoridade
final**. Escopo, risco e validação continuam em código determinístico
(`Scope`, `Guard`, `HITL`, kill switch).

Mapeamento com o que já existe hoje no repo (para evitar confusão de numeração):

| Item novo (P2) | Relação com o que já existe |
|---|---|
| 2.1 MCP client geral | **Generaliza** `pentagent/tools/burp_mcp.py` (hoje só Burp) |
| 2.2 Alvo por spec (OpenAPI/Swagger/Postman) | **Novo** tipo de alvo/descoberta passiva |
| 2.3 Web viewer local | **Complementa** `eval/dashboard.py` (hoje HTML estático do eval) |
| 2.4 CI/CD com escopo por diff | **Novo** modo de escopo programático |

---

## 2.1 — MCP CLIENT (consumir MCP servers externos, com namespacing)

### Objetivo
Hoje o `pentagent/mcp_server.py` só **expõe** tools (`start_run`, `get_report`,
`list_findings`, `kill_run`, `list_runs`) e o `tools/burp_mcp.py` consome
**apenas** o Burp. Adicionar um cliente MCP **genérico**: ler uma lista de
servidores (stdio/http, com auth), expor cada tool remota como um `ToolSpec`
namespaced, e passar **todas** pelo mesmo Guard/Scope — sem exceção de origem.

### Arquivo de configuração (novo)
`config/mcp_servers.yaml` **e/ou** `~/.pentagent/mcp-servers.json`
(referência de design: `~/.strix/mcp-servers.json`).

```yaml
version: 1
servers:
  - name: burp                      # namespace raiz (usado no prefixo das tools)
    transport: stdio                # stdio | http
    command: ["npx", "-y", "burp-mcp-server"]   # argv (sem shell, igual P1.3)
    timeout_s: 30
    trust: caution                  # safe | caution  (DEFAULT: caution)
    safe_capabilities: [issues, history, tools] # tools de leitura liberadas SAFE
    enabled: true
    env_allow: [PATH, HOME]         # allowlist de env propagado ao subprocess
  - name: github
    transport: http
    url: "http://127.0.0.1:9000/mcp"
    auth_header: Authorization
    token_env: PENTAGENT_GITHUB_MCP_TOKEN   # token NUNCA no arquivo; só o NOME da env
    trust: caution
    enabled: false
```

### Schemas de dados novos
Dataclasses (em `pentagent/tools/mcp_client.py`):

```python
@dataclass
class McpServerConfig:
    name: str
    transport: str                 # "stdio" | "http"
    command: list[str] = field(default_factory=list)
    url: str = ""
    auth_header: str = ""
    token_env: str = ""
    timeout_s: float = 30.0
    trust: str = "caution"         # safe | caution
    safe_capabilities: list[str] = field(default_factory=list)
    enabled: bool = True
    env_allow: list[str] = field(default_factory=lambda: ["PATH"])

@dataclass
class McpToolBinding:
    server: str                    # nome do servidor
    remote_name: str               # nome da tool no servidor MCP
    local_name: str                # "mcp__<server>__<remote_name>"
    risk: str                      # derivado de trust + safe_capabilities
    input_schema: dict             # JSON Schema vindo do remote tools/list
    scope_params: list[str]        # nomes de parâmetros que contêm alvo (url/host)
```

### Fluxo
1. No bootstrap do run, `load_mcp_servers()` lê o YAML/JSON (fail-closed: sem
   arquivo → nenhuma tool MCP registrada).
2. Para cada servidor `enabled`, abre transporte (`StdioTransport`/`HttpTransport`),
   faz `initialize` + `tools/list` (JSON-RPC 2.0, reusando a lógica de
   `burp_mcp.py`), e registra um `ToolSpec` por tool remota com
   `local_name = mcp__<server>__<remote>`.
3. `build()` devolve a string canônica `mcp__burp__http_request {...}` (o que o
   Guard avalia e a auditoria registra); `build_argv` = `None` (não é comando de
   shell — a execução real é `client.call_tool(remote_name, args)`).
4. Execução: o orquestrador, como hoje, chama `Guard.evaluate(...)` e, se
   SAFE/CAUTION aprovado, executa. A saída remota é **dado não confiável**.

### Eventos de auditoria novos
- `mcp_server_connected` — `{server, transport, tool_count}`
- `mcp_server_error` — `{server, reason}` (fail-closed: servidor ruim não derruba o run)
- `mcp_tool_call` — `{server, tool, risk_verdict, approved, duration_s}`

### Conflito com guardrails existentes + resolução

| # | Conflito | Resolução |
|---|---|---|
| C1 | O `Guard.evaluate` avalia **string de comando**; tools MCP não têm shell. | Manter o Guard como autoridade única: ele avalia a string canônica `mcp__srv__tool {...}`. O risco é decidido por `trust` + `safe_capabilities` (default CAUTION), nunca pelo LLM. |
| C2 | O `Scope.check_command` extrai hosts por regex do texto. Args MCP são estruturados (`url`, `target`). | Cada binding declara `scope_params`; antes de executar, o orquestrador extrai esses valores e chama `Scope.contains_url`/`contains_host` em cada um. **Fail-closed**: se um param de alvo não puder ser escopado → BLOCKED. |
| C3 | Config pode conter segredos (token de auth). | Tokens **nunca** vão no arquivo: só o **nome** da env (`token_env`). A redação P1.1 já cobre a auditoria; o arquivo é proibido de guardar token em claro (validação na carga). |
| C4 | Saída remota é conteúdo de terceiro → prompt injection (P1.4). | Toda saída MCP entra em `wrap_untrusted(...)` antes de ir a qualquer prompt. Módulo nunca marca achado como `confirmado` sozinho (mesma regra do Burp). |
| C5 | Subprocess stdio do MCP ignora o kill switch (P1.2). | O transporte MCP passa pelo mesmo polling de `kill.flag` do dispatch normal (terminate→kill do processo/filhos). |
| C6 | Namespacing pode colidir com nomes nativos. | Prefixo fixo `mcp__` garante namespace; `ToolValidationError` se um `local_name` colidir com `TOOL_SPECS` existente. |

### Testes planejados (`tests/test_p2_mcp_client.py`)
- carga de config (YAML/JSON), fail-closed sem arquivo, token só por env;
- registro/namespacing; colisão rejeitada;
- `trust=safe` + `safe_capabilities` → SAFE; default → CAUTION; `scope_params` fora do escopo → BLOCKED;
- transporte fake (CallableTransport) exercitando initialize/list/call;
- saída remota marcada como não confiável.

### Critérios de aceite
- Nenhuma tool MCP executa sem passar por `Guard` + `Scope`.
- Servidor MCP mal configurado não quebra o run (fail-closed, evento registrado).
- Token jamais aparece em `audit.jsonl` nem no arquivo de config.

---

## 2.2 — ALVO POR SPEC (OpenAPI / Swagger / Postman)

### Objetivo
Novo tipo de alvo que **não depende de descoberta ativa** para existir: o agente
lê o contrato da API e testa cada endpoint **declarado**, em vez de depender só
de dirsearch/feroxbuster. Cada endpoint continua validado contra a allowlist,
mesmo vindo do contrato.

### Schema de entrada (novo, em `scope.yaml`)
```yaml
# extensão do scope.yaml existente (pentagent/engagements/scope_file.py)
target_specs:
  - name: "api-alvo"
    kind: openapi3              # openapi2 | openapi3 | swagger | postman
    path: "cliente/openapi.json"
    base_url: "https://api.alvo.local"   # opcional; se ausente, usa o `servers` do spec
```

### Schema de dados novo (no estado do run)
`state.api_spec` (persistido em `state.json`):
```json
{
  "source": "openapi3",
  "source_sha256": "…",
  "base_url": "https://api.alvo.local",
  "parse": { "total": 42, "testable": 40, "skipped_out_of_scope": 1, "unparseable": 1 },
  "endpoints": [
    {
      "id": "ep-1", "method": "GET", "path": "/users/{id}",
      "params": ["id"], "auth": "bearer",
      "resolved_url": "https://api.alvo.local/users/1",
      "risk": "safe",            // derivado do MÉTODO (ver C2)
      "in_scope": true
    }
  ]
}
```

### Eventos de auditoria novos
- `spec_loaded` — `{kind, source, total, testable, issues: [...], sha256}`
- `spec_endpoint_skipped_out_of_scope` — `{endpoint_id, method, url}`
- `spec_parse_degraded` — quando o contrato não é parseável (espelha o
  `synth_parse_degraded` já existente; nunca falha em silêncio).

### Módulo novo
`pentagent/engagements/api_spec.py`: `load_spec(path) -> ApiSpec`, com parsers
OpenAPI 2/3 e Postman v2.1. Determinístico, sem LLM.

### Conflito com guardrails existentes + resolução

| # | Conflito | Resolução |
|---|---|---|
| C1 | Escopo hoje é **só allowlist de hosts**; o spec traz URLs completas. | Todo endpoint resolvido passa por `Scope.contains_url` **antes** de virar passo. Fora do escopo → marcado `in_scope=false` e **nunca** executado (evento registrado). |
| C2 | Métodos mutantes (POST/PUT/DELETE) viriam como "endpoint do contrato" e poderiam parecer inócuos. | Risco derivado do método: `GET`/`HEAD` → SAFE; demais → CAUTION (aprovação humana). Override só explícito pelo operador, registrado na auditoria. |
| C3 | O contrato pode declarar um host diferente do alvo autorizado (SSRF-like: `servers: [http://169.254.169.254]`). | O `base_url` autorizado tem precedência; hosts do spec que não estejam na allowlist são ignorados (fail-closed) e logados. |
| C4 | Spec sem `base_url` e sem `servers` → endpoint não resolvível. | Marca `unparseable`/skip com motivo, nunca inventa host. |

### Testes planejados (`tests/test_p2_spec_target.py`)
- parse OpenAPI2/3 e Postman (fixtures pequenas);
- endpoint fora da allowlist → skip + evento;
- risco por método; host malicioso no `servers` → ignorado;
- spec inválido → `spec_parse_degraded` e run segue.

### Critérios de aceite
- Todo endpoint testado passou por `Scope.contains_url`.
- Nenhum host fora da allowlist é tocado por causa do contrato.

---

## 2.3 — WEB VIEWER LOCAL (visualizar o que já existe)

### Objetivo
Servidor HTTP **local** (loopback) que serve os dados **já existentes**
(`audit.jsonl`, `state.json`, SQLite de engajamento) para visualização: progresso
por fase, achados, custo acumulado por run e tempo por fase (reusa P4). Sem
nuvem, sem CDN, sem websockets — consistente com o princípio de privacidade.

### Módulo e CLI novos
- `pentagent/reporting/viewer.py`
- `python -m pentagent viewer --runs-dir runs --port 8787 [--token X]`

### Endpoints
| Rota | Descrição |
|---|---|
| `GET /` | índice de runs (lista) |
| `GET /run/<id>` | página do run (HTML + SVG inline, CSS embutido) |
| `GET /api/run/<id>` | JSON derivado (sem persistência nova) |
| `GET /api/run/<id>/timing` | bloco de tempo do P4 |

### Schema derivado (em memória, read-only)
```json
{
  "run_id": "…", "phase_status": {"recon": "concluida", "…": "pendente"},
  "findings": {"total": 6, "by_severity": {"High": 2}, "by_confidence": {"alta": 3}},
  "cost": {"brl": 12.34, "llm_calls": 41},
  "timing": {"total_s": 300, "tool_s": 60, "decision_s": 240, "speedup": 3.2}
}
```
Nenhum schema novo persistido — é uma **view** derivada.

### Conflito com guardrails existentes + resolução

| # | Conflito | Resolução |
|---|---|---|
| C1 | Não pode vazar credenciais na UI. | Todo dado passa por `redact`/`redact_obj` (P1.1) antes de renderizar. |
| C2 | Não pode virar canal de controle remoto (fere "autoridade humana"). | Viewer é **estritamente read-only**: não expõe `start_run`/`kill`/aprovação. Esses ficam só no MCP server (com auth por token). |
| C3 | Path traversal em `run_id`. | `run_id` é validado contra a lista de runs conhecidos (`_known_runs`); nunca concatenado direto no path. |
| C4 | Exposição de rede. | Bind **127.0.0.1** por padrão; bind externo exige `--token` explícito. |

### Testes planejados (`tests/test_p2_viewer.py`)
- render de índice e de run; endpoints JSON;
- dados redigidos; run_id inválido → 404 (sem traversal);
- bind loopback por padrão.

---

## 2.4 — CI/CD COM ESCOPO POR DIFF ("quick scan")

### Objetivo
Modo de pipeline que recebe a lista de arquivos/endpoints **alterados** (ex.: de
um PR) e **restringe a allowlist** automaticamente só para esses alvos.

### CLI novo
```bash
pentagent ci scan \
  --changed-files pr_files.txt \
  --routes-map config/ci_routes.yaml \
  --base-url https://staging.alvo.local \
  --scope-from-diff --max-risk safe
```

### Schema novo (`runs/<run>/ci_scope.json`)
```json
{
  "source": "diff",
  "inputs": {"changed_files": 7, "mapper": "config/ci_routes.yaml"},
  "derived_targets": ["https://staging.alvo.local/api/orders"],
  "allowlist": ["staging.alvo.local"],
  "denied": ["prod.alvo.local"],
  "mode": "quick_scan",
  "max_risk": "safe"
}
```
`config/ci_routes.yaml` (mapa arquivo→rota, definido pelo operador):
```yaml
version: 1
routes:
  - file_regex: "src/api/orders/.*\\.py$"
    endpoint: "https://staging.alvo.local/api/orders"
```

### Fluxo
1. Lê os arquivos alterados e resolve rotas pelo mapa (determinístico).
2. Monta a allowlist do run como **interseção** com a allowlist-base do operador.
   Host que só existe no diff (ex.: prod) → denylist.
3. Roda em `mode=auto` (CI) **porém** `max_risk=safe`: passos CAUTION são
   **bloqueados** (não auto-aprovados) — o CI não aprova por você.

### Conflito com guardrails existentes + resolução

| # | Conflito | Resolução |
|---|---|---|
| C1 | Escopo programático poderia **ampliar** o que o operador autorizou. | Allowlist do CI = **interseção** com a base; **nunca** amplia. Rota derivada fora da base → skip + evento. |
| C2 | `ScopeWatcher` (log de mudança de escopo em run ativo) existe justamente para auditar edições. | A definição programática de escopo no CI passa **pelo mesmo** `ScopeWatcher`, gerando `scope_change` com `source="ci_diff"`. Nada de escopo muda "invisível". |
| C3 | `mode=auto` no CI poderia auto-aprovar comandos intrusivos. | Política `max_risk=safe` bloqueia CAUTION; CAUTION nunca é aprovada automaticamente em CI. |
| C4 | Diff vazio ou mapa sem match. | Fail-closed: sem alvos derivados → não executa nada e sai com status explícito (nunca cai para a allowlist inteira). |

### Testes planejados (`tests/test_p2_ci_scope.py`)
- interseção de escopo; host de prod no diff → denied;
- `scope_change` com source=ci_diff registrado;
- `max_risk=safe` bloqueia CAUTION em auto;
- diff vazio → nada executa.

---

## Ordem de implementação sugerida (após sua validação)
1. **2.1 MCP client** (maior risco de guardrail → primeiro).
2. **2.2 Alvo por spec** (isolado, alto valor para API).
3. **2.4 CI/CD diff scope** (reusa Scope/ScopeWatcher).
4. **2.3 Web viewer** (read-only, menor risco).

## Perguntas abertas para o operador
1. O config de MCP deve viver só em `~/.pentagent/` (por máquina) ou também
   versionado em `config/` (por repo)? Sugiro: `config/` com segredos só via env.
2. O mapa `ci_routes.yaml` deve ser **manual** (operador define) ou tentar
   inferir rota a partir de padrões do framework (ex.: Flask/FastAPI)? Sugiro
   manual no v1 (determinístico; sem adivinhação).
3. O viewer precisa de **botão de exportar** (PDF/JSON) ou só visualização?
