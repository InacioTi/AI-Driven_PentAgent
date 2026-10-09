# Prompt para gerar o desenho de arquitetura (para o Claude)

Copie o bloco abaixo inteiro e cole no Claude (claude.ai). Ele descreve **como a
aplicação funciona por dentro** e pede um diagrama de arquitetura. Ajuste apenas
o formato final (Mermaid, SVG, PNG...) se quiser.

---

## PROMPT (copiar a partir daqui)

Você é um arquiteto de software sênior. Com base na descrição técnica abaixo,
produza o **desenho de arquitetura** de um sistema em Python. Entregue:

1. Um **diagrama de componentes** em Mermaid (`flowchart`), com fronteiras claras
   entre camadas.
2. Um **diagrama de sequência** em Mermaid (`sequenceDiagram`) do loop principal.
3. Uma **legenda** curta explicando cada bloco e seta.
4. Uma explicação em texto (300–500 palavras) do fluxo de dados ponta a ponta.

Requisitos do desenho:
- Separe visualmente: **LLMs (não confiáveis)** × **Controller determinístico
  (autoridade)** × **Ferramentas** × **Persistência/Auditoria**.
- O ponto central a transmitir é: **a IA propõe, o código valida e executa**.
  Nenhuma ação toca o alvo sem passar por escopo + guard de risco.
- Deixe explícito onde há **gates humanos (HITL)** e onde ficam os **artefatos
  de auditoria**.

### O que é o sistema

Um **agente de pentest autônomo orientado por LLM**, com controller
determinístico, guardrails, escopo obrigatório, aprovação humana (HITL) e trilha
de auditoria. É agnóstico de provedor de LLM e roda em Linux/macOS/Windows.

Invariante arquitetural: **a IA nunca é a autoridade**. Ela produz decisões em
JSON; o controller determinístico valida escopo, risco, repetição e condições de
parada antes de executar qualquer coisa.

### Papéis de LLM (stateless, um por chamada)

| Papel | Entrada | Saída | Módulo |
|---|---|---|---|
| Supervisor | projeção compacta do estado (fases, achados, histórico + digests) + catálogo de ferramentas | UMA decisão JSON: `task` / `done` / `update_findings` | `supervisor.py` |
| Executor | estado + tarefa atual + catálogo | UM comando + ferramenta + justificativa | `executor.py` |
| Sintetizador | histórico de execuções | lista de achados com evidência | `executor.py` |
| Verifier | achado + evidência pareada (baseline vs exploit) | confirma / refuta / inconclusivo | `verifier.py` |

Cada papel pode usar um **modelo diferente** (roteamento por papel em
`config/roles.yaml`, com precedência por variáveis de ambiente). Provedores
suportados: OpenAI, OpenRouter, Groq, Anthropic, Ollama, LM Studio e um cliente
`mock` determinístico usado no CI.

### Fases metodológicas (PTES simplificado)

`recon → enumerate → test → exploit → verify`

### O loop principal (por passo, até `--max-steps`)

1. **Projeção**: o controller resume o estado (fases, achados, últimos comandos).
2. **Supervisor** decide a próxima tarefa (uma decisão por vez).
3. Se `task`, o **Executor** propõe um comando (tipado ou shell).
4. **Guard** classifica o comando:
   - `BLOCKED` → nunca executa;
   - `CAUTION` → exige aprovação humana (ou política automática);
   - `SAFE` → executa.
   O **escopo (allowlist)** é checado antes: qualquer host fora da lista é
   bloqueado. A **denylist tem precedência** sobre a allowlist.
5. A **ferramenta** executa; a saída (não confiável) é capturada.
6. **Histórico + auditoria** registram comando, veredito, status e digest.
7. Em `update_findings`, o **Sintetizador** extrai achados (IDs `F-01`, `F-02`...).
8. Um **Verifier independente** re-executa/recheca a evidência antes de marcar
   achado como `confirmado` (fail-closed).
9. Ao final (`done` / Ctrl+C / kill switch), gera **relatório markdown assinado**.

**Stall guard**: se o LLM repetir decisões sem progresso (comum em modelos
pequenos), após 3 decisões seguidas o controller **assume** e executa uma tarefa
`SAFE` padrão (`http_probe`, depois `dirfuzz`), registrando `controller_fallback`.

### Camada de segurança (determinística)

- **Escopo** (`safety/scope.py`): extrai URLs/IPs/domínios do comando e exige que
  todos estejam na allowlist; `127.0.0.1`/`localhost`/`::1` sempre liberados.
- **Guard de risco** (`safety/guard.py`): `SAFE` / `CAUTION` / `BLOCKED`.
  Ex.: `http_probe`, `dirfuzz`, `nmap -Pn -sT` = SAFE; `sqlmap`, `hydra`,
  `nmap -sS`, `nikto` = CAUTION; `rm -rf`, persistência, DoS, limpeza de logs,
  alvo fora do escopo = BLOCKED.
- **Kill switch**: criar `runs/<run_id>/kill.flag` interrompe o loop no próximo
  passo (verificado durante subprocessos ativos, com escalada de sinais).
- **Hardening**: redação de credenciais na auditoria (`redact`); saída de
  alvo tratada como dado não confiável (`untrusted`); execução **sem shell**
  (argv tipado); manifesto SHA-256 de evidência com caminho independente;
  log de mudança de escopo em tempo de execução (`scope_watch`); confiança de
  achado (`confidence`) e CVSS determinístico (`cvss`).

### Ferramentas

- Nativas (httpx): `http_probe`, `dirfuzz`.
- Shell tipadas (`ToolSpec`, argv sem shell): `nmap`, `sqlmap`, `dirsearch`,
  `feroxbuster`, `auth_login`, `browser`, `search_exploit`, ferramentas de
  binário (`bin_info`, `bin_strings`, `bin_symbols`, `bin_disasm`, `bin_harden`,
  `bin_hash`), etc. Cada `ToolSpec` tem schema, validação, builder de comando e
  parser tolerante; o catálogo é injetado no prompt do Supervisor/Executor.
- Cliente **MCP** genérico (`tools/mcp_client.py`) para servidores externos
  (ex.: Burp Suite), com transporte stdio, fail-closed.

### Memória e persistência

- **Estado do run**: `runs/<run_id>/state.json` (RunState + achados, com
  histórico resumido em digests; cada chamada de LLM é sem estado).
- **Grafo do alvo** (`memory.py`): ativos, portas, endpoints, credenciais,
  sessões, vulnerabilidades e arestas host→serviço→vuln.
- **Auditoria**: `runs/<run_id>/audit.jsonl` + `transcript.log` (eventos
  `llm_call`, `supervisor_decision`, `command_generated`, `guard`, `executed`,
  `controller_fallback`, `finding`, `lifecycle`, redigidos antes de gravar).
- **Engajamentos**: SQLite por engajamento (`engagements/store.py`), credenciais
  só como hash; relatórios Markdown/JSON/SARIF; assinatura formal do relatório.
- **Relatórios**: `runs/<run_id>/report.md`, `results.json`, SARIF; narrativa de
  cadeia de ataque, CVSS, detecções (Sigma/SPL/KQL) e métricas de tempo por fase.

### Superfície de uso

- **CLI** (`pentagent/cli.py`): `run`, `report`, `lab`, `demo`, `types`, `scope`,
  `mcp` (servidor MCP), `engagement`, `detect`, `viewer` (visualizador web local),
  `ci` (escopo por diff de CI/CD), `retest` (modo reteste de laudo anterior),
  `mcp-servers list`.
- **MCP server** (`mcp_server.py`): expõe para IDEs (Claude Code, Cursor) as
  tools `start_run`, `get_report`, `list_findings`, `kill_run`, `list_runs`
  (transporte stdio ou HTTP).
- **Viewer local** (`reporting/viewer.py`): leitura dos runs em loopback,
  read-only.
- **Harness de avaliação** (`eval/`): separa backend LLM do ambiente, mede
  cobertura, taxa de falso positivo, passos, tempo e nº de chamadas LLM.

### Fluxo de dados (para o diagrama de sequência)

Operador define escopo → Supervisor escolhe tarefa → Executor propõe comando →
Controller: checa escopo → Guard (SAFE/CAUTION/BLOCKED) → [HITL se CAUTION] →
Tool executa no alvo → saída volta como dado não confiável → histórico/auditoria →
Sintetizador extrai achados → Verifier independente valida → estado/grafo
atualizados → loop → relatório assinado + artefatos.

Gere agora os diagramas e a explicação.

## PROMPT (até aqui)

---

### Referências no repositório

- `docs/COMO-FUNCIONA.md` — visão funcional completa.
- `docs/ESTRUTURA.md` — mapa de diretórios e módulos.
- `docs/ANALISE-GRAPH-OF-AGENTS.md` — comparação com padrões multi-agente.
- `docs/POSICIONAMENTO.md` — posicionamento vs XBOW / PentestGPT / CAI.
- `pentagent/orchestrator.py`, `supervisor.py`, `executor.py`, `verifier.py`
  — núcleo do loop.
- `pentagent/safety/` — escopo, guard, auditoria, evidência, redação, CVSS,
  confiança, scope_watch.
