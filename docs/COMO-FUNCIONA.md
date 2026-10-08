# Como funciona o AI-Driven PentAgent

Guia completo do funcionamento do projeto e da evolução planejada.
Para instalar e rodar, veja **[DEPLOY.md](DEPLOY.md)**. Para o plano de
implementação por fases, veja **[ROADMAP.md](ROADMAP.md)**.

> ⚠️ **Uso restrito a laboratório e alvos autorizados.** O projeto foi
> desenhado para *impedir* que a IA saia do escopo, mas isso não transfere
> autorização. Testar sistemas de terceiros sem permissão é crime
> (Brasil: Lei nº 12.737/2012, art. 154-A do CP).

---

## 1. O que é

Um **agente de pentest autônomo** orientado por LLM, com **controller
determinístico, guardrails, escopo obrigatório, aprovação humana (HITL)** e
**trilha de auditoria**. Inspirado no curso *AI-Driven Pentest* (AulasHack),
mas a evolução vai além dele (ver seção 8).

O código é **agnóstico de provedor de LLM** e roda em qualquer máquina
(Linux, Windows, macOS) ou VPS.

---

## 2. Filosofia: a IA nunca é a autoridade

A diferença central em relação a "só chamar um LLM e executar o que ele diz"
é arquitetural:

1. **Escopo (allowlist)** — o operador humano define os alvos. Comandos que
   citem qualquer host fora da lista são **bloqueados** antes de executar.
2. **Guard de risco** — todo comando gerado pela IA é classificado como
   `SAFE` (auto), `CAUTION` (exige aprovação humana) ou `BLOCKED` (negado).
3. **Kill switch** — crie `runs/<run_id>/kill.flag` e o loop para no próximo passo.
4. **Auditoria** — cada decisão, chamada de LLM, comando, veredito e achado
   vai para `runs/<run_id>/audit.jsonl` + `transcript.log`.
5. **Relatório assinado por humano** — a IA gera o rascunho; a assinatura é
   do(a) pentester.

A IA **propõe**; o controller determinístico **valida e executa**.

---

## 3. Arquitetura

```
                 ESCOPO (allowlist do operador)
                          |
   +----------------------v----------------------+
   |            ORQUESTRADOR (determinístico)     |
   |  valida JSON, escopo, risco, repetições,     |
   |  stop conditions, kill switch e stall guard  |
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

- **Controller determinístico** (padrão inspirado em PentestGPT V2 / CAI): o
  LLM escolhe, o código valida e executa. O plano **nunca** vem só do modelo.
- **Fases metodológicas** (PTES simplificado):
  `recon → enumerate → test → exploit → verify`.
- **Memória persistente**: `state.json` com histórico resumido (digests) —
  cada chamada de LLM é sem estado; a memória vive no controller.

---

## 4. Os papéis (LLMs)

| Papel | Entrada | Saída | Módulo |
|---|---|---|---|
| **Supervisor** | projeção do estado (fases, achados, histórico) + catálogo de ferramentas | UMA decisão JSON: `task` / `done` / `update_findings` | `pentagent/supervisor.py` |
| **Executor** | o estado + a tarefa atual + catálogo | UM comando + ferramenta + rationale | `pentagent/executor.py` |
| **Sintetizador** | o histórico de execuções | lista de achados com evidência | `pentagent/executor.py` (`SYNTH_SYSTEM`) |

Os prompts de cada papel vivem em `prompts/*.md` e são **sobrescritos em tempo
real** se o arquivo existir (senão usam o texto default embutido no código).

---

## 5. O loop, passo a passo

Para cada passo (até `--max-steps`):

1. **Projeção** — o controller monta um resumo compacto do estado
   (fases, achados, últimos comandos + digests).
2. **Supervisor decide** a próxima tarefa (uma decisão por vez).
3. Se a decisão for `task`, o **Executor propõe** um comando.
4. **Guard avalia** o comando:
   - `BLOCKED` → não executa;
   - `dry` → registra o plano e não executa;
   - `CAUTION` → pede aprovação humana (ou auto, conforme o modo);
   - `SAFE` → executa.
5. **Tool executa** e a saída é capturada;
6. **Histórico + auditoria** registram comando, status e digest.
7. Quando o Supervisor decide `update_findings`, o **Sintetizador** extrai
   achados do histórico; IDs são reatribuídos (`F-01`, `F-02`, ...).
8. Ao final (ou em `done` / Ctrl+C / kill switch), gera **relatório markdown**.

### Stall guard (robustez do loop)

Modelos pequenos (ex.: `llama3.2`) às vezes repetem `update_findings`
indefinidamente, queimando passos sem produzir observação. O controller
detecta e reage de forma determinística:

- a cada decisão sem progresso, injeta uma **nota corretiva** no prompt;
- após **3 decisões seguidas** sem progresso, o **controller assume** e
  executa uma tarefa `SAFE` padrão (`http_probe`, depois `dirfuzz`),
  registrando o evento `controller_fallback` na auditoria;
- o contador zera assim que há progresso.

---

## 6. Camada de segurança

**Escopo** (`safety/scope.py`) — extrai URLs, IPs e domínios de cada comando
e exige que *todos* estejam na allowlist. `127.0.0.1`, `localhost` e `::1`
são sempre permitidos (infraestrutura da própria máquina).

**Guard de risco** (`safety/guard.py`):

| Veredito | Exemplos | Política default |
|---|---|---|
| `SAFE` | `http_probe`, `dirfuzz`, `nmap -Pn -sT` | executa automaticamente |
| `CAUTION` | `sqlmap`, `hydra`, `nmap -sS`, `powershell`, `nikto` | pede aprovação humana |
| `BLOCKED` | `rm -rf`, `del /s`, persistência, DoS, limpar logs, alvo fora do escopo | nunca executa |

**Kill switch** — `touch runs/<run_id>/kill.flag` (ou `New-Item` no PowerShell)
para o loop no próximo passo, com graça e relatório.

**Auditoria** (`runs/<run_id>/audit.jsonl`) — eventos `llm_call`,
`supervisor_decision`, `command_generated`, `guard`, `executed`,
`controller_fallback`, `finding`, `lifecycle`.

---

## 7. Ferramentas

| Ferramenta | Tipo | Risco | Descrição |
|---|---|---|---|
| `http_probe` | nativa (httpx) | SAFE | probe de URLs: status, server, título, redirects |
| `dirfuzz` | nativa (httpx) | SAFE | descoberta de diretórios com wordlist embutida |
| `nmap` | shell | SAFE com `-Pn -sT`; CAUTION em scans raw | varredura de portas |
| `cmd` | shell genérico | depende do comando | `curl`, `whatweb`, `nslookup`... sempre avaliado pelo guard |

O catálogo é injetado no prompt do **Supervisor e do Executor** a cada passo.

---

## 8. Melhorias planejadas (além do curso)

Esta seção registra a evolução discutida. **Estado honesto:** os itens
marcados **[IMPLEMENTADO]** já estão no código e testados (30 testes
passando); os marcados **[PLANEJADO]** estão especificados no `ROADMAP.md`
e **ainda não foram codados**.

- **[IMPLEMENTADO]** Controller determinístico com validação de escopo, risco,
  repetição e stop conditions.
- **[IMPLEMENTADO]** Stall guard (recuperação de loop travado).
- **[IMPLEMENTADO]** IDs de achados únicos e sequenciais.
- **[IMPLEMENTADO]** Prompt do supervisor com catálogo de ferramentas.
- **[PLANEJADO]** **Validador independente (Verifier)** — nenhum achado vira
  `confirmado` sem re-executar o POC / checar a evidência. É a resposta
  arquitetural à alucinação (padrão usado pelo XBOW). *Fase 2 — prioridade máxima.*
- **[PLANEJADO]** **Ferramentas tipadas (Tool & Skill Layer)** — schema
  explícito de entrada/saída em vez de shell genérico; ataca a maior classe
  de falhas ("Type A": binário/flags/parse errados). *Fase 3 — prioridade máxima.*
- **[PLANEJADO]** **Memória estruturada (grafo do alvo)** — ativos, endpoints,
  credenciais, sessões e edges host→serviço→vuln, em vez de só digests. *Fase 4.*
- **[PLANEJADO]** **RAG de exploração + mapeamento MITRE ATT&CK** — busca de
  conhecimento (CVE/PoC) e classificação dos achados para valor de negócio. *Fase 5.*
- **[PLANEJADO]** **Auth/sessão + browser (SPAs)** — login, cookies e
  Playwright para apps modernas (React/FastAPI). *Fase 6.*
- **[PLANEJADO]** **MCP server** — expor o agente para IDEs (Claude Code,
  Cursor). *Fase 7.*
- **[PLANEJADO]** **Harness de avaliação próprio** — medir de forma
  reprodutível (padrão Cochise: separar backend LLM do ambiente). *Fase 8.*
- **[PLANEJADO]** **Roteamento de modelo por papel** — supervisor caro /
  executor barato / verifier médio. *Fase 1.*

### Modelos recomendados (out/2026)

| Papel | Modelo | Por quê |
|---|---|---|
| supervisor | Claude Opus 5.5 | líder em agentes complexos e coding |
| supervisor (custo) | Claude Sonnet 5.5 | lidera coding com custo menor |
| executor | DeepSeek V4.1 Flash / Gemini 3.8 Flash | alto volume, 1M ctx, baratos |
| synth | modelo barato | tarefa estruturada |
| verifier | Claude Sonnet 5.5 | rigor razoável, custo médio |
| local/open | Qwen3.8-27B / DeepSeek V4 Pro | roda sem chave |

> `llama3.2` (3B) serve **apenas** para smoke test — não use como backend de decisão.

### Ferramentas de desenvolvimento

- **Claude Code** (agent-first, terminal-native): melhor para delegar tarefas
  multi-arquivo e rodar os testes até o build ficar verde.
- **Cursor** (IDE-first): melhor se você prefere edição visual e multi-provedor.
- Ambos rodam os mesmos modelos (ex.: Opus 5.5) e suportam **MCP** — a escolha
  é de *workflow*, não de qualidade de modelo.

---

## 9. Estado atual e limitações honestas

- **30 testes** passando (`pytest tests/ -q`): guardrails, parsers, E2E auto,
  E2E dry e stall guard.
- Smoke test real validado com **Ollama/llama3.2** contra o lab: 6 comandos
  SAFE executados e 4 achados produzidos (`F-01`..`F-04`).
- **Limitação:** os achados refletem a qualidade do modelo. `llama3.2` (3B)
  gera títulos genéricos; o pipeline e os guardrails funcionam
  independentemente do modelo.
- **Limitação:** o lab e a validação cobrem apenas localhost/autorizado.
- **Limitação:** as melhorias da seção 8 (Verifier, tools tipadas, memória em
  grafo, RAG/MITRE, browser, MCP, eval) ainda **não** estão implementadas.

---

## 10. Referências

- Curso **AI-Driven Pentest** — Iran Macedo (AulasHack), CC BY 4.0:
  <https://github.com/ifmacedo/AI-Driven_Pentest>
- PentestGPT (USENIX Security 2024) — tarefa de pentest em árvore
- CAI framework (aliasrobotics, MIT)
- Survey de LLM-pentest 2026; Excalibur (arXiv 2602.17622); XBOW
- OWASP Testing Guide / PTES / MITRE ATT&CK
