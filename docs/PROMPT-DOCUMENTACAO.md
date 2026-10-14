# Prompt para gerar a documentação completa do projeto (para o Claude)

Este arquivo contém **um prompt pronto para copiar e colar**. Ele pede à IA a
documentação de arquitetura/engenharia do AI-Driven PentAgent, já com o contexto
necessário para ela entender **como a aplicação funciona por dentro**, e com a
regra explícita de **criar somente o que julgar necessário**.

- Complementa `docs/PROMPT-ARQUITETURA.md` (que pede apenas *diagramas*).
- Não duplica `docs/COMO-FUNCIONA.md`, `docs/DEPLOY.md`, `docs/COMO-USAR.md`,
  `CONTRIBUTING.md` e `SECURITY.md`: o prompt manda reaproveitar e apontar para
  eles.

## Como usar

1. **Se a IA tiver acesso ao repositório** (Claude Code, Cursor, ou Claude com o
   repo em contexto): cole o bloco abaixo e diga apenas "execute o prompt no
   repositório". Ela vai ler o código e usar o código como fonte de verdade.
2. **Se a IA não tiver acesso ao repositório** (chat web): cole o bloco abaixo
   *inteiro*. O bloco "Contexto verificado" já descreve o sistema o suficiente
   para gerar os documentos; o restante é inferência que deve ser marcada.
3. Entregue em rodadas (o prompt já define a ordem de prioridade) — assim você
   revisa antes de deixar a IA escrever 20 documentos.

---

## PROMPT (copiar daqui)

Você é um arquiteto de software sênior + tech writer. Vou te pedir a
documentação técnica completa de um sistema Python já existente. **Não invente
nada**: o código no repositório é a única fonte de verdade.

### 0. Regra número um: curadoria

Minha lista de candidatos abaixo tem ~55 documentos. Eu **não quero 55
documentos**. Quero o **conjunto mínimo que uma equipe (dev, segurança, QA, ops)
consiga ler e manter**. Portanto:

- **Consolide agressivamente.** Itens que descrevem o mesmo assunto viram
  **seções** de um único documento.
- **Descarte** o que não se aplica ao sistema real (ex.: RBAC multiusuário num
  agente local single-user) — mas registre o descarte e o motivo na tabela de
  decisão final.
- **Não recrie** o que já existe no repositório: reaproveite e **referencie**
  (links relativos).
- Cada documento deve ter **no máximo ~1 página de leitura** (250–400 palavras)
  + diagramas. Se passar disso, divida ou corte.
- Público-alvo: **todas as equipes**, inclusive quem não conhece o código.
  Linguagem simples, sem jargão não explicado, glossário no fim do índice.
- Se faltar informação para afirmar algo, escreva **`[A CONFIRMAR]`** em vez de
  inventar. Nunca invente porte, versão, CVE, número de testes ou nome de
  arquivo.

### 1. Contexto verificado (extraído do código — trate como base)

**O que é.** Agente de pentest autônomo orientado por LLM, com **controller
determinístico**, guardrails, escopo obrigatório (allowlist), aprovação humana
(HITL) e trilha de auditoria. Python 3.10+, roda em Linux/macOS/Windows e em
Docker/VPS. Agnóstico de provedor de LLM. Uso restrito a lab e alvos
autorizados. Licença MIT; inspirado no curso *AI-Driven Pentest* (AulasHack).

**Invariante arquitetural.** *A IA nunca é a autoridade.* Os LLMs produzem
decisões em JSON; o controller determinístico valida escopo, risco,
repetição e condições de parada **antes** de executar qualquer coisa. Nenhum
comando toca o alvo sem passar por escopo + guard de risco.

**Papéis de LLM (4, stateless — um por chamada).** `supervisor` (decide a próxima
tarefa), `executor` (propõe UM comando + ferramenta), `verifier` (valida achado /
re-executa POC), `synth` (extrai achados do histórico). Prompts em `prompts/*.md`
(sobrescrevem o default embutido no código). Roteamento de modelo por papel em
`config/roles.example.yaml`; custo em `pentagent/pricing.py`.

**Loop de execução.** Fases metodológicas simplificadas (PTES):
`recon → enumerate → test → exploit → verify`. Passo a passo: projeção do estado
→ supervisor decide → executor propõe comando → guard avalia → tool executa →
histórico/auditoria → sintetizador extrai achados → relatório. Robustez:
**stall guard** (após N decisões sem progresso, o controller assume e executa uma
tarefa SAFE padrão, evento `controller_fallback`) e **kill switch**
(`runs/<run_id>/kill.flag`).

**Camada de segurança** (`pentagent/safety/`): `scope.py` (allowlist de
host/IP/CIDR/domínio; `127.0.0.1`/`localhost`/`::1` sempre permitidos),
`scope_watch.py` (detecção de mudança de escopo em tempo de execução),
`guard.py` (veredito `SAFE` / `CAUTION` / `BLOCKED`), `audit.py` (JSONL),
`redact.py` (redação de credenciais na trilha), `untrusted.py` (saída de
ferramenta tratada como DADO, mitigação de prompt injection), `confidence.py`
(score determinístico por achado), `cvss.py` (CVSS v3.1 base determinístico),
`evidence.py` (caminho de evidência independente do verifier), `llm_contract.py`
(grau de liberdade do LLM por etapa).

**Ferramentas** (`pentagent/tools/`): `http_probe`, `dirfuzz` (nativas, httpx),
`nmap` (shell; `-Pn -sT`=SAFE, scans raw=CAUTION), `cmd` (shell genérico, sempre
avaliado pelo guard), `browser.py` (SPAs), `auth.py`/`session.py` (login/cookies),
`mcp_client.py` (cliente MCP), `burp_mcp.py`. O catálogo é injetado nos prompts
a cada passo.

**Artefatos por execução** (`runs/<run_id>/`): `state.json` (memória/grafo do
alvo), `audit.jsonl` (eventos `llm_call`, `supervisor_decision`,
`command_generated`, `guard`, `executed`, `controller_fallback`, `finding`,
`lifecycle`), `transcript.log`, `report.md`, `report.sarif`,
`findings.defectdojo.json`, `findings.faraday.json`, `kill.flag`.

**CLI** (`python -m pentagent`, `pentagent/cli.py`): `run`, `report`, `lab`,
`demo`, `types` (`list|show|new|validate|add-item|rm-item`), `scope`, `mcp`
(stdio/http, token), `engagement` (`init|list|stats|show|export|handoff`),
`detect` (regras Sigma/SPL/KQL), `viewer` (read-only dos runs), `ci` (escopo de
CI/CD derivado do diff), `retest` (reexecuta achados de laudo anterior),
`mcp-servers list`.

**Pacotes** (`pentagent/`): `cli`, `config`, `llm` (+ `MockClient` offline),
`orchestrator`, `supervisor`, `executor`, `verifier`, `memory`, `pricing`,
`mcp_server`, `safety`, `tools`, `reporting` (`report`, `sarif`, `viewer`,
`attack_chain`, `detections`, `signature`, `timing`), `engagements`
(`store`, `scope_file`, `profiles`, `ci_scope`, `api_spec`), `retest`,
`knowledge` (`rag`, `mitre`).

**Subsistemas complementares**: `eval/` (harness de avaliação: `suites.py`,
`docker_target.py`, `xben.py`, `harness.py`, `run.py` com
`list|run|fp-sample|dashboard`, `fp_sample.py`, `dashboard.py`, `results/`);
`benchmarks/` (descritores de alvo/desafio); `lab/` (app intencionalmente
vulnerável + `docker-compose.yml`, em `127.0.0.1:8008`); `engagements/`
(SQLite store, `engagements.db`); `config/` (`scope.example.yaml`,
`roles.example.yaml`, `manual_baseline.yaml`, `pentest-types/`); `scripts/`
(install, run-lab, verify, unit systemd); `Dockerfile` na raiz;
`.github/workflows/ci.yml`; `Makefile` (`install|test|lint|cov|demo|lab|verify|
clean`).

**Custos/uso**: tokens in/out, custo e latência por chamada; rótulo
`usage_source` (provider vs estimado) no relatório; `pentagent/reporting/timing.py`
mede duração do run por janela de ciclo de vida.

**Estado atual (confira no repo, não confie em prosa antiga)**: suíte com ~867
testes passando, `ruff` limpo, cobertura global ~83% branch com gates mais
altos nos módulos de segurança. **Atenção:** `docs/COMO-FUNCIONA.md` (seções 8 e
9) está **desatualizado** (fala de 30 testes e marca como "[PLANEJADO]" coisas já
implementadas). Fonte de verdade do estado: o código,
`git log`/`CHANGELOG.md` e `docs/REVISAO-CLAUDE-FASE15.md`.

### 2. Como descobrir o resto (se você tem acesso ao repositório)

Antes de escrever qualquer coisa, faça esta leitura mínima e **cite os caminhos
reais** nos documentos:

1. `README.md`, `docs/ESTRUTURA.md`, `CHANGELOG.md`, `docs/REVISAO-CLAUDE-FASE15.md`
2. `pentagent/cli.py` (lista completa de comandos e flags) e `pentagent/orchestrator.py`
   (o loop real, na ordem em que acontece)
3. `pentagent/safety/*.py` (docstrings = políticas reais) e `pentagent/tools/*.py`
4. `pentagent/reporting/*.py`, `eval/README.md`, `benchmarks/README.md`
5. `Dockerfile`, `lab/docker-compose.yml`, `.github/workflows/ci.yml`, `Makefile`
6. `tests/` (nomes dos arquivos revelam quais garantias existem de fato)
7. `runs/<algum_run>/state.json` + `audit.jsonl` (formato real dos artefatos)

Regra de honestidade: para cada afirmação use uma destas marcas —
**[VALIDADO]** (tem teste/código/artefato que comprova), **[IMPLEMENTADO]**
(existe no código, sem teste específico), **[PLANEJADO]** (só no
`docs/ROADMAP.md`), **[A CONFIRMAR]** (você não conseguiu verificar).

### 3. Minha lista de candidatos → consolide assim

Use esta consolidação como ponto de partida (pode ajustar, justificando):

**Arquitetura e diagramas (14 itens → ~6 documentos em `docs/arquitetura/`)**

| Item que eu pedi | Onde entra |
|---|---|
| C4 Nível 1 (contexto) + C4 Nível 2 (containers) | `docs/arquitetura/01-contexto-e-containers.md` |
| C4 Nível 3 (componentes) + arquitetura geral + arquitetura dos agentes de IA + integração entre serviços/ferramentas | `docs/arquitetura/02-componentes-e-agentes.md` |
| Fluxo de execução do pentest + diagrama de sequência + diagrama de estados + DFD | `docs/arquitetura/03-fluxos-sequencia-e-estados.md` |
| Modelo de dados / ER | `docs/arquitetura/04-modelo-de-dados.md` |
| Arquitetura de rede e isolamento + deployment + permissões e limites de confiança | `docs/arquitetura/05-rede-isolamento-e-deploy.md` |
| Tratamento de erros, retentativas e recuperação | `docs/arquitetura/06-erros-e-recuperacao.md` |

**Documentos técnicos (16 itens → ~6 documentos)**

| Item que eu pedi | Onde entra |
|---|---|
| PRD + SRS + requisitos funcionais + requisitos não funcionais | `docs/produto/PRD-e-requisitos.md` |
| Casos de uso e fluxos de negócio | `docs/produto/casos-de-uso.md` |
| SAD | `docs/arquitetura/SAD.md` (índice/visão que aponta para 01–06) |
| ADRs | `docs/adr/ADR-000N-titulo.md` (1 arquivo por decisão, formato abaixo) |
| Especificação do modelo de dados | já em `04-modelo-de-dados.md` |
| Especificação da API (OpenAPI/Swagger) | `docs/referencia/api-mcp-e-cli.md` |
| Contratos de comunicação entre módulos | `docs/referencia/contratos-entre-modulos.md` |
| Sistema de agentes e orquestração | já em `02-componentes-e-agentes.md` |
| Registro e execução de ferramentas | `docs/referencia/catalogo-de-ferramentas.md` |
| Mecanismo de políticas e autorização | `docs/seguranca/escopo-e-autorizacao.md` |
| Descobertas, evidências e relatórios | `docs/referencia/achados-evidencias-e-relatorios.md` |
| Logs, métricas e observabilidade | `docs/referencia/observabilidade.md` |
| Configuração e gestão de segredos | `docs/seguranca/segredos-e-configuracao.md` |

**Segurança (9 itens → ~5 documentos em `docs/seguranca/`)**

| Item que eu pedi | Onde entra |
|---|---|
| Threat model + limites de confiança + superfícies de ataque + segurança de rede/egress | `docs/seguranca/threat-model.md` |
| Autenticação, autorização e RBAC | seção de `threat-model.md` (ou descarte justificado: agente local single-user; o único ponto de auth é o token do `mcp --transport http`) |
| Política de escopo e autorização dos alvos | `docs/seguranca/escopo-e-autorizacao.md` |
| Sandbox e isolamento de execução | `docs/seguranca/sandbox-e-isolamento.md` |
| Gestão de credenciais e segredos | `docs/seguranca/segredos-e-configuracao.md` |
| Auditoria e rastreabilidade das ações dos agentes | `docs/referencia/observabilidade.md` (§ auditoria) |
| Plano de resposta a incidentes | `docs/seguranca/resposta-a-incidentes.md` |

**Qualidade e testes (7 itens → ~3 documentos em `docs/qualidade/`)**

| Item que eu pedi | Onde entra |
|---|---|
| Plano de testes + unitários/integração/E2E + testes de segurança + desempenho/concorrência/escala | `docs/qualidade/plano-de-testes.md` |
| Avaliação dos agentes e modelos de IA + estratégia de falsos positivos | `docs/qualidade/avaliacao-de-agentes.md` (aponte para `eval/README.md` e `benchmarks/README.md` em vez de recopiar) |
| Critérios de aceitação e DoD | `docs/qualidade/dod.md` |

**Infraestrutura e operação (9 itens → ~4 documentos em `docs/operacao/`)**

| Item que eu pedi | Onde entra |
|---|---|
| Ambientes (dev/homolog/prod) | `docs/operacao/ambientes.md` |
| Containers e imagens + CI/CD + versionamento/dependências | `docs/operacao/containers-ci-e-dependencias.md` |
| Backup e recuperação de desastres | `docs/operacao/backup-e-recuperacao.md` |
| Runbooks operacionais | `docs/operacao/runbooks.md` |
| Guia de instalação e configuração | **não recriar** → apontar para `docs/DEPLOY.md` |
| Guia de desenvolvimento e contribuição | **não recriar** → apontar para `CONTRIBUTING.md` |
| README principal | **não recriar** → apontar para `README.md` |

Se você concluir que algum documento inteiro é dispensável, **não crie** — só
registre na tabela de decisão.

### 4. Convenções obrigatórias de saída

- **Diagramas em Mermaid** dentro do próprio Markdown (`flowchart` para
  componentes/fluxo, `sequenceDiagram` para sequência, `stateDiagram-v2` para
  estados, `erDiagram` para dados). Nada de imagem binária.
- **Todo diagrama precisa de legenda curta** explicando cada bloco e seta.
- **Diferencie visualmente** três zonas: **LLMs (não confiáveis)** ×
  **controller determinístico (autoridade)** × **ferramentas/persistência**.
  O ponto central a transmitir: *a IA propõe, o código valida e executa*.
  Marque onde há **gate humano (HITL)** e onde ficam os **artefatos de auditoria**.
- **ADRs** no formato: `Status` (Aceito/Proposto/Substituído), `Contexto`,
  `Decisão`, `Consequências` (positivas e negativas), `Alternativas
  consideradas`. Um ADR para cada decisão estrutural que já está no código
  (ex.: controller determinístico em vez de "executar o que o LLM diz"; guard de
  risco em 3 níveis; auditoria JSONL append-only + redação de credenciais;
  saída de ferramenta tratada como dado; achado só vira confirmado com evidência
  independente; CVSS/confiança determinísticos em vez de rótulo do LLM).
- **Cabeçalho padrão** em cada documento: `Título`, `Status` (rascunho),
  `Última atualização` (sem inventar data — use `[data]`), `Público-alvo`,
  `Documentos relacionados` (links relativos).
- **Nomes de arquivo** em minúsculas, sem acento, `docs/<área>/<arquivo>.md`.
- **Não escreva código novo.** Se citar código, cite o caminho e o trecho reais.
- **Idioma: português do Brasil.**

### 5. Entregável

1. `docs/INDICE-DOCUMENTACAO.md` — índice navegável de toda a documentação,
   com **qual documento serve a qual equipe** e um **glossário** no fim
   (controller determinístico, guard, HITL, escopo/allowlist, kill switch,
   stall guard, achado/evidência, run, engagement, reteste, XBEN, MCP).
2. Os documentos aprovados na curadoria, **nesta ordem de prioridade** (pare e me
   mostre o resultado depois de cada grupo):
   1. índice + `01-contexto-e-containers` + `02-componentes-e-agentes`
   2. `03-fluxos-sequencia-e-estados` + `06-erros-e-recuperacao`
   3. `04-modelo-de-dados` + `05-rede-isolamento-e-deploy`
   4. `docs/seguranca/*`
   5. `docs/referencia/*`
   6. `docs/produto/*` + `docs/qualidade/*` + `docs/operacao/*` + `docs/adr/*`
3. **Tabela de decisão final** (pode ser uma seção do índice):

   | Item que eu pedi | Documento criado / seção | Ação (criado / consolidado / apontado / descartado) | Justificativa |

4. **Lista de lacunas**: tudo que ficou `[A CONFIRMAR]` ou que você achou
   inconsistente no repositório (ex.: documentação desatualizada em relação ao
   código), para eu resolver.

Antes de começar, me responda com o **plano de curadoria** (quais documentos você
vai criar, quais vai consolidar, quais vai descartar e por quê) e espere meu OK.

## PROMPT (até aqui)
