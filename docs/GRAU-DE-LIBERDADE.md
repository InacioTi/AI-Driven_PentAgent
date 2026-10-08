# Grau de liberdade do LLM por etapa do pipeline (P2.4)

Documento GERADO a partir de `pentagent/safety/llm_contract.py`
(`STAGE_FREEDOM`). Nao editar a mao: rode
`python -m pentagent.safety.llm_contract` para regenerar.

## Niveis de liberdade

- **`enum_fechado`** - conjunto finito validado pelo controller
- **`schema_fechado`** - validado contra schema/allowlist
- **`parametrizado`** - vira comando; sempre passa pelo Guard antes de executar
- **`texto_livre_informativo`** - narrativa para revisao humana; nao decide nada
- **`texto_do_alvo`** - derivado da saida do alvo; dado nao confiavel (P1.4)

## Campos por etapa

| Etapa | Campo | Nivel | Quem aperta | Se vier fora do contrato |
| --- | --- | --- | --- | --- |
| `supervisor` | `action` | `enum_fechado` | supervisor.parse_decision (task|done|update_findings) | task |
| `supervisor` | `phase` | `enum_fechado` | orchestrator._step_llm (PHASES) | recon |
| `supervisor` | `objective` | `texto_livre_informativo` | orcamento de passos + historico; nunca vira comando sozinho | - |
| `executor` | `tool` | `enum_fechado` | catalogo de ToolSpec + aliases (chave desconhecida = nao executa) | - |
| `executor` | `params` | `schema_fechado` | ToolSpec.validate/build_command; argentos virando argv (P1.3) | - |
| `executor` | `command` | `parametrizado` | Guard (escopo + risco + aprovacao) antes de qualquer execucao | - |
| `executor` | `rationale` | `texto_livre_informativo` | registrado no audit; nao entra em decisao | - |
| `executor` | `expected_evidence` | `texto_livre_informativo` | registrado no audit; nao entra em decisao | - |
| `verifier` | `baseline_command` | `parametrizado` | Guard + execucao guardada (controle) | - |
| `verifier` | `exploit_command` | `parametrizado` | Guard + execucao guardada (exploit) | - |
| `verifier` | `rationale` | `texto_livre_informativo` | auditoria; nao confirma achado | - |
| `verifier` | `expected_difference` | `texto_livre_informativo` | auditoria; a confirmacao e decidida pelo contraste bruto (P2.3) | - |
| `synth` | `title` | `texto_do_alvo` | cap de tamanho + delimitado (P1.4) | (sem titulo) |
| `synth` | `severity` | `enum_fechado` | coerce_severity (Critical|High|Medium|Low|Info) | Info |
| `synth` | `status` | `enum_fechado` | coerce_status (candidato|confirmado|falso_positivo) | candidato |
| `synth` | `phase` | `enum_fechado` | coerce_phase (PHASES) | recon |
| `synth` | `target` | `texto_do_alvo` | cap de tamanho + checagem de escopo (evento se fora do escopo) | - |
| `synth` | `description` | `texto_do_alvo` | cap + delimitado (P1.4) | - |
| `synth` | `evidence` | `texto_do_alvo` | cap + delimitado (P1.4) + ancoragem no bruto (P2.3) | - |
| `synth` | `remediation` | `texto_livre_informativo` | cap de tamanho | - |
| `synth` | `category` | `texto_livre_informativo` | sugere chave de dedup; nao decide severidade/status | - |
| `synth` | `parameter` | `texto_livre_informativo` | sugere chave de dedup; cap de tamanho | - |
| `tools` | `params.<campo>` | `schema_fechado` | ToolSpec schema (tipo, allowlist/enum, rejeicao com ToolValidationError) | - |

## Aperto aplicado nesta fase

- `synth.severity`, `synth.status` e `synth.phase` deixaram de ser texto
  livre: passaram a enum fechado com default seguro e registro do desvio.
- O objeto JSON do Synth passou a ter conjunto de chaves fechado: chaves
  desconhecidas sao descartadas e relatadas (nao entram no estado).
- Textos derivados do alvo tem cap de tamanho e seguem delimitados como
  dado nao confiavel nos prompts (P1.4).

## Confianca do achado (P3.1)

A confianca exposta por achado **nao** entra como campo de liberdade do
LLM: ela e DETERMINISTICA, derivada dos sinais ja registrados no achado
(caminho independente de evidencia do P2.3 + `status`), por
`pentagent.safety.confidence`. Nao ha etapa nova de LLM nem prompt novo -
o mapa de liberdade acima permanece o mesmo; o que muda e como o relatorio
e a auditoria EXPOEM a forca da evidencia de cada achado (faixas `alta`,
`media`, `baixa`, `nao_avaliada`).

## Risco residual assumido

- O Synth ainda pode declarar `status="confirmado"` diretamente, sem
  passar pelo caminho de evidencia do Verifier (P2.3). O `status` NAO e
  rebaixado (mudaria semantica de relatorio e de testes existentes): o
  que a P3.1 resolve e a CONFIANCA. Um `confirmado` declarado sem o
  caminho independente fica limitado por `CAP_UNVERIFIED` (< limiar de
  `alta`) e o motivo explicita que e alegacao, nao prova. Captura crua
  reproduzivel SEM promocao pelos dois sinais tambem nao alcanca `alta`
  (limitada por `CAP_UNPROMOTED`).
- A ancoragem do P2.3 e textual (tokens), nao semantica: ela detecta
  evidencia sem lastro no observado, nao julga se o contraste prova a
  vulnerabilidade.
- O score de confianca mede a forca da EVIDENCIA no run, nao a gravidade
  do achado nem a verdade absoluta da vulnerabilidade - e insumo para
  priorizacao humana, nao veredito.
