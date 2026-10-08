# Plano de design — PRIORIDADE 5 (modo de reteste)

> **Status:** PLANO PARA VALIDAÇÃO — nenhum código escrito ainda (por pedido
> explícito do operador). Cobre os 5 itens de P5, o **schema de dados novo**,
> os **conflitos com guardrails existentes** e como cada um é resolvido.

Princípio reforçado aqui (mais forte que no resto do projeto): **a IA não pode
inventar o passo de reteste**. Se o relatório anterior não tiver dados
suficientes, o resultado é **INCONCLUSIVO com motivo** — nunca um chute.

Regra de ouro do reteste: **ausência de reprodução NÃO significa "remediado"**.
Só declaramos REMEDIADO com **prova positiva** de mudança de comportamento.

---

## Visão geral do fluxo

```
relatório anterior (Markdown / template da empresa)
        │  (5.1) parsing determinístico, sem LLM
        ▼
runs/<run>/retest/cases.json      ← por achado: tool, payload, endpoint, evidência
        │  (5.2) monta ToolSpec/comando equivalente
        ▼
execução via pipeline normal  → Guard + Scope + HITL (idênticos ao pentest)
        │  (5.3) comparação de evidência (reusa Verifier/evidência pareada)
        ▼
runs/<run>/retest/results.json    ← CONFIRMADO | REMEDIADO | INCONCLUSIVO
        │  (5.4) relatório no template da empresa
        ▼
report-retest.md  (status por achado + nova evidência pareada)
```

---

## 5.1 — Ingestão do relatório anterior (parser determinístico)

### Módulo novo
`pentagent/retest/report_parser.py` — `parse_prior_report(path, template=None) -> list[RetestCase]`.

Aceita: (a) o relatório Markdown próprio do PentAgent, (b) um **template de
referência da empresa** (a ser fornecido). Estratégia: parser por **seções e
rótulos** (headings + listas `campo: valor`), tolerante mas **nunca inventivo**.
Quando o template da empresa for fornecido, adicionamos um "adapter" por
template (mapeia os rótulos dele para os campos canônicos abaixo).

### Schema novo — `runs/<run>/retest/cases.json`
```json
{
  "source_report": "cliente/relatorio-2026-09.md",
  "source_sha256": "…",
  "template": "empresa-acme-v1",
  "parse": { "total": 12, "sufficient": 10, "insufficient": 2 },
  "cases": [
    {
      "id": "RT-1",
      "finding_title": "SQLi em /login",
      "severity": "High",
      "target": "https://app.alvo.local",
      "method": "POST",
      "endpoint": "/login",
      "param": "username",
      "tool": "sqlmap",
      "payload": "' OR 1=1-- -",
      "original_evidence_ref": "report#f-3",
      "sufficient": true,
      "missing": []
    },
    {
      "id": "RT-2",
      "finding_title": "IDOR em /orders/{id}",
      "target": "https://app.alvo.local",
      "sufficient": false,
      "missing": ["endpoint", "payload"]
    }
  ]
}
```

### Contrato de suficiência (determinístico)
Um caso é `sufficient=true` **somente** se tiver, no mínimo: `target`, `tool` e
(`payload` **ou** `endpoint+param` com método). Faltando qualquer um →
`sufficient=false` e `missing=[...]`. Nunca inferimos do contexto.

### Eventos de auditoria
- `retest_parser_loaded` — `{source, sha256, total, sufficient, insufficient}`
- `retest_insufficient_data` — `{case_id, finding_title, missing}` (por achado)

### Conflito com guardrails + resolução
| # | Conflito | Resolução |
|---|---|---|
| C1 | "IA não inventa o passo" — risco de o parser completar lacunas via heurística. | Parser é 100% determinístico e **proibido** de preencher campo ausente; o que falta vira `missing`. |
| C2 | Relatório anterior é dado de fora (pode estar desatualizado/errado). | Tratado como **dado não confiável** (P1.4) e como *referência*, não como verdade: o resultado sai da **nova** execução, não do texto antigo. |

---

## 5.2 — Geração de caso de reteste reproduzível

### Módulo novo
`pentagent/retest/cases.py` — `build_retest_step(case) -> (tool_name, params)`.

Reusa o **mesmo** `ToolSpec`/registry (`pentagent/tools/spec.py`) que o pentest
normal. Ex.: `tool=sqlmap` + `payload` + `endpoint` → `TOOL_SPECS["sqlmap"]`
com params equivalentes. Se não houver ToolSpec equivalente → `INCONCLUSIVO`
(motivo `sem tool equivalente`), nunca improvisa um comando.

### Conflito com guardrails + resolução
| # | Conflito | Resolução |
|---|---|---|
| C1 | Reteste poderia "escapar" do pipeline para ser mais rápido. | Proibido: o reteste usa o **mesmo** dispatch, o **mesmo** `Guard` e o **mesmo** `Scope`, inclusive HITL. "Reteste passa pelas mesmas validações de escopo e risco que um teste novo." |
| C2 | Comando equivalente poderia diferir do original e gerar falso INCONCLUSIVO. | Se o passo montado divergir do original além do tolerado, marca-se o caso como `INCONCLUSIVO (passo não equivalente)` e registra o diff — sem executar às cegas. |

---

## 5.3 — Comparação de evidência (reusa o Verifier)

### Módulo novo
`pentagent/retest/compare.py` — reusa `pentagent/safety/evidence.confirm_finding`
(evidência pareada: controle vs. exploit, diff bruto + ancoragem textual).

### Regra de decisão (3 resultados, determinística)
```
tem potencial "exploit" reproduzível E evidência de vulnerabilidade reaparece?
        sim  → CONFIRMADO   (confiança herdada do Verifier: alta/média)
        não  →
             a execução do exploit rodou E o comportamento mudou de forma
             observável (controle/exploit divergem do padrão original)?
                    sim → REMEDIADO
                    não → INCONCLUSIVO (motivo: ambiente/condição não reproduzida)
```
Sem prova positiva de mudança → **INCONCLUSIVO**, nunca REMEDIADO.

### Schema novo — `runs/<run>/retest/results.json`
```json
{
  "run_id": "retest-20261008-1200-abc",
  "mode": "retest",
  "source_report": "cliente/relatorio-2026-09.md",
  "results": [
    { "id": "RT-1", "status": "CONFIRMADO", "confidence": "alta",
      "guard": {"verdict": "caution", "approved": true},
      "evidence": {"control": "…", "exploit": "…", "sha256": "…"},
      "reason": "" },
    { "id": "RT-2", "status": "INCONCLUSIVO",
      "reason": "dados insuficientes no relatorio (missing: endpoint, payload)" }
  ],
  "summary": { "confirmado": 5, "remediado": 3, "inconclusivo": 4 }
}
```

### Eventos de auditoria
- `retest_case_result` — `{case_id, status, confidence, guard_verdict, reason}`
- `retest_out_of_scope` — caso cujo alvo não está na allowlist do reteste

### Conflito com guardrails + resolução
| # | Conflito | Resolução |
|---|---|---|
| C1 | A promoção "confirmado" poderia reusar o mesmo parser do Synth (risco do P2.3). | Reteste usa o caminho **independente** de evidência já existente (captura bruta + ancoragem), não o JSON do Synth. |
| C2 | Tentação de tratar "não reproduziu" como "corrigido". | Regra explícita acima: REMEDIADO exige prova positiva; senão INCONCLUSIVO. |
| C3 | Semelhança com o pentest poderia inflar contagem de achados. | Resultado de reteste **não** cria achado novo; é um **status** sobre o achado do relatório anterior. |

---

## 5.4 — Relatório de reteste (mesmo template)

### Módulo novo
`pentagent/retest/report.py` — gera `report-retest.md` no **template da empresa**
(mesmo do relatório original), com:

- cabeçalho do reteste + hash do relatório-fonte;
- tabela de status por achado anterior:
  `| ID | Achado | Status | Confiança | Motivo |`
- **nova evidência pareada** por achado (reusa `evidence.evidence_section`);
- resumo `confirmado/remediado/inconclusivo`;
- a mesma seção "Ganho de Eficiência (tempo)" do P4 (reteste também é medido);
- assinatura/hash de integridade (reusa P3.6).

### Conflito com guardrails + resolução
| # | Conflito | Resolução |
|---|---|---|
| C1 | Template da empresa pode pedir campos que não temos. | Não inventamos: campo sem dado sai como `_não avaliado_` + motivo. |

---

## 5.5 — Escopo do reteste restrito (o guardrail mais sensível)

### Regra
Em `mode=retest`, o escopo do run = **alvos do relatório original ∩ allowlist
base do operador**. Nada de descoberta nova.

```yaml
# scope.yaml do reteste
mode: retest
retest:
  source_report: "cliente/relatorio-2026-09.md"
  allow_discovery: false          # DEFAULT: false (reteste ≠ pentest completo)
```

### Fluxo de guardrail
1. Fases ativas de descoberta (`recon`, `enumerate`) são **desabilitadas** em
   reteste (só rodam os passos dos casos).
2. Cada alvo de caso é validado com `Scope.contains_url`; fora → `retest_out_of_scope`
   e `INCONCLUSIVO`.
3. `allow_discovery=true` (opt-in explícito) liga o pentest completo — nunca por
   padrão e nunca por inferência.

### Conflito com guardrails + resolução
| # | Conflito | Resolução |
|---|---|---|
| C1 | Reteste poderia "crescer" e virar um pentest completo sem o operador pedir. | `allow_discovery=false` por default; descoberta só com opt-in explícito registrado em auditoria. |
| C2 | Alvo do relatório antigo pode já não estar na allowlist atual. | Interseção: se não está na allowlist atual → **não** testa (fail-closed), evento registrado. |
| C3 | HITL poderia ser relaxado "porque já foi testado antes". | HITL permanece: um reteste não herda aprovações antigas; CAUTION exige nova aprovação. |
| C4 | `Scope`/`Guard` são singletons do run normal. | Reteste instancia `Scope`/`Guard` próprios a partir da interseção — **não** muta o escopo global nem alarga a allowlist base. |

---

## Mudanças de infraestrutura previstas
- `RunConfig.mode` ganha valor `"retest"` (ao lado de `interactive|auto|dry`).
- Novo pacote `pentagent/retest/` (`report_parser.py`, `cases.py`, `compare.py`,
  `report.py`, `runner.py`).
- CLI: `pentagent retest --report <arquivo> [--template <nome>] [--allow-discovery]`.
- `state.json` ganha `retest` (dict) — retrocompatível (ausente = run normal).
- Novos eventos de auditoria (listados acima), todos passando pela redação P1.1.

## Testes planejados (`tests/test_p5_retest.py`)
- parser: achado completo → `sufficient=true`; achado incompleto → `missing` correto;
- caso sem tool equivalente → INCONCLUSIVO (não improvisa);
- decisão 3-vias: CONFIRMADO / REMEDIADO (prova positiva) / INCONCLUSIVO;
- "não reproduziu" **não** vira REMEDIADO;
- escopo: alvo fora da allowlist → `retest_out_of_scope`, sem execução; descoberta
  bloqueada por default; `allow-discovery` liga explicitamente;
- CAUTION exige nova aprovação (não herda HITL antigo);
- relatório no template + evidência pareada + resumo.

## Critérios de aceite
- Nenhum passo de reteste é inventado (lacuna → INCONCLUSIVO com motivo).
- Nenhuma expansão de escopo sem `allow_discovery` explícito.
- REMEDIADO só com prova positiva de mudança de comportamento.
- Todo reteste passa por Guard + Scope + HITL, com auditoria redigida.

## Perguntas abertas para o operador
1. Qual é o **formato exato** do "relatório técnico anterior" da empresa
   (template de referência)? Com um exemplo real, escrevo o adapter do parser.
2. Quando não há **ToolSpec equivalente** ao passo original, preferimos
   INCONCLUSIVO (conservador, sugerido) ou permitir um `--comando-livre`
   auditado+aprovado por humano?
3. O reteste deve poder rodar **contra staging/cópia** do alvo original (mesma
   rota, host diferente) — precisa de campo para remapear host?
