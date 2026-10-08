"""
pentagent.retest.report - Fase 14 / P5.6: relatorio de reteste.

Gera um laudo de reteste em Markdown, separado em tres secoes que NUNCA se
misturam: ``persistem``, ``corrigidos`` e ``inconclusivos``. A separacao explicita
existe para que um reteste que nao conseguiu executar nao seja lido como
remediacao.

Reaproveita as secoes ja existentes do produto:
  * ``pentagent.reporting.timing.markdown_section`` (ganho de eficiencia);
  * ``pentagent.reporting.signature.markdown_section`` (assinatura HMAC).

Nada aqui e gerado por LLM: os numeros vem dos resultados do reteste e da
trilha de auditoria.
"""
from __future__ import annotations

from pathlib import Path
from typing import List, Optional

from pentagent.reporting.signature import markdown_section as signature_section
from pentagent.reporting.timing import markdown_section as timing_section
from pentagent.retest.compare import (CORRIGIDO, INCONCLUSIVO, PERSISTE,
                                      RetestResult, summarize)
from pentagent.retest.report_parser import PriorReport
from pentagent.retest.scope import RetestScopeResult

_DECISION_LABEL = {
    PERSISTE: "Persiste (vulnerabilidade ainda reproduzivel)",
    CORRIGIDO: "Corrigido (assinatura nao reaparece)",
    INCONCLUSIVO: "Inconclusivo (nao se pode afirmar correcao)",
}


def _result_block(r: RetestResult) -> List[str]:
    out: List[str] = []
    sev = f"[{r.prior_severity}] " if r.prior_severity else ""
    out.append(f"### {sev}{r.title or r.case_id} (`{r.case_id}`)")
    out.append("")
    out.append(f"- **Alvo:** `{r.target or '?'}`")
    out.append(f"- **Ferramenta:** `{r.tool or '?'}`")
    if r.command:
        out.append(f"- **Comando reexecutado:** `{r.command}`")
    if r.signature:
        out.append(f"- **Assinatura verificada:** `{r.signature[:120]}`")
    out.append(f"- **Motivo da decisao:** {r.reason}")
    if r.output_sha256:
        out.append(f"- **SHA-256 da saida bruta:** `{r.output_sha256}` "
                   f"({r.output_chars} char)")
    out.append("")
    if r.evidence:
        out.append("```text")
        out.append(r.evidence)
        out.append("```")
        out.append("")
    return out


def _section(title: str, results: List[RetestResult], empty_msg: str) -> List[str]:
    md: List[str] = [f"## {title}", ""]
    if not results:
        md.append(empty_msg)
        md.append("")
        return md
    for r in results:
        md.extend(_result_block(r))
    return md


def render_retest_report(prior: PriorReport, scope_result: RetestScopeResult,
                         results: List[RetestResult],
                         run_dir: Optional[Path] = None,
                         started: str = "", finished: str = "",
                         events: Optional[List[dict]] = None) -> str:
    """Monta o Markdown do relatorio de reteste."""
    s = summarize(results)
    md: List[str] = ["# Relatorio de Reteste (Fase 14 / P5)", ""]
    md.append("Este laudo reexecuta os achados de um relatorio anterior e "
              "classifica cada um em **persiste**, **corrigido** ou "
              "**inconclusivo**. A decisao nao usa LLM: compara a assinatura "
              "reproduzivel declarada no laudo com a saida bruta observada.")
    md.append("")
    md.append("| Metrica | Valor |")
    md.append("|---|---|")
    md.append(f"| Laudo fonte | `{prior.path or '(texto embutido)'}` |")
    if prior.sha256:
        md.append(f"| SHA-256 do laudo | `{prior.sha256}` |")
    md.append(f"| Formato / template | {prior.format} / `{prior.template}` |")
    md.append(f"| Casos no laudo | {prior.total} |")
    md.append(f"| Casos suficientes | {prior.sufficient} |")
    md.append(f"| Casos insuficientes | {prior.insufficient} |")
    md.append(f"| Retestados (no escopo) | {len(scope_result.allowed)} |")
    md.append(f"| Bloqueados por escopo | {len(scope_result.blocked)} |")
    md.append(f"| **Persistem** | **{s['persiste']}** |")
    md.append(f"| **Corrigidos** | **{s['corrigido']}** |")
    md.append(f"| **Inconclusivos** | **{s['inconclusivo']}** |")
    if started or finished:
        md.append(f"| Janela | {started or '?'} -> {finished or '?'} |")
    md.append("")

    md.append("## Resumo das decisoes")
    md.append("")
    md.append("| Decisao | Qtde | Significado |")
    md.append("|---|---|---|")
    for d in (PERSISTE, CORRIGIDO, INCONCLUSIVO):
        md.append(f"| {d} | {s[d]} | {_DECISION_LABEL[d]} |")
    md.append("")

    persist = [r for r in results if r.decision == PERSISTE]
    fixed = [r for r in results if r.decision == CORRIGIDO]
    unknown = [r for r in results if r.decision == INCONCLUSIVO]

    md.extend(_section("Achados que PERSISTEM", persist,
                       "_Nenhum achado confirmado como ainda reproduzivel._"))
    md.extend(_section("Achados CORRIGIDOS", fixed,
                       "_Nenhum achado pode ser afirmado como corrigido._"))
    md.extend(_section("Achados INCONCLUSIVOS", unknown,
                       "_Nenhum achado inconclusivo._"))

    md.append("## Escopo do reteste")
    md.append("")
    md.append(f"- Casos autorizados: {len(scope_result.allowed)}")
    md.append(f"- Casos bloqueados: {len(scope_result.blocked)}")
    for note in scope_result.notes:
        md.append(f"- Nota: {note}")
    md.append("")
    if scope_result.blocked:
        md.append("| Caso | Alvo | Motivo |")
        md.append("|---|---|---|")
        for b in scope_result.blocked:
            md.append(f"| {b['case_id']} | `{b['target']}` | {b['reason']} |")
        md.append("")
    if prior.warnings:
        md.append("### Avisos de parsing do laudo")
        md.append("")
        for w in prior.warnings:
            md.append(f"- {w}")
        md.append("")

    md.append("## Limitacoes deste reteste")
    md.append("")
    md.append("- FAIL-CLOSED: falha de execucao, resposta vazia ou ausencia de "
              "assinatura no laudo resultam em **inconclusivo**, nunca "
              "**corrigido**.")
    md.append("- A assinatura comparada e a declarada no laudo; se o laudo nao "
              "trouxer payload/marcador, o caso nao pode ser retestado.")
    md.append("- Casos bloqueados por escopo aparecem acima: a ausencia de "
              "resultado nao implica correcao.")
    md.append("- Casos insuficientes do laudo sao listados na trilha "
              "(`results.json`) e nunca executados.")
    md.append("")

    if run_dir is not None:
        md.append(signature_section(run_dir))
        md.append("")
    if events is not None:
        md.append(timing_section(run_dir, events))
        md.append("")
    return "\n".join(md).rstrip() + "\n"
