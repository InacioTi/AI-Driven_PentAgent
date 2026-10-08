"""
pentagent.reporting.report - Geracao do relatorio de pentest em Markdown.

Segue a filosofia do curso AI-Driven Pentest: o relatorio e gerado por IA,
mas a assinatura e humana (aula 36). Inclui resumo executivo, achados com
evidencia, cobertura metodologica, resumo da execucao e trilha de auditoria.
"""
from __future__ import annotations

import datetime
from collections import Counter
from pathlib import Path
from typing import Optional

from pentagent.memory import PHASES, RunState
from pentagent.knowledge import mitre
from pentagent.safety.audit import AuditLog
from pentagent.tools.spec import noise_of

SEV_ORDER = ["Critical", "High", "Medium", "Low", "Info"]

_STATUS_PT = {
    "ok": "executado",
    "falha": "falha",
    "timeout": "timeout",
    "bloqueado": "bloqueado pelo guard",
    "dry_run": "simulado (dry)",
    "sem_proposta": "sem proposta",
}


def generate_report(state: RunState, run_dir: Path,
                    audit: Optional[AuditLog] = None) -> Path:
    md = []
    md.append(f"# Relatorio de Teste de Intrusao Orientado por IA")
    md.append("")
    md.append(f"**Run:** `{state.run_id}`  ")
    md.append(f"**Data:** {datetime.datetime.now().strftime('%d/%m/%Y %H:%M')}  ")
    md.append(f"**Alvos:** {', '.join(state.targets)}  ")
    md.append(f"**Escopo autorizado:** {', '.join(state.scope)}  ")
    md.append(f"**Modelo IA:** {state.provider}/{state.model}  ")
    md.append(f"**Modo:** {state.mode} | **Passos executados:** {state.steps_done}  ")
    md.append(f"**Encerramento:** {state.stop_reason or 'conclusao'}")
    if state.pentest_type:
        md.append(f"**Tipo de pentest:** {state.pentest_type}  ")
        if state.standard:
            md.append(f"**Padrao de referencia:** {state.standard}  ")
        if state.engagement:
            md.append(f"**Engajamento:** {state.engagement}  ")
        md.append(f"**Validacao humana (HITL):** {state.hitl_steps}  ")
    if state.scope_deny:
        md.append(f"**Alvos NAO autorizados (denylist):** "
                  f"{', '.join(state.scope_deny)}  ")
    md.append("")

    # ------------------------------------------------------------------ #
    md.append("## Resumo Executivo")
    md.append("")
    if state.findings:
        counts = Counter(f.severity for f in state.findings)
        parts = ", ".join(f"{counts.get(s, 0)} {s}" for s in SEV_ORDER if counts.get(s))
        md.append(f"Foram identificados **{len(state.findings)} achados** ({parts}).")
    else:
        md.append("Nenhum achado registrado neste run (verifique cobertura e limitacoes).")
    md.append("")
    for sev in SEV_ORDER:
        for f in state.findings:
            if f.severity == sev:
                status = f" ({f.status})" if f.status != "confirmado" else ""
                md.append(f"- **[{sev}]** {f.title} - alvo `{f.target or 'N/A'}`{status}")
    md.append("")

    # ------------------------------------------------------------------ #
    md.append("## Achados Detalhados")
    if not state.findings:
        md.append("_Nenhum achado._")
    for i, f in enumerate(state.findings, 1):
        md.append("")
        md.append(f"### {i}. [{f.severity}] {f.title} (`{f.id}`)")
        md.append("")
        md.append(f"- **Alvo:** `{f.target or 'N/A'}`  ")
        md.append(f"- **Fase:** {f.phase or 'N/A'}  ")
        _tech = mitre.map_finding(f)
        md.append(f"- **MITRE ATT&CK:** {_tech['technique']} "
                  f"(tatica: {_tech['tactic']}; confianca {_tech['confidence']})  ")
        md.append(f"- **Status de validacao:** {f.status}  ")
        if getattr(f, "verification", ""):
            md.append(f"- **Verificacao (controle x exploit):** {f.verification}")
        md.append("")
        if f.description:
            md.append(f"**Descricao:** {f.description}")
            md.append("")
        if getattr(f, "evidence_control", ""):
            md.append("**Evidencia de controle (baseline):**")
            md.append("")
            md.append("```")
            ctl = f.evidence_control
            md.append(ctl[:1500] + ("\n...(truncado)" if len(ctl) > 1500 else ""))
            md.append("```")
            md.append("")
        if f.evidence:
            md.append("**Evidencia (exploit):**" if getattr(f, "evidence_control", "")
                      else "**Evidencia:**")
            md.append("")
            md.append("```")
            ev = f.evidence
            md.append(ev[:3000] + ("\n...(truncado)" if len(ev) > 3000 else ""))
            md.append("```")
            md.append("")
        if f.remediation:
            md.append(f"**Recomendacao:** {f.remediation}")
            md.append("")

    # ------------------------------------------------------------------ #
    md.append("## Metodologia e Cobertura")
    md.append("")
    md.append("Fases metodologicas (PTES simplificado) e status neste run:")
    md.append("")
    md.append("| Fase | Status |")
    md.append("|------|--------|")
    for p in PHASES:
        md.append(f"| {p} | {state.phase_status.get(p, 'pendente')} |")
    md.append("")
    md.append("_Cobertura parcial: a ausencia de achado em uma fase nao comprova "
              "ausencia de vulnerabilidade (falso negativo - aula 28 do curso). "
              "Compare com o teste manual para medir cobertura._")
    md.append("")

    # ------------------------------------------------------------------ #
    if state.checklist:
        md.append("## Cobertura do Checklist Modelo")
        md.append("")
        md.append(f"Padrao: {state.standard or 'N/A'} | "
                  f"itens: {len(state.checklist)}")
        md.append("")
        _cl_status = {"concluido": "concluido", "em_progresso": "em andamento",
                      "pulado": "pulado", "recusado": "recusado",
                      "pendente": "pendente"}
        md.append("| Item | Fase | Titulo | HITL | Status |")
        md.append("|------|------|--------|------|--------|")
        for it in state.checklist:
            gate = "sim" if it.get("gate") or state.hitl_steps == "item" else "-"
            title = str(it.get("title", "")).replace("|", "\\|")
            st = _cl_status.get(it.get("status"), it.get("status"))
            md.append(f"| `{it.get('id')}` | {it.get('phase')} | {title} "
                      f"| {gate} | {st} |")
        done = sum(1 for it in state.checklist if it.get("status") == "concluido")
        md.append("")
        md.append(f"_Progresso do checklist: {done}/{len(state.checklist)} itens "
                  "concluidos._")
        md.append("")

    if state.gates:
        md.append("## Gates de Validacao Humana (HITL)")
        md.append("")
        md.append("| Passo | Tipo | Chave | Decisao |")
        md.append("|-------|------|-------|---------|")
        for g in state.gates:
            dec = "aprovado" if g.get("approved") else "recusado"
            md.append(f"| {g.get('step')} | {g.get('kind')} | `{g.get('key')}` "
                      f"| {dec} |")
        md.append("")
        md.append("_Cada gate registra uma aprovacao/recusa humana antes de "
                  "avancar na fase ou item._")
        md.append("")

    # ------------------------------------------------------------------ #
    md.append("## Mapeamento MITRE ATT&CK")
    md.append("")
    if state.findings:
        cov = mitre.coverage(state.findings)
        md.append("Tecnicas observadas (visao de kill-chain e de negocio):")
        md.append("")
        md.append("| Tecnica ATT&CK | Tatica | Achados | Qtd |")
        md.append("|----------------|--------|---------|-----|")
        for e in cov["by_technique"]:
            ids = ", ".join(e["ids"])
            md.append(f"| {e['technique']} | {e['tactic']} | {ids} | {e['count']} |")
        md.append("")
        md.append("Cobertura de taticas (ordenada por kill-chain): "
                  + " -> ".join(cov["tactics"]))
        md.append("")
        md.append("| Achado | Tecnica | Tatica |")
        md.append("|--------|---------|--------|")
        for r in mitre.table_rows(state.findings):
            md.append(f"| {r['id']} {r['title']} | {r['technique']} | {r['tactic']} |")
    else:
        md.append("_Nenhum achado para mapear._")
    md.append("")

    # ------------------------------------------------------------------ #
    # Fase 11: engenharia de deteccao (MITRE -> Sigma/SPL/KQL).
    from pentagent.reporting import detections  # import tardio (evita ciclo)
    md.append(detections.markdown_section(state.findings))
    md.append("")

    # ------------------------------------------------------------------ #
    md.append("## Resumo da Execucao")
    md.append("")
    if state.history:
        md.append("| Passo | Fase | Pegada | Comando | Resultado |")
        md.append("|-------|------|--------|---------|-----------|")
        for h in state.history:
            cmd = (h.get("command", "") or "").replace("|", "\\|")
            if len(cmd) > 90:
                cmd = cmd[:90] + "..."
            noise = noise_of(h.get("command", ""))
            md.append(f"| {h.get('step')} | {h.get('phase')} | {noise} | `{cmd}` "
                      f"| {_STATUS_PT.get(h.get('status'), h.get('status'))} |")
    else:
        md.append("_Nenhum comando executado._")
    md.append("")

    # ------------------------------------------------------------------ #
    if audit is not None:
        events = audit.read_all()
        blocked = sum(1 for e in events if e.get("event") == "guard"
                      and e.get("verdict") == "blocked")
        approved = sum(1 for e in events if e.get("event") == "guard"
                       and e.get("approved"))
        md.append("## Trilha de Auditoria")
        md.append("")
        md.append(f"- Comandos propostos pela IA: "
                  f"{sum(1 for e in events if e.get('event') == 'command_generated')}")
        md.append(f"- Bloqueados pelo guard: {blocked}")
        md.append(f"- Executados com aprovacao/apos analise: {approved}")
        md.append(f"- Eventos totais registrados: {len(events)} (arquivo "
                  f"`{audit.path.name}`)")
        md.append("")

    md.append("## Limitacoes")
    md.append("")
    md.append("- Este relatorio foi gerado com apoio de IA agentica e requer "
              "revisao, validacao e reteste pelo(a) pentester responsavel.")
    md.append("- Escopo limitado aos alvos autorizados informados; "
              "resultados dependem do numero de passos, do modelo e das ferramentas.")
    md.append("")
    md.append("## Responsabilidade")
    md.append("")
    md.append("O relatorio so deve ser emitido apos revisao humana e validacao "
              "tecnica dos achados (aula 36 do curso AI-Driven Pentest).")
    md.append("")
    md.append("Pentester responsavel pela revisao e assinatura: ________________________")
    md.append("")

    out = Path(run_dir) / "report.md"
    out.write_text("\n".join(md), encoding="utf-8")
    return out