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

from pentagent.engagements.scope_file import BOX_SOURCE_DECLARED
from pentagent.knowledge import mitre
from pentagent.reporting.dedup import dedupe_for_report
from pentagent.memory import PHASES, RunState
from pentagent.safety import confidence as evidence_confidence
from pentagent.safety import cvss as cvss_score
from pentagent.safety import evidence as evidence_raw
from pentagent.safety import custody as evidence_custody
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

# Fase 15 / P3.1: o `usage_source` de cada chamada LLM precisa aparecer tambem
# no RELATORIO FINAL (nao so na trilha de auditoria). Sem isso, um `US$ 0` por
# provider mock / preco desconhecido seria lido como "sem custo" quando, na
# verdade, significa "nao medido".
_USAGE_SOURCE_PT = {
    "provider": "medido no provedor (usage real devolvido pela API)",
    "estimado": "estimado por caracteres (o provedor nao devolveu usage)",
    "mock": "mock (provider simulado - sem custo real)",
}


def usage_section(events) -> str:
    """Secao "Consumo e Custo (LLM)" derivada dos eventos ``llm_call``.

    Determinística: apenas soma o que a trilha registrou (tokens x tabela de
    precos em ``pentagent/pricing.py``). Torna explicito o ``usage_source``
    para que um valor ``US$ 0`` nunca seja interpretado como "sem custo"
    quando, de fato, o custo NAO foi medido (mock ou preco desconhecido).
    """
    llm = [e for e in (events or []) if e.get("event") == "llm_call"]

    def _num(v, cast):
        # Entradas malformadas (None, "abc") nunca podem quebrar o laudo:
        # viram 0 e a secao segue sendo renderizada.
        try:
            return cast(v)
        except (TypeError, ValueError):
            return cast(0)

    ti = sum(_num(e.get("tokens_in", 0), int) for e in llm)
    to = sum(_num(e.get("tokens_out", 0), int) for e in llm)
    cost = sum(_num(e.get("cost_usd", 0.0), float) for e in llm)
    srcs = Counter((e.get("usage_source") or "") for e in llm)
    dominant = srcs.most_common(1)[0][0] if srcs else ""

    md: list = ["## Consumo e Custo (LLM)", ""]
    if not llm:
        md.append("_Nenhuma chamada LLM registrada na trilha._")
        md.append("")
        return "\n".join(md)

    md.append(f"- Chamadas LLM (eventos `llm_call`): **{len(llm)}**")
    md.append(f"- Tokens: **{ti}** entrada / **{to}** saida")
    md.append(f"- Custo estimado: **US$ {cost:.4f}** (tokens x tabela de precos "
              "`pentagent/pricing.py`)")
    md.append(f"- **Origem dos tokens (`usage_source`):** "
              f"{_USAGE_SOURCE_PT.get(dominant, dominant or 'nao medido')}"
              "  ")
    md.append("")
    md.append("| Origem (`usage_source`) | Chamadas | Significado |")
    md.append("|---|---:|---|")
    for src, n in sorted(srcs.items(), key=lambda kv: (-kv[1], kv[0])):
        md.append(f"| `{src or 'nao_medido'}` | {n} | "
                  f"{_USAGE_SOURCE_PT.get(src, 'origem nao reconhecida')} |")
    md.append("")
    if dominant in ("mock", ""):
        md.append("> **Atencao:** o custo NAO foi medido a partir de um provedor "
                  f"real (origem `{dominant or 'nao_medido'}`). O valor "
                  f"`US$ {cost:.4f}` NAO significa \"sem custo\": significa "
                  "\"nao medido\".")
        md.append("")
    return "\n".join(md)


# --------------------------------------------------------------------------- #
# Fase 28 ("multi-agente especializado": recon/exploit/verify ja mapeavam
# para fases do orquestrador + papel verifier; faltava o papel "report").
#
# O reporter e um LLM OPCIONAL que escreve uma narrativa executiva em
# prosa - NUNCA decide nada, NUNCA introduz achado novo, NUNCA altera
# severidade/status: so narra em 2-4 frases os FATOS JA APURADOS
# deterministicamente (contagem por severidade, alvo, quais classes de
# vulnerabilidade apareceram), que continuam exibidos integralmente logo
# abaixo em formato de lista determinista, como sempre foi. Preserva o
# invariante "a IA nunca e a autoridade": o resumo em bullets determinista
# e a fonte de verdade; a narrativa e so um texto de acompanhamento,
# marcado como gerado por IA, para o operador revisar antes de assinar.
_REPORTER_SYSTEM = (
    "Voce e o REPORTER de um teste de intrusao controlado. Recebe um "
    "resumo FACTUAL ja apurado (contagens por severidade, alvo, classes "
    "de vulnerabilidade) e deve escrever APENAS uma narrativa executiva "
    "curta (2 a 4 frases, em portugues, tom profissional de consultoria) "
    "resumindo o risco de negocio para quem nao e tecnico. "
    "REGRAS: nao invente nenhum achado, numero ou classe de "
    "vulnerabilidade alem dos fornecidos; nao de recomendacao tecnica "
    "especifica (isso ja esta em outra secao do relatorio); nao assine "
    "nem assuma autoridade para aprovar/reprovar nada. Responda SOMENTE "
    "com o texto da narrativa, sem titulo, sem markdown, sem JSON."
)


def generate_executive_narrative(state: RunState, findings, client=None,
                                 max_tokens: int = 300) -> str:
    """Narrativa executiva em prosa (Fase 28, papel "reporter"), ou string
    vazia se `client` for None ou a chamada falhar por qualquer motivo -
    NUNCA bloqueia a geracao do relatorio (o resumo determinista em bullets
    continua a fonte de verdade de qualquer forma)."""
    if client is None:
        return ""
    counts = Counter(f.severity for f in findings)
    cats = sorted({f.category for f in findings if f.category})
    fatos = (
        f"Alvo(s): {', '.join(state.targets) or 'nao informado'}. "
        f"Total de achados: {len(findings)}. "
        f"Por severidade: {', '.join(f'{counts.get(s, 0)} {s}' for s in SEV_ORDER if counts.get(s)) or 'nenhum'}. "
        f"Classes de vulnerabilidade observadas: {', '.join(cats) or 'nenhuma'}. "
        f"Status do engajamento: {state.stop_reason or 'conclusao'}."
    )
    try:
        text = client.chat(_REPORTER_SYSTEM, fatos, max_tokens=max_tokens)
        return (text or "").strip()
    except Exception:
        # Best-effort de proposito: qualquer falha (rede, chave ausente,
        # rate limit, provider mock sem entrada pra este papel) so omite a
        # narrativa - nunca derruba a geracao do relatorio por causa dela.
        return ""


def generate_report(state: RunState, run_dir: Path,
                    audit: Optional[AuditLog] = None,
                    reporter_client=None) -> Path:
    md = []
    md.append("# Relatorio de Teste de Intrusao Orientado por IA")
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
    # Fase 14 / P2.5: modo de teste DECLARADO vs heuristica. Sem esta linha o
    # relatorio sugeriria um black/gray/white que o operador nunca declarou.
    if not state.box_mode:
        md.append("**Modo de teste (box_mode):** nao informado (nada foi "
                  "declarado pelo operador e nada foi observado no run)  ")
    elif state.box_mode_source == BOX_SOURCE_DECLARED:
        md.append(f"**Modo de teste (box_mode):** {state.box_mode} "
                  "(declarado no escopo)  ")
    else:
        md.append(f"**Modo de teste (box_mode):** {state.box_mode} "
                  "(INFERIDO por heuristica - NAO declarado pelo operador)  ")
        if state.box_mode_source:
            md.append(f"<!-- origem box_mode: {state.box_mode_source} -->")
    md.append("")

    # Fase 21: deduplicacao DETERMINISTICA de achados quase-duplicados -
    # so no RELATORIO (nao reescreve state.findings, o Findings DB de
    # engajamento nem SARIF/DefectDojo/Faraday). Da aqui pra baixo, a
    # variavel local 'findings' (nunca mais state.findings direto) e a
    # lista usada em toda contagem/secao do relatorio.
    _dedup = dedupe_for_report(state.findings)
    findings = _dedup.kept

    # ------------------------------------------------------------------ #
    md.append("## Resumo Executivo")
    md.append("")
    if findings:
        counts = Counter(f.severity for f in findings)
        parts = ", ".join(f"{counts.get(s, 0)} {s}" for s in SEV_ORDER if counts.get(s))
        md.append(f"Foram identificados **{len(findings)} achados** ({parts}).")
    else:
        md.append("Nenhum achado registrado neste run (verifique cobertura e limitacoes).")
    if _dedup.folded:
        md.append("")
        _fold_parts = ", ".join(
            f"{', '.join(ids)} -> {primary}" for primary, ids in _dedup.folded.items()
        )
        md.append(
            f"_Deduplicacao determinística (texto quase-identico no mesmo "
            f"alvo): {_dedup.folded_count} achado(s) agrupado(s) sob outro "
            f"ja listado - {_fold_parts}. Nenhum dado foi descartado, apenas "
            f"nao repetido nesta visao do relatorio._"
        )
    md.append("")
    for sev in SEV_ORDER:
        for f in findings:
            if f.severity == sev:
                status = f" ({f.status})" if f.status != "confirmado" else ""
                md.append(f"- **[{sev}]** {f.title} - alvo `{f.target or 'N/A'}`{status}")
    md.append("")

    # Fase 28: narrativa executiva opcional do papel "reporter" - so
    # aparece se um cliente LLM foi passado E a chamada teve sucesso; a
    # lista determinista acima e SEMPRE a fonte de verdade, independente
    # disso.
    if findings:
        narrative = generate_executive_narrative(state, findings, reporter_client)
        if narrative:
            md.append("### Narrativa (gerada por IA - revisar antes de entregar)")
            md.append("")
            md.append(narrative)
            md.append("")

    # ------------------------------------------------------------------ #
    # Fase 14 / P3.1: confianca DETERMINISTICA por achado. Distingue prova
    # (captura crua reproduzivel pelo caminho independente P2.3) de alegacao
    # declarada pelo Synth. Nao e estimativa do LLM - deriva dos sinais ja
    # registrados no achado; nada aqui PROMOVE um achado.
    if findings:
        md.append("## Confianca dos Achados")
        md.append("")
        _bands = evidence_confidence.bands_summary(findings)
        md.append("Distribuicao por faixa: "
                  + ", ".join(f"**{b}**: {_bands[b]}"
                              for b in evidence_confidence.BANDS))
        md.append("")
        for _b in evidence_confidence.BANDS:
            md.append(f"- **{_b}** - {evidence_confidence.BAND_DESC[_b]}")
        md.append("")
        md.append(evidence_confidence.markdown_table(findings))
        md.append("")
        md.append("_Score deterministico (nao e estimativa do LLM). Um achado que o "
                  "Synth declarou `confirmado` sem passar pelo caminho independe"
                  "nte de evidencia (P2.3) nunca alcanca a faixa `alta` - e "
                  "alegacao, nao prova. O score mede a forca da EVIDENCIA "
                  "disponivel no run, nao a gravidade nem a verdade absoluta do "
                  "achado._")
        md.append("")

    # ------------------------------------------------------------------ #
    md.append("## Achados Detalhados")
    if not findings:
        md.append("_Nenhum achado._")
    for i, f in enumerate(findings, 1):
        md.append("")
        md.append(f"### {i}. [{f.severity}] {f.title} (`{f.id}`)")
        md.append("")
        md.append(f"- **Alvo:** `{f.target or 'N/A'}`  ")
        md.append(f"- **Fase:** {f.phase or 'N/A'}  ")
        _tech = mitre.map_finding(f)
        md.append(f"- **MITRE ATT&CK:** {_tech['technique']} "
                  f"(tatica: {_tech['tactic']}; confianca {_tech['confidence']})  ")
        md.append(f"- **Status de validacao:** {f.status}  ")
        _conf = evidence_confidence.score_finding(f)
        md.append(f"- **Confianca:** {_conf.band} ({_conf.score:.2f}) - "
                  f"{_conf.reason}  ")
        md.append(cvss_score.markdown_line(f))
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
        # Fase 14 / P3.2: anexa a evidencia bruta reproduzivel (caminho + SHA-256
        # + comando de reexecucao). Vazio quando o achado nao passou pelo caminho
        # independente - nunca inventamos anexo.
        _ev_sec = evidence_raw.evidence_section(f, run_dir)
        if _ev_sec:
            md.append(_ev_sec)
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
    if findings:
        cov = mitre.coverage(findings)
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
        for r in mitre.table_rows(findings):
            md.append(f"| {r['id']} {r['title']} | {r['technique']} | {r['tactic']} |")
    else:
        md.append("_Nenhum achado para mapear._")
    md.append("")

    # ------------------------------------------------------------------ #
    # Fase 14 / P3.3: narrativa de cadeia de ataque reconstruida do grafo.
    from pentagent.reporting import attack_chain  # import tardio (evita ciclo)
    _chain = attack_chain.markdown_section(state)
    if _chain:
        md.append(_chain)

    # ------------------------------------------------------------------ #
    # Achado da auditoria de arquitetura (2026-11-27): medir a QUALIDADE do
    # reconhecimento, nao so a quantidade de achados - o sinal mais acionavel
    # e endpoints protegidos (401/403, um lead genuinamente interessante)
    # que nenhum achado do grafo ainda acompanha.
    cov = state.graph.coverage_report()
    md.append("## Cobertura de Reconhecimento")
    md.append("")
    md.append(f"- Ativos mapeados: **{cov['assets']}** "
             f"({cov['ports_per_asset']} porta(s)/servico(s) em media por ativo)")
    md.append(f"- Endpoints descobertos: **{cov['endpoints']}** "
             f"({cov['endpoints_probed']} com resposta HTTP registrada, "
             f"{cov['endpoints_unprobed']} ainda sem probe)")
    if cov["distinct_http_methods"]:
        md.append("- Metodos HTTP exercitados: "
                 + ", ".join(cov["distinct_http_methods"]))
    md.append(f"- Endpoints protegidos (401/403): **{cov['protected_endpoints']}** "
             f"- {cov['protected_endpoints_followed_up']} com achado "
             f"associado, **{cov['protected_endpoints_unexplored']} sem "
             f"nenhum acompanhamento registrado**")
    if cov["protected_endpoints_unexplored"]:
        md.append("")
        md.append("_Endpoint protegido sem achado associado e um lead "
                 "concreto ainda nao fechado - nao necessariamente um "
                 "problema, mas vale revisao manual antes de considerar o "
                 "reconhecimento completo._")
    md.append("")

    # ------------------------------------------------------------------ #
    # Fase 11: engenharia de deteccao (MITRE -> Sigma/SPL/KQL).
    from pentagent.reporting import detections  # import tardio (evita ciclo)
    md.append(detections.markdown_section(findings))
    md.append("")

    # ------------------------------------------------------------------ #
    # Fase 14 / P3.4: pontuacao CVSS v3.1 BASE deterministica por achado.
    if findings:
        md.append("## Pontuacao CVSS v3.1 (deterministica)")
        md.append("")
        md.append("Vetor e score BASE derivados dos sinais estruturados do achado "
                  "(categoria/alvo), nao de estimativa do LLM. O operador deve "
                  "revisar o vetor conforme o contexto real do alvo.")
        md.append("")
        md.append(cvss_score.markdown_table(findings))
        _cv = cvss_score.summary(findings)
        md.append("")
        md.append("Distribuicao por rating: "
                  + ", ".join(f"{k}={v}" for k, v in _cv.items() if v))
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

        # -------------------------------------------------------------- #
        # Fase 14 / P4: ganho de eficiencia (tempo medido vs baseline manual).
        # Reusa os eventos ja lidos; determinista e sem chamada de LLM.
        from pentagent.reporting import timing as timing_metrics
        md.append(timing_metrics.markdown_section(state, events))
        md.append("")

        # -------------------------------------------------------------- #
        # Fase 15 / P3.1: consumo/custo das chamadas LLM com rotulo explicito
        # de `usage_source`, para que "US$ 0" nunca seja lido como "sem custo"
        # quando o valor de fato NAO foi medido (mock/preco desconhecido).
        md.append(usage_section(events))
        md.append("")

    # ------------------------------------------------------------------ #
    # Fase 14 / P3.2: indice de anexos de evidencia bruta (portavel no laudo).
    _index = evidence_raw.write_index(run_dir, findings)
    if _index:
        md.append("## Anexos de Evidencia Bruta")
        md.append("")
        md.append("As capturas cruas (controle x exploit) de cada achado foram "
                  "gravadas em disco com SHA-256 conferivel. Indice: "
                  f"`{Path(_index).relative_to(Path(run_dir))}`. A reproducao por "
                  "achado esta em \"Achados Detalhados\".")
        md.append("")

    # Fase 33 (task): cadeia de custodia da evidencia (livro-razao
    # append-only encadeado por hash - ver pentagent/safety/custody.py).
    # So aparece se alguma captura aconteceu neste run (mesmo criterio do
    # indice de anexos acima).
    _custody_md = evidence_custody.custody_section(run_dir)
    if _custody_md:
        md.append(_custody_md)

    md.append("## Limitacoes")
    md.append("")
    md.append("- Este relatorio foi gerado com apoio de IA agentica e requer "
              "revisao, validacao e reteste pelo(a) pentester responsavel.")
    md.append("- Escopo limitado aos alvos autorizados informados; "
              "resultados dependem do numero de passos, do modelo e das ferramentas.")
    md.append("")
    # ------------------------------------------------------------------ #
    # Fase 14 / P3.6: assinatura e integridade do pacote de entrega.
    md.append("## Assinatura e Integridade do Pacote (P3.6)")
    md.append("")
    md.append("O relatorio e os entregaveis de maquina anexos (SARIF 2.1.0, "
              "DefectDojo/Faraday e o indice de evidencia bruta) sao cobertos "
              "por um manifesto de assinatura `report.signature.json` com "
              "SHA-256 de cada artefato, timestamp e o **aprovador** que "
              "emitiu o laudo. Isso vincula o documento entregue ao momento e "
              "ao responsavel pela emissao (a assinatura e humana; a "
              "integridade e conferivel).")
    md.append("")
    md.append("Revalide a integridade a qualquer momento com:")
    md.append("")
    md.append("```bash")
    md.append("pentagent report --run-dir <dir-do-run> --verify")
    md.append("```")
    md.append("")
    _sig = None
    try:  # import tardio: evita dependencia circular de pacote
        from pentagent.reporting import signature as _sigmod
        _sig = _sigmod.read_signature(run_dir)
    except Exception:
        _sig = None
    if _sig:
        md.append(f"Manifesto presente: aprovador "
                  f"**{_sig.get('approver') or '_(nao informado)_'}**, "
                  f"assinado em {_sig.get('signedAt', '')} "
                  f"(`{_sig.get('algorithm', '')}`, "
                  f"{len(_sig.get('artifacts') or [])} artefato(s)).")
    else:
        md.append("_Manifesto ainda nao gerado para este run - rode o comando "
                  "acima com `--approver <nome>` para assinar._")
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