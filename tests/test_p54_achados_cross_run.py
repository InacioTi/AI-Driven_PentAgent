"""Testes da Fase 54 - cards de estatisticas (ARTEX-style) na pagina
`/inbox` (achados cross-run) + link "Achados" na sidebar persistente.

A pagina de triagem central ja existia desde a Fase 36 (`collect_inbox`/
`filter_inbox`/`sort_for_triage`/`render_inbox`), mas tinha dois gaps
reais depois do redesign da sidebar (Fase 35): nunca aparecia na
navegacao fixa, e nao tinha o breakdown Critical/High/Medium/Low que o
ARTEX mostra de cara na pagina de Findings. Esta fase cobre so o que e
NOVO:

  * `summarize_severity` - contagem por severidade, nunca reclassifica
    nada;
  * cards de estatisticas em `render_inbox` - sempre sobre o TOTAL
    (independente do filtro aplicado embaixo);
  * link "Achados" na sidebar de TODAS as paginas (nao so em `/inbox`).
"""
from pathlib import Path

from pentagent.memory import Finding, RunState
from pentagent.reporting import inbox as _inbox
from pentagent.reporting.viewer import render_dashboard, render_inbox


def _make_run(runs_dir: Path, run_id: str, findings) -> Path:
    d = runs_dir / run_id
    d.mkdir(parents=True, exist_ok=True)
    st = RunState(run_id=run_id, created="2026-11-26T00:00:00",
                 targets=["https://x.local"], scope=["x.local"], mode="auto",
                 provider="", model="")
    for fid, sev, status in findings:
        st.findings.append(Finding(id=fid, title=f"achado {fid}",
            severity=sev, target="https://x.local", phase="test",
            status=status, confidence=0.8, confidence_band="alta",
            evidence_verified=(status == "confirmado")))
    st.save(d / "state.json")
    return d


# --------------------------------------------------------------------- #
# summarize_severity
# --------------------------------------------------------------------- #

def test_summarize_severity_conta_por_severidade():
    items = [
        _inbox.InboxItem(run_id="r1", created="", engagement="", finding_id="F-1",
                         title="x", severity="Critical", status="candidato",
                         category="", target="", confidence_band=""),
        _inbox.InboxItem(run_id="r1", created="", engagement="", finding_id="F-2",
                         title="y", severity="Critical", status="confirmado",
                         category="", target="", confidence_band=""),
        _inbox.InboxItem(run_id="r2", created="", engagement="", finding_id="F-3",
                         title="z", severity="Low", status="candidato",
                         category="", target="", confidence_band=""),
    ]
    out = _inbox.summarize_severity(items)
    assert out == {"Critical": 2, "Low": 1}


def test_summarize_severity_lista_vazia():
    assert _inbox.summarize_severity([]) == {}


# --------------------------------------------------------------------- #
# render_inbox - cards de estatisticas
# --------------------------------------------------------------------- #

def test_render_inbox_mostra_cards_de_estatisticas(tmp_path):
    _make_run(tmp_path, "run-a", [
        ("F-1", "Critical", "candidato"),
        ("F-2", "High", "confirmado"),
        ("F-3", "Low", "falso_positivo"),
    ])
    html = render_inbox(tmp_path)
    assert "Total" in html
    assert "Pendentes" in html
    assert "Criticos" in html
    assert "Altos" in html
    assert "Medios" in html
    assert "Baixos" in html
    # 3 achados no total, 1 pendente (candidato), 1 critico, 1 alto
    assert "<div class='n'>3</div>" in html
    assert "<div class='n'>1</div>" in html


def test_render_inbox_cards_refletem_total_nao_o_filtro(tmp_path):
    # Os cards tem que continuar mostrando o TOTAL mesmo com um filtro
    # aplicado - so a tabela embaixo e que reduz.
    _make_run(tmp_path, "run-a", [
        ("F-1", "Critical", "candidato"),
        ("F-2", "Low", "confirmado"),
    ])
    html_filtrado = render_inbox(tmp_path, severity="Critical")
    html_sem_filtro = render_inbox(tmp_path)
    # extrai o numero de "Total" dos dois - tem que ser igual (2)
    assert "1 de 2 achado(s)" in html_filtrado
    assert html_filtrado.count("<div class='n'>2</div>") == \
        html_sem_filtro.count("<div class='n'>2</div>")


def test_render_inbox_sem_achados_mostra_zeros_sem_quebrar(tmp_path):
    html = render_inbox(tmp_path)
    assert "<div class='n'>0</div>" in html
    assert "nenhum achado" in html.lower()


# --------------------------------------------------------------------- #
# sidebar - link "Achados" em qualquer pagina
# --------------------------------------------------------------------- #

def test_sidebar_tem_link_achados_em_qualquer_pagina(tmp_path):
    html = render_dashboard(tmp_path)
    assert "<a href='/inbox'>Achados</a>" in html


def test_sidebar_tem_link_achados_tambem_no_proprio_inbox(tmp_path):
    html = render_inbox(tmp_path)
    assert "<a href='/inbox'>Achados</a>" in html
