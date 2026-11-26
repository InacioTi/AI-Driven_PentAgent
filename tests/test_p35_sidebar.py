"""
Fase 35 - sidebar persistente + navegacao contextual no viewer web.

Inspirado no padrao de dashboards de seguranca tipo console-de-operador
(ex.: sidebar fixa do ARTEX) mas com layout proprio: a sidebar aqui nao e
um menu de rotas inventadas - e navegacao real (links globais fixos +
ancoras para as secoes que REALMENTE existem na pagina atual: grupos de
engajamento no indice, secoes do detalhe de um run).
"""
from __future__ import annotations

from pathlib import Path

from pentagent.memory import Finding, RunState
from pentagent.reporting.viewer import render_index, render_run, run_summary, slugify


def _make_run(runs_dir: Path, run_id: str, engagement: str = "",
             with_finding: bool = False) -> None:
    d = runs_dir / run_id
    d.mkdir(parents=True, exist_ok=True)
    st = RunState(run_id=run_id, created="2026-11-26T10:00:00",
                 targets=["https://alvo.local"], scope=["alvo.local"],
                 provider="mock", model="mock", mode="auto",
                 engagement=engagement)
    if with_finding:
        st.findings.append(Finding(id="F-1", title="Teste", severity="High",
                                   target="https://alvo.local", phase="test",
                                   status="confirmado"))
    st.save(d / "state.json")
    (d / "audit.jsonl").write_text("", encoding="utf-8")


def test_slugify_e_deterministico_e_ascii():
    assert slugify("Campanha Assai Q4!") == "campanha-assai-q4"
    assert slugify("  espacos   duplos  ") == "espacos-duplos"
    assert slugify("") == "x"


def test_page_tem_sidebar_com_links_globais(tmp_path):
    html = render_index(tmp_path)
    assert "class='sidebar'" in html
    assert "class='shell'" in html
    assert "href='/'" in html
    assert "href='/launch'" in html


def test_index_sidebar_lista_ancoras_por_engajamento(tmp_path):
    _make_run(tmp_path, "run-a", engagement="Campanha X")
    _make_run(tmp_path, "run-b")
    html = render_index(tmp_path)
    assert "href='#eng-campanha-x'" in html
    assert "id='eng-campanha-x'" in html
    assert "href='#eng-avulsos'" in html


def test_run_sidebar_lista_ancoras_das_secoes_presentes(tmp_path):
    _make_run(tmp_path, "run-c", with_finding=True)
    html = render_run(run_summary("run-c", tmp_path))
    assert "href='#visao-geral'" in html
    assert "href='#achados'" in html
    assert "id='achados'" in html
    # sem achado candidato pendente de HITL neste teste -> sem ancora 'hitl'
    assert "href='#hitl'" not in html


def test_index_mostra_breakdown_de_severidade_agregado(tmp_path):
    _make_run(tmp_path, "run-d", with_finding=True)
    html = render_index(tmp_path)
    assert "sevline" in html
    assert "sev-high" in html
