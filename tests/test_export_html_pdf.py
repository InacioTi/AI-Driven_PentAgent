"""
Testes da exportacao do relatorio em HTML/PDF (Fase 21) -
pentagent/reporting/export_html.py e pentagent/reporting/export_pdf.py.

Resolve o item "Itens menores" do README: exportacao HTML/PDF (hoje so
havia Markdown + SARIF/DefectDojo/Faraday).
"""
from __future__ import annotations

from pentagent.memory import Finding, RunState
from pentagent.reporting.export_html import render_fragment, write_html
from pentagent.reporting.export_pdf import _sanitize_for_core_font, write_pdf
from pentagent.reporting.report import generate_report


def _state_com_achado(run_id="r-export"):
    st = RunState(run_id=run_id, created="2026-01-01T00:00:00",
                  targets=["http://x"], scope=["http://x"], provider="mock",
                  model="mock", mode="dry")
    st.findings = [
        Finding(id="F-01", title="Injecao SQL \u2014 login", severity="High",
                target="http://x/login", phase="test",
                description="Erro de banco ao injetar aspa simples \u2014 ver evidencia.",
                evidence="HTTP 500 com traceback SQLite",
                remediation="Usar queries parametrizadas.",
                status="confirmado", category="sqli"),
    ]
    return st


# --------------------------------------------------------------------------- #
# HTML
def test_render_fragment_converte_titulos_e_tabelas():
    frag = render_fragment("## Secao\n\n| a | b |\n|---|---|\n| 1 | 2 |\n")
    assert "<h2>Secao</h2>" in frag
    assert "<table>" in frag and "<td>1</td>" in frag


def test_write_html_gera_pagina_autonoma_com_achado(tmp_path):
    st = _state_com_achado()
    generate_report(st, tmp_path)
    out = write_html(tmp_path)
    assert out.name == "report.html"
    txt = out.read_text(encoding="utf-8")
    assert "<!doctype html>" in txt.lower()
    assert "<style>" in txt  # CSS embutido, abre offline sem rede
    assert "Injecao SQL" in txt
    assert "F-01" in txt


def test_write_html_usa_md_path_explicito(tmp_path):
    md = tmp_path / "custom.md"
    md.write_text("# Titulo\n\nconteudo\n", encoding="utf-8")
    out = write_html(tmp_path, md_path=md)
    assert "Titulo" in out.read_text(encoding="utf-8")


# --------------------------------------------------------------------------- #
# PDF
def test_sanitize_normaliza_pontuacao_tipografica_para_latin1():
    txt = _sanitize_for_core_font(
        "em\u2014dash aspas \u201ctipograficas\u201d bullet \u2022 item"
    )
    # nada escapa latin-1 (nunca derruba a geracao do PDF)
    txt.encode("latin-1")
    assert "\u2014" not in txt and "\u201c" not in txt and "\u2022" not in txt


def test_sanitize_nunca_lanca_mesmo_com_caractere_exotico_remanescente():
    # qualquer coisa fora do mapa conhecido (ex.: emoji) e substituida, nao
    # derruba a sanitizacao nem a geracao do PDF.
    out = _sanitize_for_core_font("texto com emoji \U0001F600 no meio")
    out.encode("latin-1")


def test_write_pdf_gera_arquivo_nao_vazio_com_titulo_e_dash_sem_crashar(tmp_path):
    st = _state_com_achado()
    generate_report(st, tmp_path)
    out = write_pdf(tmp_path)
    assert out.name == "report.pdf"
    assert out.stat().st_size > 500
    with open(out, "rb") as fh:
        assert fh.read(5) == b"%PDF-"


def test_write_pdf_usa_md_path_explicito(tmp_path):
    md = tmp_path / "custom.md"
    md.write_text("# Titulo \u2014 com em-dash\n\nconteudo\n", encoding="utf-8")
    out = write_pdf(tmp_path, md_path=md)
    assert out.stat().st_size > 200
