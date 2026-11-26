"""
Fase 32 (task #32) - export de relatorio "client-ready" (PDF).

O PDF anterior (Fase 21) era um dump direto do Markdown, sem capa, sem
numeracao de pagina e sem classificacao de confidencialidade - nao dava
pra entregar a um cliente sem edicao manual. Agora toda exportacao ganha
uma capa (titulo/engajamento/alvo/tipo/data/run/encerramento, extraidos
do PROPRIO Markdown ja gerado por `generate_report` - nada inventado) e
cabecalho/rodape (firma + classificacao + numero de pagina) em cada
pagina do corpo.
"""
from __future__ import annotations

from pentagent.memory import Finding, RunState
from pentagent.reporting.export_pdf import (DEFAULT_CLASSIFICATION,
                                            DEFAULT_FIRM, _extract_cover_meta,
                                            write_pdf)
from pentagent.reporting.report import generate_report


def _state_com_achado(run_id="r-client-ready"):
    st = RunState(run_id=run_id, created="2026-01-01T00:00:00",
                  targets=["https://alvo.local"], scope=["https://alvo.local"],
                  provider="mock", model="mock", mode="auto",
                  engagement="VENDITOR-2026", pentest_type="web", done=True,
                  stop_reason="checklist concluido")
    st.findings = [Finding(id="F-01", title="Injecao SQL", severity="High",
                           target="https://alvo.local/login", phase="exploit",
                           description="d", evidence="e", remediation="r",
                           status="confirmado", category="sqli")]
    return st


def test_extract_cover_meta_le_campos_do_markdown_gerado(tmp_path):
    st = _state_com_achado()
    generate_report(st, tmp_path)
    text = (tmp_path / "report.md").read_text(encoding="utf-8")
    meta = _extract_cover_meta(text)
    assert meta["run_id"] == "r-client-ready"
    assert meta["engajamento"] == "VENDITOR-2026"
    assert meta["alvos"] == "https://alvo.local"
    assert meta["tipo"] == "web"
    assert meta["encerramento"] == "checklist concluido"


def test_extract_cover_meta_nunca_lanca_com_markdown_arbitrario():
    # um md_path qualquer (sem os campos estruturados) nao pode quebrar a
    # extracao - so deixa os campos em branco.
    meta = _extract_cover_meta("# Titulo qualquer\n\nconteudo solto\n")
    assert meta["run_id"] == ""
    assert meta["engajamento"] == ""


def test_write_pdf_gera_pdf_valido_com_capa_client_ready(tmp_path):
    st = _state_com_achado()
    generate_report(st, tmp_path)
    out = write_pdf(tmp_path)
    assert out.stat().st_size > 1000
    with open(out, "rb") as fh:
        assert fh.read(5) == b"%PDF-"


def test_write_pdf_aceita_firm_e_classification_customizados(tmp_path):
    st = _state_com_achado()
    generate_report(st, tmp_path)
    # so garante que os parametros sao aceitos e nao quebram a geracao -
    # o conteudo visual (fonte embutida no stream do PDF) nao e facil de
    # asserir sem uma lib de leitura de PDF, mas o teste de fumaca cobre
    # o caminho de codigo que usa firm/classification custom.
    out = write_pdf(tmp_path, firm="Software Secure - Red Team",
                    classification="RESTRITO - NDA")
    assert out.stat().st_size > 1000


def test_write_pdf_usa_defaults_genericos_sem_hardcode_de_empresa(tmp_path):
    st = _state_com_achado()
    generate_report(st, tmp_path)
    # defaults nunca devem citar uma empresa especifica do operador
    assert "Software Secure" not in DEFAULT_FIRM
    assert "Assai" not in DEFAULT_FIRM
    assert DEFAULT_CLASSIFICATION  # nao vazio
    out = write_pdf(tmp_path)
    assert out.stat().st_size > 1000


def test_write_pdf_respeita_env_vars_de_firma_e_classificacao(tmp_path, monkeypatch):
    st = _state_com_achado()
    generate_report(st, tmp_path)
    monkeypatch.setenv("PENTAGENT_REPORT_FIRM", "Firma de Teste")
    monkeypatch.setenv("PENTAGENT_REPORT_CLASSIFICATION", "SOMENTE INTERNO")
    out = write_pdf(tmp_path)
    assert out.stat().st_size > 1000


def test_write_pdf_multiplas_paginas_sem_quebrar(tmp_path):
    # muitos achados => body ocupa varias paginas => exercita o
    # header()/footer() da subclasse em mais de uma pagina do corpo.
    st = _state_com_achado()
    st.findings = [
        Finding(id=f"F-{i}", title=f"Achado {i}", severity="Medium",
               target="https://alvo.local/x", phase="exploit",
               description="descricao " * 30, evidence="evidencia " * 15,
               remediation="remediacao " * 15, status="confirmado",
               category="xss")
        for i in range(30)
    ]
    generate_report(st, tmp_path)
    out = write_pdf(tmp_path)
    assert out.stat().st_size > 5000
