"""
pentagent.reporting.export_pdf - Exportacao do relatorio para PDF
"client-ready" (Fase 21, "client-ready" ampliado na Fase 32 - task).

Resolve o item do README ("Itens menores: exportacao HTML/PDF do
relatorio"). Renderiza o MESMO fragmento HTML usado pela exportacao HTML
(``export_html.render_fragment``) via fpdf2 - puro Python, sem depender de
motor de navegador/headless chrome nem de bibliotecas nativas (Pango/
Cairo, como o WeasyPrint exigiria), entao instala e roda igual em
Linux/Windows/macOS sem nenhum binario externo.

fpdf2 usa as fontes CORE do PDF (Helvetica) por padrao, que so cobrem
latin-1. Para nao depender de um arquivo de fonte TTF Unicode externo,
caracteres fora de latin-1 (travessao em-dash, aspas tipograficas, etc,
comuns no texto gerado pelo relatorio) sao normalizados para o equivalente
ASCII mais proximo antes de renderizar; qualquer caractere remanescente
fora de latin-1 e substituido (nunca derruba a geracao do PDF).

Fase 32 (task): o PDF anterior era um dump direto do Markdown sem capa,
sem numeracao de pagina e sem classificacao de confidencialidade - nao
era algo que desse pra entregar a um cliente sem antes editar manualmente.
Agora toda exportacao ganha, por padrao:
  - uma CAPA (titulo, engajamento, alvo(s), tipo de pentest, data, run id,
    motivo de encerramento, extraidos do PROPRIO Markdown ja gerado por
    `generate_report` - nenhum dado novo e inventado aqui);
  - um rotulo de classificacao de confidencialidade repetido em toda
    pagina do corpo (default "CONFIDENCIAL", customizavel via
    `PENTAGENT_REPORT_CLASSIFICATION` ou pelo parametro `classification`);
  - numeracao de pagina ("Pagina N") e o nome da firma/produto no
    cabecalho de cada pagina do corpo (default customizavel via
    `PENTAGENT_REPORT_FIRM` ou pelo parametro `firm`).
A capa e o cabecalho/rodape sao so apresentacao - nenhum achado, numero
ou texto do corpo do relatorio e alterado.
"""
from __future__ import annotations

import datetime
import os
import re
from pathlib import Path
from typing import Dict, Optional

from fpdf import FPDF

from pentagent.reporting.export_html import render_fragment

_CHAR_MAP = {
    "—": "-",    # em dash
    "–": "-",    # en dash
    "‘": "'", "’": "'",     # aspas simples tipograficas
    "“": chr(34), "”": chr(34),   # aspas duplas tipograficas
    "…": "...",  # ellipsis
    "•": "-",    # bullet
    " ": " ",    # nbsp
}

DEFAULT_FIRM = "LaboraCorvo - AI-Driven PentAgent"
DEFAULT_CLASSIFICATION = "CONFIDENCIAL - uso restrito ao destinatario"

_META_PATTERNS = {
    "run_id": r"\*\*Run:\*\*\s*`([^`]*)`",
    "data": r"\*\*Data:\*\*\s*([^\n]+)",
    "alvos": r"\*\*Alvos:\*\*\s*([^\n]+)",
    "engajamento": r"\*\*Engajamento:\*\*\s*([^\n]+)",
    "tipo": r"\*\*Tipo de pentest:\*\*\s*([^\n]+)",
    "encerramento": r"\*\*Encerramento:\*\*\s*([^\n]+)",
}


def _sanitize_for_core_font(text: str) -> str:
    for src, dst in _CHAR_MAP.items():
        text = text.replace(src, dst)
    # ultima rede de seguranca: qualquer caractere remanescente fora de
    # latin-1 e substituido - nunca derruba a geracao do PDF por um
    # caractere exotico isolado.
    return text.encode("latin-1", errors="replace").decode("latin-1")


def _extract_cover_meta(md_text: str) -> Dict[str, str]:
    """Extrai os campos da capa DIRETO do Markdown ja gerado por
    `generate_report` (nenhum dado novo - so reaproveita o que ja esta no
    cabecalho do relatorio). Markdown sem esses campos (ex.: um
    `md_path` arbitrario passado em teste) simplesmente deixa a capa com
    campos em branco - nunca lanca excecao."""
    meta: Dict[str, str] = {}
    for key, pat in _META_PATTERNS.items():
        m = re.search(pat, md_text or "")
        meta[key] = m.group(1).strip().rstrip("` ") if m else ""
    return meta


class _ClientReportPDF(FPDF):
    """Subclasse com cabecalho/rodape "client-ready": nome da firma +
    classificacao de confidencialidade no topo, numeracao de pagina
    embaixo - em TODA pagina do CORPO (a capa, pagina 1, tem layout
    proprio e nao usa este cabecalho/rodape)."""

    def __init__(self, firm: str, classification: str):
        super().__init__()
        self.firm = firm
        self.classification = classification
        self.body_started = False

    def header(self) -> None:  # chamado automaticamente pelo fpdf2 a cada pagina
        if not self.body_started:
            return
        self.set_x(self.l_margin)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(130, 130, 130)
        self.cell(95, 6, _sanitize_for_core_font(self.firm), 0, 0, "L")
        self.cell(95, 6, _sanitize_for_core_font(self.classification), 0, 1, "R")
        self.set_draw_color(180, 180, 180)
        self.line(self.l_margin, self.get_y(), self.w - self.r_margin, self.get_y())
        self.set_text_color(0, 0, 0)
        self.ln(3)

    def footer(self) -> None:
        if not self.body_started:
            return
        self.set_y(-15)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(130, 130, 130)
        # pagina 1 e a capa (sem numeracao); o corpo comeca a contar do 1.
        self.cell(0, 10, f"Pagina {max(self.page_no() - 1, 1)}", 0, 0, "C")
        self.set_text_color(0, 0, 0)


def _add_cover_page(pdf: _ClientReportPDF, meta: Dict[str, str]) -> None:
    pdf.add_page()
    pdf.set_y(45)
    pdf.set_font("Helvetica", "B", 22)
    pdf.set_text_color(11, 61, 145)
    pdf.multi_cell(0, 12, _sanitize_for_core_font(
        "Relatorio de Teste de Intrusao"), align="C")
    if meta.get("engajamento"):
        pdf.ln(2)
        pdf.set_font("Helvetica", "", 14)
        pdf.set_text_color(60, 60, 60)
        pdf.multi_cell(0, 9, _sanitize_for_core_font(meta["engajamento"]), align="C")
    pdf.ln(18)

    rows = [
        ("Alvo(s)", meta.get("alvos") or "nao informado"),
        ("Tipo de pentest", meta.get("tipo") or "nao informado"),
        ("Data", meta.get("data") or datetime.datetime.now().strftime("%d/%m/%Y %H:%M")),
        ("Run", meta.get("run_id") or "-"),
        ("Encerramento", meta.get("encerramento") or "-"),
    ]
    for label, value in rows:
        # fpdf2 nao reposiciona x pro left margin sozinho entre um cell()
        # com ln=0 e o multi_cell() seguinte - sem isso, x acumula entre
        # linhas e eventualmente estoura a largura da pagina.
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 11)
        pdf.set_text_color(30, 30, 30)
        pdf.cell(45, 8, _sanitize_for_core_font(f"{label}:"), 0, 0)
        pdf.set_font("Helvetica", "", 11)
        pdf.multi_cell(0, 8, _sanitize_for_core_font(value))

    pdf.ln(15)
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(170, 30, 30)
    pdf.multi_cell(0, 8, _sanitize_for_core_font(pdf.classification), align="C")
    pdf.set_text_color(0, 0, 0)


def write_pdf(run_dir: Path, md_path: Optional[Path] = None, *,
             firm: str = "", classification: str = "") -> Path:
    """Le ``run_dir/report.md`` (ou ``md_path``) e escreve ``report.pdf``
    com capa + cabecalho/rodape client-ready (Fase 32 - task).

    ``firm``/``classification`` tem precedencia sobre as env vars
    ``PENTAGENT_REPORT_FIRM``/``PENTAGENT_REPORT_CLASSIFICATION``, que por
    sua vez tem precedencia sobre os defaults genericos do projeto - nunca
    hardcoda o nome de nenhuma empresa especifica do operador.
    """
    md_path = md_path or (run_dir / "report.md")
    text = md_path.read_text(encoding="utf-8")
    fragment = _sanitize_for_core_font(render_fragment(text))
    meta = _extract_cover_meta(text)

    firm = firm or os.getenv("PENTAGENT_REPORT_FIRM", "") or DEFAULT_FIRM
    classification = (classification or os.getenv("PENTAGENT_REPORT_CLASSIFICATION", "")
                      or DEFAULT_CLASSIFICATION)

    pdf = _ClientReportPDF(firm=firm, classification=classification)
    pdf.set_margin(15)
    _add_cover_page(pdf, meta)

    pdf.body_started = True
    pdf.add_page()
    pdf.set_font("Helvetica", size=10)
    pdf.write_html(fragment)

    out = run_dir / "report.pdf"
    pdf.output(str(out))
    return out
