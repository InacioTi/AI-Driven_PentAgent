"""
pentagent.reporting.export_pdf - Exportacao do relatorio para PDF (Fase 21).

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
"""
from __future__ import annotations

from pathlib import Path
from typing import Optional

from fpdf import FPDF

from pentagent.reporting.export_html import render_fragment

_CHAR_MAP = {
    "\u2014": "-",    # em dash
    "\u2013": "-",    # en dash
    "\u2018": "'", "\u2019": "'",     # aspas simples tipograficas
    "\u201c": chr(34), "\u201d": chr(34),   # aspas duplas tipograficas
    "\u2026": "...",  # ellipsis
    "\u2022": "-",    # bullet
    "\u00a0": " ",    # nbsp
}


def _sanitize_for_core_font(text: str) -> str:
    for src, dst in _CHAR_MAP.items():
        text = text.replace(src, dst)
    # ultima rede de seguranca: qualquer caractere remanescente fora de
    # latin-1 e substituido - nunca derruba a geracao do PDF por um
    # caractere exotico isolado.
    return text.encode("latin-1", errors="replace").decode("latin-1")


def write_pdf(run_dir: Path, md_path: Optional[Path] = None) -> Path:
    """Le ``run_dir/report.md`` (ou ``md_path``) e escreve ``report.pdf``."""
    md_path = md_path or (run_dir / "report.md")
    text = md_path.read_text(encoding="utf-8")
    fragment = _sanitize_for_core_font(render_fragment(text))

    pdf = FPDF()
    pdf.set_margin(15)
    pdf.add_page()
    pdf.set_font("Helvetica", size=10)
    pdf.write_html(fragment)
    out = run_dir / "report.pdf"
    pdf.output(str(out))
    return out
