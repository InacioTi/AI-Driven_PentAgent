"""
pentagent.reporting.export_html - Exportacao do relatorio para HTML (Fase 21).

Resolve o item do README ("Itens menores: exportacao HTML/PDF do
relatorio"). Converte o Markdown gerado por ``generate_report`` numa
pagina HTML autonoma, com estilo embutido (sem CSS/JS externo - abre
offline em qualquer navegador, sem rede), usando a biblioteca ``markdown``
(puro Python, sem motor de navegador nem dependencia nativa).
"""
from __future__ import annotations

from pathlib import Path
from typing import Optional

import markdown as _markdown_lib

_CSS = """
body { font-family: -apple-system, "Segoe UI", Helvetica, Arial, sans-serif;
       max-width: 960px; margin: 2rem auto; padding: 0 1rem; line-height: 1.5;
       color: #1a1a1a; }
h1, h2, h3 { color: #0b3d91; }
h1 { border-bottom: 3px solid #0b3d91; padding-bottom: .3rem; }
h2 { border-bottom: 1px solid #ccc; padding-bottom: .2rem; margin-top: 2rem; }
table { border-collapse: collapse; width: 100%; margin: 1rem 0; }
th, td { border: 1px solid #ccc; padding: .4rem .6rem; text-align: left; }
th { background: #f0f3f8; }
code, pre { background: #f5f5f5; border-radius: 4px; }
pre { padding: .75rem; overflow-x: auto; }
blockquote { border-left: 4px solid #0b3d91; margin: 1rem 0; padding: .2rem 1rem;
             color: #444; background: #f7f9fc; }
"""

_MD_EXTENSIONS = ["tables", "fenced_code", "sane_lists"]


def render_fragment(md_text: str) -> str:
    """Converte texto Markdown em um fragmento HTML (sem <html>/<head>).

    Reaproveitado por ``export_pdf`` - o PDF renderiza so o fragmento
    (fpdf2 nao precisa, e lida mal, com <head>/<style>/<meta> completos).
    """
    return _markdown_lib.markdown(md_text or "", extensions=_MD_EXTENSIONS)


def write_html(run_dir: Path, md_path: Optional[Path] = None) -> Path:
    """Le ``run_dir/report.md`` (ou ``md_path``) e escreve ``report.html``."""
    md_path = md_path or (run_dir / "report.md")
    text = md_path.read_text(encoding="utf-8")
    body = render_fragment(text)
    html = (
        "<!doctype html>\n<html lang=\"pt-BR\"><head>\n"
        "<meta charset=\"utf-8\">\n<title>Relatorio de Pentest</title>\n"
        f"<style>{_CSS}</style>\n</head><body>\n{body}\n</body></html>\n"
    )
    out = run_dir / "report.html"
    out.write_text(html, encoding="utf-8")
    return out
