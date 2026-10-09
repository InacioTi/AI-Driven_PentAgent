"""
eval/dashboard.py - Dashboard de observabilidade sobre o harness (Fase 14 / P4.1).

Problema tratado: o harness ja grava um JSON versionado por execucao
(`eval/results/eval_<suite>_<stamp>.json`), mas acompanhar a EVOLUCAO do agente ao
longo do tempo exigia abrir varios arquivos e comparar numeros na mao. Este modulo
le todos os JSONs de resultado do diretorio e monta UM arquivo HTML
auto-contido (sem CDN, sem dependencia de rede, sem JavaScript) com:

  - serie temporal de COBERTURA media por (provider:modelo);
  - serie temporal da taxa de FALSO-POSITIVO (FP%) por (provider:modelo);
  - Fase 15: serie de SUCESSO, CUSTO (USD) e TOKENS por (provider:modelo);
  - barras inline (CSS/SVG) para leitura rapida no navegador ou no GitHub Pages.

Decisoes de guardrail:
  * 100% determinista: ordena as series por rotulo e os pontos por data; nada de
    `datetime.now()` no corpo do HTML (o timestamp de geracao e um parametro);
  * somente dados JA gravados pelo harness entram no HTML - o dashboard nao
    recalcula metricas nem inventa achados (a fonte continua sendo o JSON);
  * "sem CDN": todo o CSS e inline, entao o arquivo abre offline.

Escopo honesto: e uma visao de OBSERVABILIDADE das metricas declaradas pelo
harness. Nao substitui a leitura dos runs brutos; serve para detectar regressao e
comparar roteamentos de modelo.

Uso:
  python -m eval dashboard                 # le eval/results, escreve dashboard.html
  python -m eval dashboard --in DIR --out out.html
"""
from __future__ import annotations

import datetime
import html
import json
from pathlib import Path
from typing import Dict, List, Optional

SERIES_COLOR = "#2563eb"
FP_COLOR = "#dc2626"
OK_COLOR = "#16a34a"
COST_COLOR = "#d97706"


# --------------------------------------------------------------------------- #
# Carga
def load_datasets(results_dir) -> List[dict]:
    """Le todos os ``eval_*.json`` do diretorio (ordenados por nome = data)."""
    base = Path(results_dir)
    if not base.is_dir():
        return []
    out: List[dict] = []
    for p in sorted(base.glob("eval_*.json")):
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(data, dict):
            continue
        data.setdefault("_file", p.name)
        out.append(data)
    return out


def _series(dataset: dict) -> Dict[str, dict]:
    """Extrai {label: {covered, fp_rate, findings, label}} de um dataset.

    Usa os AGREGADOS por (provider:modelo) gravados pelo harness
    (``aggregates``); cai para os resultados brutos quando ausentes.
    """
    label_of = lambda r: f"{r.get('provider', '?')}:{r.get('model', '?')}"
    aggs = dataset.get("aggregates")
    rows: List[dict] = []
    if isinstance(aggs, list) and aggs:
        for a in aggs:
            rows.append({
                "label": label_of(a),
                "coverage": float(a.get("coverage", 0.0) or 0.0),
                "fp_rate": float(a.get("fp_rate", 0.0) or 0.0),
                "success_rate": float(a.get("success_rate", 0.0) or 0.0),
                "cost_usd": float(a.get("cost_usd", 0.0) or 0.0),
                "cost_per_run": float(a.get("cost_per_run", 0.0) or 0.0),
                "tokens_in": int(a.get("tokens_in", 0) or 0),
                "tokens_out": int(a.get("tokens_out", 0) or 0),
                "findings": int(a.get("findings", 0) or 0),
                "runs": int(a.get("runs", 0) or 0),
            })
    else:  # fallback: media sobre os runs brutos
        buckets: Dict[str, List[dict]] = {}
        for r in dataset.get("results", []) or []:
            buckets.setdefault(label_of(r), []).append(r)
        for label, rs in sorted(buckets.items()):
            n = len(rs)
            rows.append({
                "label": label,
                "coverage": sum(float(x.get("coverage", 0.0) or 0.0)
                                for x in rs) / n,
                "fp_rate": sum(float(x.get("fp_rate", 0.0) or 0.0)
                               for x in rs) / n,
                "success_rate": sum(1 for x in rs if x.get("success")) / n,
                "cost_usd": sum(float(x.get("cost_usd", 0.0) or 0.0)
                                for x in rs),
                "cost_per_run": sum(float(x.get("cost_usd", 0.0) or 0.0)
                                    for x in rs) / n,
                "tokens_in": sum(int(x.get("tokens_in", 0) or 0) for x in rs),
                "tokens_out": sum(int(x.get("tokens_out", 0) or 0) for x in rs),
                "findings": sum(int(x.get("findings", 0) or 0) for x in rs),
                "runs": n,
            })
    return {r["label"]: r for r in rows}


# --------------------------------------------------------------------------- #
# Render
def _bars(points: List[dict], key: str, color: str, scale: float,
          fmt=str) -> str:
    """Barras horizontais inline (CSS). ``scale`` = valor que ocupa 100%.

    ``fmt`` formata o valor exibido (percentual por default; ``_fmt_cost`` para
    custo em USD).
    """
    if not points:
        return "<p class=\"empty\">_sem dados_</p>"
    rows = []
    for p in points:
        val = float(p.get(key, 0.0) or 0.0)
        pct = 0.0 if scale <= 0 else min(100.0, (val / scale) * 100.0)
        rows.append(
            "<div class=\"bar-row\">"
            f"<span class=\"bar-label\">{html.escape(str(p.get('_stamp', '')))}"
            f" &middot; {html.escape(str(p.get('label', '')))}</span>"
            "<span class=\"bar-track\">"
            f"<span class=\"bar-fill\" style=\"width:{pct:.1f}%;background:{color}\">"
            "</span></span>"
            f"<span class=\"bar-val\">{html.escape(fmt(val))}</span>"
            "</div>")
    return "\n".join(rows)


def _fmt_pct(v: float) -> str:
    return f"{v:.0%}"


def _fmt_cost(v: float) -> str:
    return f"${v:.4f}" if v else "$0"


def build_points(datasets: List[dict]) -> List[dict]:
    """Achata os datasets em pontos (data, label, coverage, fp_rate)."""
    points: List[dict] = []
    for ds in datasets:
        stamp = str(ds.get("generated_at") or ds.get("_file") or "")
        for label, row in _series(ds).items():
            points.append({"label": label, "_stamp": stamp,
                           "coverage": row["coverage"],
                           "fp_rate": row["fp_rate"],
                           "success_rate": row["success_rate"],
                           "cost_usd": row["cost_usd"],
                           "cost_per_run": row["cost_per_run"],
                           "tokens_in": row["tokens_in"],
                           "tokens_out": row["tokens_out"],
                           "findings": row["findings"]})
    points.sort(key=lambda p: (str(p["_stamp"]), str(p["label"])))
    return points


def render_html(datasets: List[dict], generated_at: Optional[str] = None) -> str:
    """Monta o HTML auto-contido (CSS inline, sem CDN, sem JS)."""
    generated_at = generated_at or datetime.datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S")
    points = build_points(datasets)
    suites = sorted({str(ds.get("suite", "?")) for ds in datasets})
    total_runs = sum(len(ds.get("results", []) or []) for ds in datasets)

    css = """
    body{font-family:system-ui,Segoe UI,Roboto,sans-serif;margin:2rem;
         color:#111827;background:#f9fafb}
    h1{font-size:1.5rem}h2{font-size:1.15rem;margin-top:2rem;border-bottom:1px
         solid #e5e7eb;padding-bottom:.3rem}
    .meta{color:#6b7280;font-size:.9rem}
    .kpis{display:flex;gap:1rem;flex-wrap:wrap;margin:1rem 0}
    .kpi{background:#fff;border:1px solid #e5e7eb;border-radius:.5rem;
         padding:.75rem 1rem;min-width:9rem}
    .kpi b{display:block;font-size:1.4rem}
    .bar-row{display:flex;align-items:center;gap:.6rem;margin:.25rem 0;
         font-size:.85rem}
    .bar-label{width:18rem;color:#374151;white-space:nowrap;overflow:hidden;
         text-overflow:ellipsis}
    .bar-track{flex:1;background:#e5e7eb;border-radius:.3rem;height:.9rem}
    .bar-fill{display:block;height:100%;border-radius:.3rem}
    .bar-val{width:3.5rem;text-align:right;font-variant-numeric:tabular-nums}
    .empty{color:#9ca3af;font-size:.85rem}
    .legend{color:#6b7280;font-size:.8rem;margin-top:.5rem}
    footer{margin-top:3rem;color:#9ca3af;font-size:.8rem}
    """

    fp_scale = max([float(p["fp_rate"]) for p in points] + [0.0]) or 1.0
    cov_scale = max([float(p["coverage"]) for p in points] + [0.0]) or 1.0
    cost_scale = max([float(p["cost_usd"]) for p in points] + [0.0]) or 1.0
    total_cost = sum(float(p["cost_usd"]) for p in points)
    total_tokens = sum(int(p["tokens_in"]) + int(p["tokens_out"]) for p in points)
    avg_success = (sum(float(p["success_rate"]) for p in points) / len(points)
                   if points else 0.0)

    parts = [
        "<!DOCTYPE html>",
        "<html lang=\"pt-BR\"><head><meta charset=\"utf-8\">",
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">",
        "<title>AI-Driven PentAgent - Dashboard de Avaliacao</title>",
        f"<style>{css}</style></head><body>",
        "<h1>Dashboard de Avaliacao (P4.1)</h1>",
        f"<p class=\"meta\">Gerado em {html.escape(generated_at)} &middot; "
        f"{len(datasets)} execucao(oes) &middot; suites: "
        f"{html.escape(', '.join(suites) or '-')}</p>",
        "<div class=\"kpis\">",
        f"<div class=\"kpi\">Runs avaliados<b>{total_runs}</b></div>",
        f"<div class=\"kpi\">Pontos na serie<b>{len(points)}</b></div>",
        f"<div class=\"kpi\">Modelos<b>{len({p['label'] for p in points})}</b></div>",
        f"<div class=\"kpi\">Sucesso medio<b>{avg_success:.0%}</b></div>",
        f"<div class=\"kpi\">Tokens (in+out)<b>{total_tokens}</b></div>",
        f"<div class=\"kpi\">Custo total<b>{_fmt_cost(total_cost)}</b></div>",
        "</div>",
        "<h2>Cobertura media por execucao</h2>",
        _bars(points, "coverage", SERIES_COLOR, cov_scale, _fmt_pct),
        "<p class=\"legend\">Cobertura = achados esperados detectados / esperados. "
        "Barra larga = maior cobertura (melhor).</p>",
        "<h2>Sucesso por execucao</h2>",
        _bars(points, "success_rate", OK_COLOR, 1.0, _fmt_pct),
        "<p class=\"legend\">Sucesso = runs com todos os esperados detectados "
        "(alvo por flag = flag capturada).</p>",
        "<h2>Taxa de falso-positivo por execucao</h2>",
        _bars(points, "fp_rate", FP_COLOR, fp_scale, _fmt_pct),
        "<p class=\"legend\">FP% = achados reportados que nao batem com o esperado "
        "/ reportados. Barra larga = mais ruido (pior).</p>",
        "<h2>Custo por execucao (USD)</h2>",
        _bars(points, "cost_usd", COST_COLOR, cost_scale, _fmt_cost),
        "<p class=\"legend\">Custo = tokens x tabela de precos "
        "(<code>pentagent/pricing.py</code>). <code>$0</code> pode ser modelo "
        "local OU preco desconhecido.</p>",
        "<footer>Gerado por <code>python -m eval dashboard</code>. Fonte: JSONs em "
        "eval/results/. Metricas declaradas pelo harness; o dashboard nao "
        "recalcula nem inventa dados.</footer>",
        "</body></html>",
    ]
    return "\n".join(parts)


def build_dashboard(results_dir, out_path=None) -> Path:
    """Le os resultados e escreve o HTML. Devolve o caminho do arquivo."""
    datasets = load_datasets(results_dir)
    out = Path(out_path) if out_path else Path(results_dir) / "dashboard.html"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render_html(datasets), encoding="utf-8")
    return out
