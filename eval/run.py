"""
eval/run.py - CLI do harness de avaliacao.

  python -m eval list
  python -m eval run --suite web --models mock
  python -m eval run --suite web --models mock --models ollama:llama3.2

Gera uma tabela comparativa **versionada** (Markdown + CSV) em
``eval/results/eval_<suite>_<timestamp>.{md,csv}`` - para acompanhar a evolucao
do agente/modelos ao longo do tempo (git-friendly).
"""
from __future__ import annotations

import argparse
import csv
import datetime
import json
import sys
from pathlib import Path
from typing import List

from eval import harness
from eval.suites import list_suites, get_suite

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT = PROJECT_ROOT / "eval" / "results"


# --------------------------------------------------------------------------- #
def _render_md(suite, results, aggs, specs) -> str:
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    md: List[str] = []
    md.append(f"# Avaliacao - suite `{suite.name}`")
    md.append("")
    md.append(f"**Data:** {now}  ")
    md.append(f"**Modelos:** {', '.join(specs)}  ")
    md.append(f"**Alvos:** {', '.join(t.name for t in suite.targets)}")
    md.append("")
    md.append("## Resumo por modelo")
    md.append("")
    md.append("| Provider / modelo | Runs | Cobertura media | FP media | Achados | Chamadas LLM | Tempo medio (s) |")
    md.append("|---|---:|---:|---:|---:|---:|---:|")
    for a in aggs:
        md.append(f"| {a.provider}:{a.model} | {a.runs} | "
                  f"{a.coverage:.0%} | {a.fp_rate:.0%} | {a.findings} | "
                  f"{a.llm_calls} | {a.duration_s:.2f} |")
    md.append("")
    md.append("## Detalhe por run")
    md.append("")
    md.append("| Provider / modelo | Alvo | Run ID | Passos | Achados | Detectados | Cobertura | FP | FP% | Tempo (s) | LLM | Erro |")
    md.append("|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|")
    for r in results:
        md.append(f"| {r.provider}:{r.model} | {r.target} | `{r.run_id}` | "
                  f"{r.steps} | {r.findings} | {r.detected}/{r.expected} | "
                  f"{r.coverage:.0%} | {r.fp} | {r.fp_rate:.0%} | "
                  f"{r.duration_s:.2f} | {r.llm_calls} | {r.error or '-'} |")
    md.append("")
    md.append("> Cobertura = achados esperados detectados / esperados. "
              "FP% = achados reportados que nao batem com o esperado / reportados.")
    md.append("")
    return "\n".join(md)


def _write_artifacts(suite, results, aggs, specs, out_dir: Path):
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    md_path = out_dir / f"eval_{suite.name}_{stamp}.md"
    csv_path = out_dir / f"eval_{suite.name}_{stamp}.csv"
    json_path = out_dir / f"eval_{suite.name}_{stamp}.json"

    md_path.write_text(_render_md(suite, results, aggs, specs), encoding="utf-8")

    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(results[0].as_row().keys()))
        writer.writeheader()
        for r in results:
            writer.writerow(r.as_row())

    json_path.write_text(json.dumps(
        {"suite": suite.name, "specs": specs, "generated_at": stamp,
         "results": [r.as_row() for r in results],
         "aggregates": [a.__dict__ for a in aggs]},
        ensure_ascii=False, indent=2), encoding="utf-8")
    return md_path, csv_path, json_path


# --------------------------------------------------------------------------- #
def cmd_list(args) -> int:
    for s in list_suites():
        print(f"{s.name}: {s.description}")
        for t in s.targets:
            print(f"  - {t.name} (esperados: {', '.join(t.expected) or '-'})")
    return 0


def cmd_run(args) -> int:
    try:
        suite = get_suite(args.suite)
    except KeyError as e:
        print(f"[erro] {e}", file=sys.stderr)
        return 2
    specs = args.models or ["mock"]
    out_dir = Path(args.out)
    results = harness.run_suite(suite, specs, out_dir, max_steps=args.max_steps,
                                auto_yes=args.yes)
    aggs = harness.aggregate(results)
    md_path, csv_path, json_path = _write_artifacts(
        suite, results, aggs, specs, out_dir)

    print(_render_md(suite, results, aggs, specs))
    print(f"\nartefatos: {md_path.name}, {csv_path.name}, {json_path.name}")
    print(f"em: {out_dir}")
    if any(r.error for r in results):
        return 1
    return 0


def cmd_dashboard(args) -> int:
    from eval import dashboard
    out = dashboard.build_dashboard(Path(args.in_dir), args.out)
    ds = dashboard.load_datasets(args.in_dir)
    print(f"dashboard: {out}")
    print(f"datasets lidos: {len(ds)}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="eval", description="Harness de avaliacao do AI-Driven PentAgent")
    sub = p.add_subparsers(dest="cmd", required=True)

    lp = sub.add_parser("list", help="lista suites e alvos")
    lp.set_defaults(func=cmd_list)

    rp = sub.add_parser("run", help="executa uma suite sobre N modelos")
    rp.add_argument("--suite", default="web", help="nome da suite (default: web)")
    rp.add_argument("--models", action="append", default=[],
                    help="provider[:modelo]; repetivel (default: mock)")
    rp.add_argument("--out", default=str(DEFAULT_OUT),
                    help="diretorio de saida (default: eval/results)")
    rp.add_argument("--max-steps", type=int, default=12)
    rp.add_argument("--yes", action="store_true",
                    help="auto-aprova comandos CAUTION no run de avaliacao")
    rp.set_defaults(func=cmd_run)

    dp = sub.add_parser("dashboard", help="gera dashboard HTML dos resultados")
    dp.add_argument("--in", dest="in_dir", default=str(DEFAULT_OUT),
                    help="diretorio com os eval_*.json (default: eval/results)")
    dp.add_argument("--out", default=None,
                    help="arquivo HTML de saida (default: <in>/dashboard.html)")
    dp.set_defaults(func=cmd_dashboard)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
