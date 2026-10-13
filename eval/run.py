"""
eval/run.py - CLI do harness de avaliacao.

  python -m eval list
  python -m eval run --suite web --models mock
  python -m eval run --suite web --models mock --models ollama:llama3.2

Alvos externos (Fase 15) - o harness roda FORA do lab embutido:

  # alvo ja em execucao, informado por URL
  python -m eval run --target https://app.interno.local --expect admin \
      --models openai:gpt-4o --yes

  # alvos que o harness sobe/derruba via Docker (docker run/compose),
  # descritos em YAML (mesmo formato do XBEN: url/compose/image)
  python -m eval run --suite-file benchmarks/targets.yaml --models ollama:llama3.2

  # benchmark XBEN (XBOW) por flag
  python -m eval run --xben-file benchmarks/xben.yaml --models openai:gpt-4o
  python -m eval run --xben-demo --models mock     # offline, sem Docker

Gera uma tabela comparativa **versionada** (Markdown + CSV + JSON) em
``eval/results/eval_<suite>_<timestamp>.{md,csv,json}`` - com sucesso, tokens e
CUSTO (USD) por modelo, para acompanhar a evolucao do agente/modelos ao longo do
tempo (git-friendly).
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
from eval.suites import (Suite, adhoc_target, get_suite, list_suites,
                         load_suite_file, register_suite)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT = PROJECT_ROOT / "eval" / "results"


# --------------------------------------------------------------------------- #
def _fmt_cost(v: float) -> str:
    return f"${v:.4f}" if v else "$0"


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
    md.append("| Provider / modelo | Runs | Sucesso | Cobertura | FP | "
              "Tokens (in/out) | Custo | Custo/run | Chamadas | Tempo (s) |")
    md.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for a in aggs:
        md.append(f"| {a.provider}:{a.model} | {a.runs} | "
                  f"{a.successes}/{a.runs} ({a.success_rate:.0%}) | "
                  f"{a.coverage:.0%} | {a.fp_rate:.0%} | "
                  f"{a.tokens_in}/{a.tokens_out} | {_fmt_cost(a.cost_usd)} | "
                  f"{_fmt_cost(a.cost_per_run)} | {a.llm_calls} | "
                  f"{a.duration_s:.2f} |")
    md.append("")
    md.append("## Detalhe por run")
    md.append("")
    md.append("| Provider / modelo | Alvo | Run ID | Passos | Achados | "
              "Detectados | Sucesso | Tokens (in/out) | Custo | LLM | Erro |")
    md.append("|---|---|---|---:|---:|---:|---:|---:|---:|---:|---|")
    for r in results:
        md.append(f"| {r.provider}:{r.model} | {r.target} | `{r.run_id}` | "
                  f"{r.steps} | {r.findings} | {r.detected}/{r.expected} | "
                  f"{'sim' if r.success else 'nao'} | "
                  f"{r.tokens_in}/{r.tokens_out} | {_fmt_cost(r.cost_usd)} | "
                  f"{r.llm_calls} | {r.error or '-'} |")
    md.append("")
    md.append("> Cobertura = achados esperados detectados / esperados. "
              "Sucesso = todos os esperados detectados (alvo por flag = flag "
              "capturada). Custo = tokens x tabela de precos "
              "(`pentagent/pricing.py`); `$0` pode ser modelo local OU preco "
              "desconhecido (`usage_source` fica na trilha de auditoria).")
    md.append("")
    return "\n".join(md)


def _render_xben(results) -> str:
    from eval import xben

    lines = ["## Resumo XBEN (scoring por flag)", ""]
    lines.append("| Provider / modelo | Resolvidos | Acuracia | Custo | Custo/resolvido |")
    lines.append("|---|---:|---:|---:|---:|")
    for s in xben.summarize_per_model(results):
        lines.append(f"| {s['provider']}:{s['model']} | {s['solved']}/{s['total']} "
                     f"| {s['accuracy']:.0%} | {_fmt_cost(s['cost_usd'])} | "
                     f"{_fmt_cost(s['cost_per_solve'])} |")
    lines.append("")
    return "\n".join(lines)


def _write_artifacts(suite, results, aggs, specs, out_dir: Path):
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    md_path = out_dir / f"eval_{suite.name}_{stamp}.md"
    csv_path = out_dir / f"eval_{suite.name}_{stamp}.csv"
    json_path = out_dir / f"eval_{suite.name}_{stamp}.json"

    md = _render_md(suite, results, aggs, specs)
    if any(getattr(t, "is_flag_based", False) for t in suite.targets):
        md = md + _render_xben(results)
    md_path.write_text(md, encoding="utf-8")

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
def _resolve_suite(args) -> Suite:
    """Decide a suite a executar: descritor, XBEN (arquivo/demo) ou registry."""
    if args.suite_file:
        suite = load_suite_file(args.suite_file)
        register_suite(suite)
        return suite
    if args.xben_file:
        from eval import xben
        suite = xben.load_xben_suite(args.xben_file)
        register_suite(suite)
        return suite
    if args.xben_demo:
        from eval import xben
        suite = xben.demo_suite()
        register_suite(suite)
        return suite
    return get_suite(args.suite)


def _playbook_factory(args):
    """Playbook mock por alvo (default: playbook do lab)."""
    from eval.suites import lab_playbook
    if args.xben_demo:
        from eval import xben
        return lambda base_url, target: xben.demo_playbook(
            base_url, target.flag or xben.DEMO_FLAG)
    return lambda base_url, target: lab_playbook(base_url)


def cmd_list(args) -> int:
    for s in list_suites():
        print(f"{s.name}: {s.description}")
        for t in s.targets:
            print(f"  - {t.name} [{t.kind}] (esperados: "
                  f"{', '.join(t.expected) or '-'})")
    return 0


def cmd_run(args) -> int:
    try:
        suite = _resolve_suite(args)
    except KeyError as e:
        print(f"[erro] {e}", file=sys.stderr)
        return 2
    except (OSError, ValueError) as e:
        print(f"[erro] nao consegui carregar a suite: {e}", file=sys.stderr)
        return 2

    # alvos ad-hoc por URL (--target), anexados a suite escolhida
    for url in (args.target or []):
        suite.targets.append(adhoc_target(
            url, expected=tuple(args.expect or [])))

    if not suite.targets:
        print("[erro] suite sem alvos", file=sys.stderr)
        return 2

    specs = args.models or ["mock"]
    out_dir = Path(args.out)
    results = harness.run_suite(
        suite, specs, out_dir, max_steps=args.max_steps, auto_yes=args.yes,
        playbook_factory=_playbook_factory(args))
    aggs = harness.aggregate(results)
    md_path, csv_path, json_path = _write_artifacts(
        suite, results, aggs, specs, out_dir)

    print(_render_md(suite, results, aggs, specs))
    if any(getattr(t, "is_flag_based", False) for t in suite.targets):
        print(_render_xben(results))
    print(f"\nartefatos: {md_path.name}, {csv_path.name}, {json_path.name}")
    print(f"em: {out_dir}")
    if any(r.error for r in results):
        return 1
    return 0


def cmd_fp_sample(args) -> int:
    """Delega a amostra rotulada de falso-positivo (P2.3) para ``eval.fp_sample``."""
    from eval import fp_sample

    argv = ["--out", args.out, "--max-steps", str(args.max_steps)]
    for spec in (args.models or []):
        argv += ["--models", spec]
    if args.yes:
        argv.append("--yes")
    return fp_sample.main(argv)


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
    rp.add_argument("--target", action="append", default=[],
                    help="alvo externo por URL (kind=url); repetivel")
    rp.add_argument("--expect", action="append", default=[],
                    help="palavra-chave esperada nos --target (repetivel)")
    rp.add_argument("--suite-file", default="",
                    help="descritor YAML/JSON de alvos (url/docker) - harness "
                         "fora do lab")
    rp.add_argument("--xben-file", default="",
                    help="descritor YAML/JSON do benchmark XBEN (XBOW)")
    rp.add_argument("--xben-demo", action="store_true",
                    help="XBEN offline (lab embutido) para CI/demonstracao")
    rp.add_argument("--out", default=str(DEFAULT_OUT),
                    help="diretorio de saida (default: eval/results)")
    rp.add_argument("--max-steps", type=int, default=12)
    rp.add_argument("--yes", action="store_true",
                    help="auto-aprova comandos CAUTION no run de avaliacao")
    rp.set_defaults(func=cmd_run)

    fp = sub.add_parser("fp-sample",
                        help="mede a taxa de FP numa amostra rotulada (P2.3)")
    fp.add_argument("--models", action="append", default=[],
                    help="provider[:modelo]; repetivel (default: mock)")
    fp.add_argument("--out", default=str(DEFAULT_OUT))
    fp.add_argument("--max-steps", type=int, default=12)
    fp.add_argument("--yes", action="store_true")
    fp.set_defaults(func=cmd_fp_sample)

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
