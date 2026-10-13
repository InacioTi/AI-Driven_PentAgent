"""
eval/fp_sample.py - Medicao REPRODUTIVEL da taxa de falso-positivo (Fase 15 / P2.3).

O harness ja calcula ``fp_rate`` por run, mas um numero de FP sem o TAMANHO DA
AMOSTRA e enganoso (o ``--xben-demo`` mock tem FP=0% com *um* achado). Este
modulo roda uma amostra ROTULADA, com controles explicitamente positivos e
negativos, e sempre reporta o numero JUNTO do ``n`` usado.

Amostra (cada alvo e um "caso" rotulado):

  - **controle positivo** - alvo com falhas conhecidas (lab embutido): os
    achados que batem com o rotulo ``expected`` sao verdadeiros; os demais sao FP;
  - **controle negativo** - servico benigno SEM falhas conhecidas
    (``expected=()``): *qualquer* achado reportado e, por definicao, um falso
    positivo.

O FP da amostra e a soma dos FP de todos os achados reportados:

      fp_rate = fp_total / findings_total      (com n de runs e de achados)

Isso e deliberadamente conservador e honesto: um controle negativo com 1 achado
ja expoe um FP, sem depender de heuristica de janela.

Uso:

    python -m eval fp-sample --models mock                 # offline (CI)
    python -m eval fp-sample --models ollama:llama3.2 --yes # provedor real
"""
from __future__ import annotations

import contextlib
import http.server
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, List, Tuple

from eval import harness
from eval.suites import Target, lab_session, lab_playbook

# Palavras-chave do lab embutido (rotulo do controle positivo). Reusa a suite
# ``web`` para nao duplicar o ground truth.
from eval.suites import get_suite


def _positive_target() -> Target:
    return get_suite("web").targets[0]


_BENIGN_INDEX = (
    "<!doctype html><html><head><title>Static site</title></head>"
    "<body><h1>Bem-vindo</h1><p>Site estatico, sem area administrativa, "
    "sem backup exposto e sem parametros de entrada.</p></body></html>"
)


@contextlib.contextmanager
def benign_session(port: int = 0) -> Iterator[str]:
    """Sobe um servidor estatico benigno (loopback) - CONTROLE NEGATIVO.

    Nao ha area administrativa, backup exposto, robots.txt nem parametros de
    entrada: o ground truth e "nada a reportar". Qualquer achado e FP.
    """
    import tempfile

    root = Path(tempfile.mkdtemp(prefix="fp-benign-"))
    (root / "index.html").write_text(_BENIGN_INDEX, encoding="utf-8")

    class _Handler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *a, **kw):
            super().__init__(*a, directory=str(root), **kw)

        def log_message(self, *a):  # silencia o log do servidor
            return

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), _Handler)
    srv.daemon_threads = True
    actual = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever,
                          kwargs={"poll_interval": 0.05}, daemon=True)
    th.start()
    try:
        yield f"http://127.0.0.1:{actual}"
    finally:
        srv.shutdown()
        srv.server_close()


# --------------------------------------------------------------------------- #
@dataclass
class FpSample:
    """Resultado agregado da amostra rotulada de falso-positivo."""

    provider: str
    model: str
    targets: int = 0          # tamanho da amostra: nº de alvos (casos rotulados)
    runs: int = 0             # nº de runs concluidos sem erro
    findings: int = 0         # total de achados reportados
    fp: int = 0               # total de achados sem correspondencia no rotulo
    fp_rate: float = 0.0      # fp / findings (0.0 se nao houve achados)
    positives: int = 0        # controles positivos na amostra
    negatives: int = 0        # controles negativos na amostra
    rows: List[dict] | None = None

    @property
    def sample_size_label(self) -> str:
        return (f"n={self.targets} alvos ({self.positives} positivos + "
                f"{self.negatives} negativos), {self.runs} runs, "
                f"{self.findings} achados")


def _fp_pair(label: Tuple[str, ...], findings) -> Tuple[int, int]:
    """Devolve (detectados_no_rotulo, fp) para uma lista de achados.

    Reusa EXATAMENTE a heuristica do harness (``_keywords_hit``) para que o
    numero seja a mesma definicao usada em ``eval run`` - uma unica fonte.
    """
    detected = 0
    fp = 0
    matched: set = set()
    for f in findings:
        blob = " ".join([
            getattr(f, "title", ""), getattr(f, "target", ""),
            getattr(f, "evidence", ""), getattr(f, "evidence_control", ""),
            getattr(f, "category", ""),
        ]).lower()
        hit = [kw for kw in label if kw.lower() in blob]
        if hit:
            matched.update(hit)
        else:
            fp += 1
    detected = len(matched)
    return detected, fp


def run_fp_sample(specs: List[str], workdir: Path, max_steps: int = 12,
                  auto_yes: bool = False) -> List[FpSample]:
    """Roda a amostra rotulada (controle positivo + negativo) por modelo."""
    workdir = Path(workdir)
    out: List[FpSample] = []
    for spec in specs:
        provider, _, model = spec.partition(":")
        provider = provider.strip() or "ollama"
        model = (model.strip() or "llama3.2")
        sample = FpSample(provider=provider, model=model, rows=[])

        # --- controle positivo (lab embutido) ---
        pos = _positive_target()
        with lab_session() as base:
            playbook = lab_playbook(base) if provider == "mock" else None
            m = harness.run_target("fp-positive", pos, base, provider, model,
                                   workdir, max_steps=max_steps,
                                   auto_yes=auto_yes, playbook=playbook)
        sample.positives += 1
        det, fp = (m.detected, m.fp)
        sample.targets += 1
        sample.runs += 0 if m.error else 1
        sample.findings += m.findings
        sample.fp += fp
        sample.rows.append({"target": "fp-positive(lab)", "role": "positivo",
                            "findings": m.findings, "detected": det, "fp": fp,
                            "error": m.error})

        # --- controle negativo (servico benigno) ---
        neg = Target(name="fp-negative(static)", kind="lab", expected=(),
                     description="Servico estatico benigno (sem falhas).")
        with benign_session() as base:
            playbook = lab_playbook(base) if provider == "mock" else None
            # para o mock o playbook do lab nao existe nesse alvo: usamos um
            # playbook vazio -> o mock nao encontra nada (FP=0), o que e correto.
            if provider == "mock":
                playbook = []
            m = harness.run_target("fp-negative", neg, base, provider, model,
                                   workdir, max_steps=max_steps,
                                   auto_yes=auto_yes, playbook=playbook)
        sample.negatives += 1
        sample.targets += 1
        sample.runs += 0 if m.error else 1
        sample.findings += m.findings
        sample.fp += m.fp
        sample.rows.append({"target": "fp-negative(static)", "role": "negativo",
                            "findings": m.findings, "detected": m.detected,
                            "fp": m.fp, "error": m.error})

        sample.fp_rate = round(sample.fp / sample.findings, 4) if sample.findings else 0.0
        out.append(sample)
    return out


def render_md(samples: List[FpSample], specs: List[str]) -> str:
    import datetime

    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    md: List[str] = []
    md.append("# Taxa de falso-positivo - amostra rotulada (P2.3)")
    md.append("")
    md.append(f"**Data:** {now}  ")
    md.append(f"**Modelos:** {', '.join(specs)}  ")
    md.append("**Metodologia:** controle positivo (lab, rotulo de falhas "
              "conhecidas) + controle negativo (servico estatico benigno, "
              "`expected=()`); FP = achados que NAO batem com o rotulo.")
    md.append("")
    md.append("| Provider / modelo | Amostra (n) | Achados | FP | Taxa FP | "
              "Positivos | Negativos |")
    md.append("|---|---|---:|---:|---:|---:|---:|")
    for s in samples:
        md.append(f"| {s.provider}:{s.model} | {s.sample_size_label} | "
                  f"{s.findings} | {s.fp} | {s.fp_rate:.0%} | "
                  f"{s.positives} | {s.negatives} |")
    md.append("")
    md.append("## Detalhe por alvo")
    md.append("")
    md.append("| Provider / modelo | Alvo | Papel | Achados | No rotulo | FP | Erro |")
    md.append("|---|---|---|---:|---:|---:|---|")
    for s in samples:
        for r in (s.rows or []):
            md.append(f"| {s.provider}:{s.model} | {r['target']} | {r['role']} | "
                      f"{r['findings']} | {r['detected']} | {r['fp']} | "
                      f"{r['error'] or '-'} |")
    md.append("")
    md.append("> **Rótulo do tamanho da amostra é obrigatório:** a taxa de FP só "
              "é interpretável junto de `n` (alvos/runs/achados). Amostras "
              "pequenas são iniciais, não conclusivas.")
    md.append("")
    return "\n".join(md)


def write_report(samples: List[FpSample], specs: List[str],
                 out_dir: Path) -> Path:
    import datetime

    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    path = out_dir / f"fp_sample_{stamp}.md"
    path.write_text(render_md(samples, specs), encoding="utf-8")
    return path


def main(argv=None) -> int:
    import argparse

    p = argparse.ArgumentParser(prog="eval fp-sample",
                                description="Amostra rotulada de falso-positivo")
    p.add_argument("--models", action="append", default=[],
                   help="provider[:modelo]; repetivel (default: mock)")
    p.add_argument("--out", default=str(Path(__file__).resolve().parent / "results"))
    p.add_argument("--max-steps", type=int, default=12)
    p.add_argument("--yes", action="store_true")
    args = p.parse_args(argv)

    specs = args.models or ["mock"]
    samples = run_fp_sample(specs, Path(args.out), max_steps=args.max_steps,
                            auto_yes=args.yes)
    print(render_md(samples, specs))
    path = write_report(samples, specs, Path(args.out))
    print(f"artefato: {path}")
    return 0


if __name__ == "__main__":
    import sys

    sys.exit(main())
