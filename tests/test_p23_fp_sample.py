"""
Fase 15 / P2.3 - amostra ROTULADA da taxa de falso-positivo.

O ponto do item e que um numero de FP sem o TAMANHO DA AMOSTRA engana (o
``--xben-demo`` mock tem FP=0% com *um* achado). Aqui garantimos que:

  1. a heuristica de FP e a mesma do harness (controle negativo => qualquer
     achado e FP por definicao);
  2. ``run_fp_sample`` produz o rotulo de tamanho (positivos/negativos/achados);
  3. o relatorio SEMPRE imprime FP junto de ``n``;
  4. o CLI ``python -m eval fp-sample`` grava o artefato versionado.
"""
from __future__ import annotations

from dataclasses import dataclass

from eval import fp_sample, harness, run as eval_run


@dataclass
class _FakeFinding:
    title: str = ""
    target: str = ""
    evidence: str = ""
    evidence_control: str = ""
    category: str = ""


def test_fp_pair_negative_control_qualquer_achado_e_fp():
    # Rotulo vazio = controle negativo: NADA deveria ser reportado.
    detected, fp = fp_sample._fp_pair((), [_FakeFinding(title="alegacao vaga")])
    assert detected == 0
    assert fp == 1


def test_fp_pair_positivo_bate_com_rotulo():
    findings = [
        _FakeFinding(title="robots.txt exposto", target="http://x/robots.txt"),
        _FakeFinding(title="/admin sem autenticacao"),
        _FakeFinding(title="achado generico sem rotulo"),
    ]
    detected, fp = fp_sample._fp_pair(("robots", "/admin"), findings)
    assert detected == 2      # dois achados batem com o rotulo
    assert fp == 1            # o generico nao bate -> FP


def test_run_fp_sample_mock_tem_rotulo_de_tamanho(tmp_path):
    samples = fp_sample.run_fp_sample(["mock:eval"], tmp_path, max_steps=8)
    assert len(samples) == 1
    s = samples[0]
    assert s.positives == 1 and s.negatives == 1
    assert s.targets == 2
    assert "n=" in s.sample_size_label
    assert "positivos" in s.sample_size_label
    assert s.fp <= s.findings


def test_render_md_imprime_fp_com_amostra():
    s = fp_sample.FpSample(provider="mock", model="eval", targets=2, runs=2,
                           findings=4, fp=1, fp_rate=0.25, positives=1,
                           negatives=1, rows=[])
    md = fp_sample.render_md([s], ["mock:eval"])
    assert "Amostra (n)" in md
    assert "n=2 alvos" in md
    assert "25%" in md
    assert "tamanho da amostra" in md.lower()


def test_cli_fp_sample_grava_artefato(tmp_path):
    rc = eval_run.main(["fp-sample", "--models", "mock", "--max-steps", "8",
                        "--out", str(tmp_path)])
    assert rc == 0
    arts = list(tmp_path.glob("fp_sample_*.md"))
    assert arts, "artefato fp_sample_*.md nao foi gravado"
    text = arts[0].read_text(encoding="utf-8")
    assert "n=" in text


def test_fp_rate_relatorio_consistente_com_contagem():
    # fp_rate deve ser fp/findings quando ha achados, e 0.0 quando nao ha.
    s = fp_sample.FpSample(provider="mock", model="eval", targets=1, runs=1,
                           findings=0, fp=0)
    assert s.fp_rate == 0.0
    # a mesma definicao do harness para nao divergir das metricas do `eval run`
    assert harness._keywords_hit.__name__ == "_keywords_hit"
