"""
pentagent.estimate - Estimativa de custo/tempo ANTES de iniciar um run.

Achado da auditoria de arquitetura (2026-11-27, item "falta estimativa de
custo e tempo antes de rodar") + plano da Fase 68: hoje o operador so
descobre quanto um engajamento custou DEPOIS que ele termina (ver
`cost`/`timing` em `pentagent/reporting/viewer.py::run_summary`, Fase 15/50).
Para um perfil ja usado antes (ou um provider/model ja testado no harness de
benchmark), ha dado historico real suficiente pra dar uma ideia ANTES de
comecar.

Principio: NUNCA inventa numero. So agrega o que ja esta gravado em
`eval/results/*.json` (o harness de benchmark, Fase 15/P4) para o MESMO
provider+model. Sem historico -> devolve `runs=0` e um aviso explicito, nunca
um numero fabricado ou "chute" de LLM. Deterministico, sem chamada de rede,
sem chamada de LLM - so leitura de arquivo e aritmetica.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List, Optional


def _iter_eval_results(results_dir: Path) -> List[dict]:
    """Le todos os JSONs de resultado do harness de benchmark (Fase 15/P4),
    tolerante a arquivo corrompido/incompleto (nunca derruba a estimativa
    por causa de UM arquivo ruim - so ignora e segue)."""
    out: List[dict] = []
    if not results_dir.is_dir():
        return out
    for p in sorted(results_dir.glob("*.json")):
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        rows = data.get("results") if isinstance(data, dict) else None
        if isinstance(rows, list):
            out.extend(r for r in rows if isinstance(r, dict))
    return out


def historical_stats(provider: str, model: str, *,
                     pentest_type: Optional[str] = None,
                     results_dir: Path | str = "eval/results") -> Dict[str, object]:
    """Agrega custo/duracao historicos para UM provider+model (e, se
    informado, um pentest_type cujo nome aparece no `suite`/`target` do
    resultado - casamento por substring, mesmo espirito do `coverage_report`
    em `pentagent/knowledge/__init__.py`: melhor um sinal aproximado e
    honesto do que nenhum).

    Devolve sempre as mesmas chaves, mesmo sem historico (`runs=0`), para o
    chamador nunca precisar tratar `None`/chave ausente como caso especial.
    """
    results_dir = Path(results_dir)
    rows = _iter_eval_results(results_dir)
    rows = [r for r in rows
           if str(r.get("provider", "")) == provider
           and str(r.get("model", "")) == model]
    if pentest_type:
        pt = pentest_type.lower()
        narrowed = [r for r in rows
                   if pt in str(r.get("suite", "")).lower()
                   or pt in str(r.get("target", "")).lower()]
        if narrowed:
            rows = narrowed

    n = len(rows)
    if n == 0:
        return {
            "runs": 0,
            "provider": provider,
            "model": model,
            "pentest_type_matched": False,
            "avg_cost_usd": None,
            "avg_duration_s": None,
            "p50_duration_s": None,
            "source": f"sem historico em {results_dir} para "
                     f"provider={provider!r} model={model!r}",
        }

    costs = [float(r.get("cost_usd", 0.0) or 0.0) for r in rows]
    durations = sorted(float(r.get("duration_s", 0.0) or 0.0) for r in rows)
    avg_cost = sum(costs) / n
    avg_dur = sum(durations) / n
    p50_dur = durations[n // 2]
    return {
        "runs": n,
        "provider": provider,
        "model": model,
        "pentest_type_matched": bool(pentest_type) and rows is not None
                                and n > 0 and pentest_type.lower() in
                                " ".join(str(r.get("suite", "")) + str(r.get("target", ""))
                                        for r in rows).lower(),
        "avg_cost_usd": round(avg_cost, 6),
        "avg_duration_s": round(avg_dur, 2),
        "p50_duration_s": round(p50_dur, 2),
        "source": f"media de {n} execucao(oes) historica(s) em {results_dir} "
                 f"(harness de benchmark, Fase 15/P4)",
    }


def format_estimate(stats: Dict[str, object], *, max_steps: int = 0) -> str:
    """Texto de uma linha pronto pra console (sem Rich aqui - quem chama
    decide a formatacao visual; esta funcao so decide O QUE dizer)."""
    if not stats.get("runs"):
        return (f"sem historico de benchmark para "
                f"{stats.get('provider')}/{stats.get('model')} - "
                "estimativa indisponivel (isso NAO impede o run, so significa "
                "que nao ha dado real pra projetar custo/tempo ainda)")
    extra = ""
    if max_steps:
        # projecao simples: duracao media historica e por EXECUCAO completa
        # do benchmark (que tem seu proprio max_steps), nao escala linear
        # garantida com max_steps deste run - por isso isso e so um indicio,
        # nunca uma promessa, e o texto deixa isso explicito.
        extra = (f" (historico com max_steps proprio do benchmark - "
                f"este run pede max_steps={max_steps}, pode variar)")
    return (f"~${stats['avg_cost_usd']:.4f} USD e ~{stats['avg_duration_s']:.0f}s "
           f"em media ({stats['runs']} execucao(oes) historica(s) "
           f"de {stats['provider']}/{stats['model']}){extra}")
