"""
pentagent.reporting.timing - Metricas de TEMPO por tarefa/fase/run (Fase 14 / P4).

Objetivo
--------
Medir e reportar, por engajamento, quanto tempo o agente levou (tempo de
EXECUCAO TECNICA) vs. uma **estimativa manual de referencia** declarada pelo
operador em ``config/manual_baseline.yaml`` - nunca estimada por LLM.

Principios (coerentes com o resto do projeto)
---------------------------------------------
- **Codigo decide, nao o LLM**: toda a matematica e deterministica; a baseline
  manual e um valor que o OPERADOR declara (nao uma inferencia do modelo).
- **Nada de texto do alvo** entra nesta secao (P1.4); usamos apenas numeros,
  nomes de fase e o nome curto da ferramenta (primeiro token do comando).
- **Nao inflar a metrica**: o "ganho" e comparacao de TEMPO DE EXECUCAO, nao de
  qualidade/profundidade da analise humana. O texto do relatorio diz isso de
  forma explicita e separa o tempo de EXECUCAO de ferramenta (onde o ganho e
  real e mensuravel, por paralelizacao impossivel a um humano) do tempo de
  DECISAO/VALIDACAO (que inclui o HITL humano - gargalo intencional by design).

Fontes de dados
---------------
Os tempos vem do ``audit.jsonl`` ja existente:
- ``executed``: cada comando traz ``ts``, ``step``, ``phase`` e ``duration_s``;
- ``lifecycle``/demais eventos: fornecem os extremos de tempo do run.

Nada e recalculado a partir do modelo; reparar os eventos e suficiente para
reproduzir os mesmos numeros (deterministico e idempotente).
"""
from __future__ import annotations

import datetime
from pathlib import Path
from typing import Dict, List, Optional

from pentagent.config import PROJECT_ROOT
from pentagent.memory import PHASES

#: Caminho padrao da tabela de referencia manual (configuravel pelo operador).
DEFAULT_BASELINE_PATH = PROJECT_ROOT / "config" / "manual_baseline.yaml"

#: Piso de referencia manual por atividade quando o operador nao mapeia a fase.
#: Reflete a realidade de hoje: "minimo de 40h por atividade, uma por vez".
DEFAULT_MIN_HOURS_PER_ACTIVITY = 40.0

#: Rótulo usado quando nao conseguimos atribuir a fase de um comando executado.
UNKNOWN_PHASE = "desconhecida"

_VALID_MODES = ("per_activity", "per_task")


# --------------------------------------------------------------------------- #
# Utilitarios internos
# --------------------------------------------------------------------------- #
def _parse_ts(value) -> Optional[datetime.datetime]:
    if not isinstance(value, str):
        return None
    try:
        return datetime.datetime.fromisoformat(value)
    except ValueError:
        return None


def _to_float(value, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _tool_of(command: str) -> str:
    """Nome curto da ferramenta = primeiro token do comando (sem o resto)."""
    cmd = (command or "").strip()
    if not cmd:
        return ""
    return cmd.split(" ", 1)[0]


#: Rotulos que marcam INICIO/FIM do run nos eventos ``lifecycle``.
#: Cobre o `msg` do orquestrador ("run criado"/"run finalizado") e o `action`
#: usado em trilhas mais antigas ("start"/"stop") e no retest.
_START_HINTS = ("criado", "start", "inicio")
_END_HINTS = ("finalizado", "encerrado", "stop", "end")


def _lifecycle_kind(event: dict) -> str:
    """Classifica um evento ``lifecycle`` em ``"start"``, ``"end"`` ou ``""``."""
    if not isinstance(event, dict) or event.get("event") != "lifecycle":
        return ""
    txt = " ".join(str(event.get(k) or "") for k in ("msg", "action"))
    txt = txt.strip().lower()
    if any(h in txt for h in _END_HINTS):
        return "end"
    if any(h in txt for h in _START_HINTS):
        return "start"
    return ""


def run_window(events: List[dict]):
    """Janela ``(inicio, fim)`` do ULTIMO run contido na trilha de auditoria.

    Um diretorio de run pode acumular varias execucoes - o `audit.jsonl` e
    append-only e o id do run do demo e fixo (`demo-mock`). Medir
    ``max(ts) - min(ts)`` sobre o arquivo inteiro reporta o TEMPO DE VIDA DO
    ARQUIVO, nao o tempo do run: isso ja apareceu como **141 h** num demo que
    levou segundos. Aqui a janela e delimitada pelo ultimo par
    `lifecycle` inicio/fim; sem pistas de ciclo de vida, caimos no
    comportamento antigo (min/max dos ``ts``).
    """
    start = end = None
    for e in events or []:
        kind = _lifecycle_kind(e)
        if not kind:
            continue
        t = _parse_ts(e.get("ts"))
        if t is None:
            continue
        if kind == "start":
            start, end = t, None      # novo run comeca: descarta o fim anterior
        else:
            end = t

    if start is not None and end is not None and end >= start:
        return start, end
    all_ts = [t for t in (_parse_ts(e.get("ts")) for e in (events or [])) if t]
    if not all_ts:
        return start, end
    return start or min(all_ts), end or max(all_ts)


def _in_window(event: dict, start, end) -> bool:
    """O evento pertence a janela do run? (evento sem ``ts`` e mantido)."""
    t = _parse_ts((event or {}).get("ts"))
    if t is None:
        return True
    if start is not None and t < start:
        return False
    if end is not None and t > end:
        return False
    return True


def _fmt_hours(seconds: float) -> str:
    return f"{seconds / 3600.0:.2f} h"


def _fmt_hms(seconds: float) -> str:
    seconds = max(0, int(round(seconds)))
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    return f"{h:02d}:{m:02d}:{s:02d}"


# --------------------------------------------------------------------------- #
# Baseline manual (config/manual_baseline.yaml)
# --------------------------------------------------------------------------- #
def load_baseline(path: Optional[Path] = None) -> dict:
    """Le a tabela de referencia manual. Ausente/invalida -> defaults seguros.

    Fail-safe (e nao fail-closed): a metrica de tempo e um RELATORIO, nao um
    guardrail; um arquivo ausente nao pode quebrar um run. Nesse caso usamos o
    piso de 40h/atividade documentado no projeto.
    """
    p = Path(path) if path else DEFAULT_BASELINE_PATH
    out = {
        "mode": "per_activity",
        "min_hours_per_activity": DEFAULT_MIN_HOURS_PER_ACTIVITY,
        "activities": {},
        "tasks": {},
        "source": str(p),
    }
    if not p.exists():
        return out
    try:
        import yaml
        data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except Exception:
        return out
    if not isinstance(data, dict):
        return out

    mode = str(data.get("mode") or "per_activity").strip().lower()
    out["mode"] = mode if mode in _VALID_MODES else "per_activity"
    out["min_hours_per_activity"] = _to_float(
        data.get("min_hours_per_activity", DEFAULT_MIN_HOURS_PER_ACTIVITY),
        DEFAULT_MIN_HOURS_PER_ACTIVITY,
    )

    def _num_map(d) -> Dict[str, float]:
        result: Dict[str, float] = {}
        if isinstance(d, dict):
            for k, v in d.items():
                try:
                    result[str(k).strip().lower()] = float(v)
                except (TypeError, ValueError):
                    continue
        return result

    out["activities"] = _num_map(data.get("activities"))
    out["tasks"] = _num_map(data.get("tasks"))
    return out


# --------------------------------------------------------------------------- #
# Tempo medido (a partir do audit.jsonl)
# --------------------------------------------------------------------------- #
def audit_timing(events: List[dict]) -> dict:
    """Deriva os tempos medidos do run a partir dos eventos de auditoria.

    Retorna:
      - ``total_s``     : tempo de parede do run (janela do ultimo ciclo de vida
        ``lifecycle``; fallback: ultimo ts - primeiro ts);
      - ``tool_s``      : soma de ``duration_s`` dos eventos ``executed``;
      - ``decision_s``  : ``total_s - tool_s`` (LLM + HITL + overhead);
      - ``tasks``       : lista por passo (step, phase, tool, duration_s);
      - ``phase_tool_s``/``phase_count``: agregacao por fase;
      - ``executed``    : numero de comandos executados.

    Para runs antigos (sem ``phase`` no evento ``executed``), a fase e
    reconstruida a partir de eventos que carregam ``step`` + ``phase``
    (``supervisor_decision``/``controller_fallback``). Sem essa pista, o comando
    e atribuido a ``UNKNOWN_PHASE`` - nao inventamos a fase.
    """
    events = [e for e in (events or []) if isinstance(e, dict)]
    start, end = run_window(events)
    total_s = ((end - start).total_seconds() if start is not None
               and end is not None else 0.0)
    #: Eventos de execucoes ANTERIORES no mesmo diretorio ficam fora da janela.
    events = [e for e in events if _in_window(e, start, end)]

    step_phase: Dict[object, str] = {}
    for e in events:
        if e.get("step") is not None and e.get("phase"):
            step_phase[e.get("step")] = str(e.get("phase"))

    tasks: List[dict] = []
    tool_s = 0.0
    phase_tool_s: Dict[str, float] = {}
    phase_count: Dict[str, int] = {}
    for e in events:
        if e.get("event") != "executed":
            continue
        dur = _to_float(e.get("duration_s"))
        phase = str(e.get("phase") or step_phase.get(e.get("step")) or UNKNOWN_PHASE)
        tool = _tool_of(e.get("command"))
        tasks.append({
            "step": e.get("step"),
            "phase": phase,
            "tool": tool,
            "duration_s": round(dur, 3),
        })
        tool_s += dur
        phase_tool_s[phase] = phase_tool_s.get(phase, 0.0) + dur
        phase_count[phase] = phase_count.get(phase, 0) + 1

    decision_s = max(0.0, total_s - tool_s)
    return {
        "total_s": round(total_s, 3),
        "tool_s": round(tool_s, 3),
        "decision_s": round(decision_s, 3),
        "tasks": tasks,
        "phase_tool_s": {k: round(v, 3) for k, v in phase_tool_s.items()},
        "phase_count": phase_count,
        "executed": len(tasks),
    }


def phases_executed(timing: dict) -> List[str]:
    """Fases que executaram ao menos um comando, na ordem canonica de PHASES."""
    known = [p for p in PHASES if timing["phase_count"].get(p)]
    extra = sorted(p for p in timing["phase_count"]
                   if p not in PHASES and timing["phase_count"].get(p))
    return known + extra


# --------------------------------------------------------------------------- #
# Baseline manual aplicada ao run
# --------------------------------------------------------------------------- #
def manual_hours(timing: dict, baseline: dict) -> dict:
    """Tempo manual de referencia para as tarefas executadas.

    Modos (``mode`` na baseline):
      - ``per_activity`` (default): cada FASE que executou >=1 comando conta UMA
        vez (o humano faz "enumeracao de diretorio" uma vez, nao a cada comando).
        Usa ``activities[<fase>]`` ou o piso ``min_hours_per_activity``.
      - ``per_task``: cada TIPO de tarefa distinto (ferramenta) conta uma vez,
        usando ``tasks[<ferramenta>]`` > ``activities[<fase>]`` > piso.

    Em ambos os modos ha **deduplicacao**, para nao multiplicar horas por
    repeticao de comando (evita inflar artificialmente o ganho).
    """
    min_h = _to_float(baseline.get("min_hours_per_activity"),
                      DEFAULT_MIN_HOURS_PER_ACTIVITY)
    activities = baseline.get("activities") or {}
    tasks_b = baseline.get("tasks") or {}
    mode = baseline.get("mode", "per_activity")

    detail: List[dict] = []
    total = 0.0
    if mode == "per_task":
        seen = set()
        for t in timing["tasks"]:
            key = t["tool"] or t["phase"]
            if key in seen:
                continue
            seen.add(key)
            hours = tasks_b.get(t["tool"], activities.get(t["phase"], min_h))
            detail.append({"activity": key, "hours": round(hours, 2)})
            total += hours
    else:
        for phase in phases_executed(timing):
            hours = activities.get(phase, min_h)
            detail.append({"activity": phase, "hours": round(hours, 2)})
            total += hours
    return {
        "mode": mode,
        "min_hours_per_activity": min_h,
        "total_hours": round(total, 2),
        "detail": detail,
    }


def efficiency(timing: dict, baseline: dict) -> dict:
    """Fator de aceleracao = baseline manual / tempo medido do run."""
    mh = manual_hours(timing, baseline)
    run_h = timing["total_s"] / 3600.0
    factor: Optional[float] = None
    if run_h > 0 and mh["total_hours"] > 0:
        factor = mh["total_hours"] / run_h
    return {
        "run_hours": round(run_h, 4),
        "tool_hours": round(timing["tool_s"] / 3600.0, 4),
        "decision_hours": round(timing["decision_s"] / 3600.0, 4),
        "manual_hours": mh["total_hours"],
        "manual_detail": mh["detail"],
        "mode": mh["mode"],
        "factor": round(factor, 1) if factor is not None else None,
    }


# --------------------------------------------------------------------------- #
# Secao do relatorio
# --------------------------------------------------------------------------- #
def markdown_section(state, events: List[dict],
                     baseline: Optional[dict] = None) -> str:
    """Monta a secao "Ganho de Eficiencia (tempo)" do relatorio final.

    Nao abre o alvo nem chama LLM: apenas numeros ja registrados na trilha.
    """
    timing = audit_timing(events)
    if timing["executed"] == 0:
        return ("## Ganho de Eficiencia (tempo)\n\n"
                "_Nenhuma tarefa de ferramenta foi executada neste run - a "
                "metrica de tempo de execucao nao se aplica._\n")

    base = baseline if baseline is not None else load_baseline()
    eff = efficiency(timing, base)

    md: List[str] = []
    md.append("## Ganho de Eficiencia (tempo de execucao tecnica)")
    md.append("")
    md.append("Comparacao entre o tempo **medido** do agente e a **estimativa "
              "manual de referencia** declarada pelo operador para as mesmas "
              "tarefas (`config/manual_baseline.yaml`, "
              f"modo `{eff['mode']}`). Nada aqui e estimado pelo LLM: os tempos "
              "vem do `audit.jsonl` e a baseline manual e um valor que o "
              "operador define.")
    md.append("")
    md.append(f"- Tempo total do run: **{_fmt_hms(timing['total_s'])}** "
              f"({_fmt_hours(timing['total_s'])})")
    md.append(f"- Tempo de **execucao de ferramenta**: "
              f"{_fmt_hours(timing['tool_s'])}")
    md.append(f"- Tempo de **decisao/validacao** (LLM + HITL + overhead): "
              f"{_fmt_hours(timing['decision_s'])}")
    md.append(f"- Tarefas de ferramenta executadas: {timing['executed']}")
    md.append("")

    if eff["factor"] is not None:
        md.append(f"**Ganho de eficiencia:** {eff['factor']:.1f}x mais rapido que "
                  f"a execucao manual estimada para as mesmas tarefas "
                  f"({eff['manual_hours']:.2f} h manuais vs "
                  f"{eff['run_hours']:.4f} h do agente).")
        if timing["total_s"] < 1.0:
            # Run de demo/mock roda em sub-segundo: a RAZAO e matematicamente
            # valida mas nao representa carga de trabalho real - dizemos isso.
            md.append("")
            md.append(f"> **Nao cite este fator:** o run medido durou "
                      f"{timing['total_s']:.2f} s (demo/mock, sem trabalho "
                      "real de ferramenta), entao a razao e artificialmente alta "
                      "e nao descreve nenhuma carga de trabalho real.")
    else:
        md.append("**Ganho de eficiencia:** nao calculavel (sem tempo medido ou "
                  "sem baseline manual para as tarefas executadas).")
    md.append("")

    # Detalhe por atividade/fase -------------------------------------------- #
    md.append("| Atividade | Horas manuais de referencia | Tempo medido (h) |")
    md.append("|-----------|----------------------------:|-----------------:|")
    for d in eff["manual_detail"]:
        measured = timing["phase_tool_s"].get(d["activity"], 0.0) if eff["mode"] == "per_activity" else None
        measured_cell = f"{measured / 3600.0:.4f}" if measured is not None else "-"
        md.append(f"| {d['activity']} | {d['hours']:.2f} | {measured_cell} |")
    md.append("")

    md.append("> **Ressalvas (leia antes de citar o fator):**")
    md.append("> - Esta e uma comparacao de **tempo de execucao tecnica**, "
              "**nao** de qualidade ou profundidade da analise humana. Nao "
              "equipara o agente a um(a) analista senior.")
    md.append("> - O ganho real esta no **tempo de execucao de ferramenta** "
              "(paralelizacao que um humano nao faz: fuzzing enquanto avanca "
              "para a proxima tarefa). O **tempo de decisao/validacao** inclui "
              "o HITL humano, que e gargalo **intencional by design** (a IA "
              "nunca e a autoridade final) - nao e contabilizado como ganho.")
    md.append("> - A baseline manual e uma **tabela de referencia do operador**, "
              "ajustavel em `config/manual_baseline.yaml`; mude-a conforme sua "
              "realidade de campo.")
    md.append("")
    return "\n".join(md)
