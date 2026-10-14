"""
Testes da Fase 14 / P4 - metricas de TEMPO e ganho de eficiencia.

Problema tratado: o relatorio nao tinha como responder "quanto tempo o agente
levou e quanto isso representa frente a execucao manual?". Sem isso, o ganho
alegado nao era mensuravel nem auditavel.

Regra implementada: `pentagent.reporting.timing` deriva os tempos do
`audit.jsonl` (deterministico) e compara contra uma baseline MANUAL declarada
pelo operador (`config/manual_baseline.yaml`) - nunca estimada por LLM.

Decisoes de guardrail verificadas aqui:

  * a matematica e 100% deterministica e idempotente (mesmos eventos -> mesmos
    numeros; reparsear nao muda nada);
  * a baseline manual e um VALOR DO OPERADOR, nao uma inferencia do modelo;
  * ausencia de `phase` em runs antigos NAO inventa fase (cai em "desconhecida");
  * baseline ausente/invalida faz fail-safe (nao fail-closed): usa o piso de 40h;
  * deduplicacao por fase/ferramenta impede inflar o ganho por repeticao;
  * nenhum texto do alvo entra na secao - so numeros, nomes de fase e ferramenta;
  * funcoes auxiliares nunca lancam excecao sobre entradas malformadas.
"""
from __future__ import annotations

import pytest

from pentagent.reporting import timing as T


# --------------------------------------------------------------------------- #
# Helpers de fixture
# --------------------------------------------------------------------------- #
def ev(event, **kw):
    base = {"event": event}
    base.update(kw)
    return base


def run_events():
    """Trilha minima com 3 comandos executados em 3 fases distintas."""
    return [
        ev("lifecycle", ts="2026-10-08T10:00:00", action="start", step=0),
        ev("supervisor_decision", ts="2026-10-08T10:00:05", step=1, phase="recon"),
        ev("executed", ts="2026-10-08T10:00:10", step=1, phase="recon",
           command="nmap -sV alvo.local", duration_s=10.0),
        ev("supervisor_decision", ts="2026-10-08T10:01:00", step=2, phase="enumerate"),
        ev("executed", ts="2026-10-08T10:01:20", step=2, phase="enumerate",
           command="feroxbuster_run http://alvo.local", duration_s=20.0),
        ev("supervisor_decision", ts="2026-10-08T10:02:00", step=3, phase="test"),
        ev("executed", ts="2026-10-08T10:02:30", step=3, phase="test",
           command="sqlmap_run http://alvo.local", duration_s=30.0),
        ev("lifecycle", ts="2026-10-08T10:05:00", action="stop", step=3),
    ]


# --------------------------------------------------------------------------- #
# audit_timing - tempo medido
# --------------------------------------------------------------------------- #
def test_audit_timing_totais_e_tool():
    t = T.audit_timing(run_events())
    # total = parede (10:05:00 - 10:00:00) = 300 s
    assert t["total_s"] == 300.0
    assert t["tool_s"] == 60.0           # 10 + 20 + 30
    assert t["decision_s"] == 240.0      # 300 - 60 (LLM + HITL + overhead)
    assert t["executed"] == 3


def test_audit_timing_agrega_por_fase():
    t = T.audit_timing(run_events())
    assert t["phase_tool_s"] == {"recon": 10.0, "enumerate": 20.0, "test": 30.0}
    assert t["phase_count"] == {"recon": 1, "enumerate": 1, "test": 1}
    assert T.phases_executed(t) == ["recon", "enumerate", "test"]


def test_audit_timing_e_idempotente():
    evs = run_events()
    assert T.audit_timing(evs) == T.audit_timing(evs)


def test_audit_timing_sem_execucao():
    t = T.audit_timing([ev("lifecycle", ts="2026-10-08T10:00:00")])
    assert t["executed"] == 0
    assert t["tool_s"] == 0.0
    assert t["total_s"] == 0.0


def test_audit_timing_reconstroi_fase_de_run_antigo():
    """Run antigo sem `phase` no `executed`: usa a fase do supervisor_decision."""
    events = [
        ev("supervisor_decision", ts="2026-10-08T10:00:00", step=1, phase="recon"),
        ev("executed", ts="2026-10-08T10:00:10", step=1,
           command="nmap alvo.local", duration_s=5.0),
    ]
    t = T.audit_timing(events)
    assert t["tasks"][0]["phase"] == "recon"


def test_audit_timing_nao_inventa_fase():
    """Sem qualquer pista de fase, o comando vai para `desconhecida` (nao inventa)."""
    events = [ev("executed", ts="2026-10-08T10:00:10", step=1,
                 command="nmap alvo.local", duration_s=5.0)]
    t = T.audit_timing(events)
    assert t["tasks"][0]["phase"] == T.UNKNOWN_PHASE


def test_audit_timing_tool_name_e_primeiro_token():
    t = T.audit_timing([ev("executed", ts="2026-10-08T10:00:00", step=1,
                           phase="test", command="sqlmap_run --batch alvo",
                           duration_s=1.0)])
    assert t["tasks"][0]["tool"] == "sqlmap_run"


def test_audit_timing_ignora_duration_malformada():
    t = T.audit_timing([ev("executed", ts="2026-10-08T10:00:00", step=1,
                           phase="test", command="x", duration_s="N/A")])
    assert t["tool_s"] == 0.0
    assert t["executed"] == 1


# --------------------------------------------------------------------------- #
# baseline manual
# --------------------------------------------------------------------------- #
def test_load_baseline_default_quando_ausente(tmp_path):
    b = T.load_baseline(tmp_path / "nao_existe.yaml")
    assert b["mode"] == "per_activity"
    assert b["min_hours_per_activity"] == T.DEFAULT_MIN_HOURS_PER_ACTIVITY
    assert b["activities"] == {}


def test_load_baseline_normaliza_e_coage(tmp_path):
    p = tmp_path / "base.yaml"
    p.write_text(
        "mode: PER_TASK\nmin_hours_per_activity: 10\n"
        "activities:\n  Recon: 8\n  TEST: 12\n"
        "tasks:\n  nmap: 4\n  Ruim: abc\n",
        encoding="utf-8",
    )
    b = T.load_baseline(p)
    assert b["mode"] == "per_task"
    assert b["min_hours_per_activity"] == 10.0
    assert b["activities"] == {"recon": 8.0, "test": 12.0}
    assert b["tasks"] == {"nmap": 4.0}      # "abc" descartado, nao explode


def test_load_baseline_invalida_fail_safe(tmp_path):
    p = tmp_path / "base.yaml"
    p.write_text("isto: [nao, e, um, dict] de verdade: 1", encoding="utf-8")
    b = T.load_baseline(p)  # YAML invalido -> defaults seguros
    assert b["mode"] == "per_activity"
    assert b["min_hours_per_activity"] == T.DEFAULT_MIN_HOURS_PER_ACTIVITY


def test_baseline_default_repo_carrega():
    """A baseline versionada no repo deve carregar e usar o piso de 40h."""
    b = T.load_baseline()
    assert b["min_hours_per_activity"] == 40.0
    assert b["activities"].get("recon") == 40.0


# --------------------------------------------------------------------------- #
# manual_hours - dedup e modos
# --------------------------------------------------------------------------- #
def test_manual_hours_per_activity_deduplica_repeticao():
    events = run_events() + [
        ev("executed", ts="2026-10-08T10:03:00", step=4, phase="recon",
           command="nmap -sV alvo.local", duration_s=5.0),
    ]
    t = T.audit_timing(events)
    mh = T.manual_hours(t, {"mode": "per_activity", "min_hours_per_activity": 40.0})
    # recon conta UMA vez, mesmo com 2 comandos -> 3 atividades * 40h = 120h
    assert mh["total_hours"] == 120.0
    assert len(mh["detail"]) == 3


def test_manual_hours_usa_activities_especificas():
    t = T.audit_timing(run_events())
    base = {"mode": "per_activity", "min_hours_per_activity": 40.0,
            "activities": {"recon": 8.0, "test": 16.0}}
    mh = T.manual_hours(t, base)
    assert mh["total_hours"] == 8.0 + 40.0 + 16.0   # enumerate cai no piso


def test_manual_hours_per_task_conta_tipo_distinto():
    events = run_events() + [
        ev("executed", ts="2026-10-08T10:03:00", step=4, phase="test",
           command="sqlmap_run http://alvo.local/2", duration_s=5.0),
    ]
    t = T.audit_timing(events)
    base = {"mode": "per_task", "min_hours_per_activity": 40.0,
            "tasks": {"nmap": 4.0, "sqlmap_run": 80.0}}
    mh = T.manual_hours(t, base)
    # tarefas distintas: nmap, feroxbuster_run, sqlmap_run -> 4 + 40 + 80
    assert mh["total_hours"] == 124.0
    assert mh["mode"] == "per_task"


def test_manual_hours_sem_execucao_e_zero():
    t = T.audit_timing([])
    mh = T.manual_hours(t, {"mode": "per_activity", "min_hours_per_activity": 40.0})
    assert mh["total_hours"] == 0.0


# --------------------------------------------------------------------------- #
# efficiency
# --------------------------------------------------------------------------- #
def test_efficiency_fator_e_razao():
    t = T.audit_timing(run_events())
    base = {"mode": "per_activity", "min_hours_per_activity": 40.0}
    eff = T.efficiency(t, base)
    assert eff["run_hours"] == round(300.0 / 3600.0, 4)
    assert eff["manual_hours"] == 120.0
    # 120h / (300s em horas)
    assert eff["factor"] == pytest.approx(120.0 / (300.0 / 3600.0), rel=1e-3)


def test_efficiency_sem_tempo_nao_calcula():
    eff = T.efficiency(T.audit_timing([]),
                       {"mode": "per_activity", "min_hours_per_activity": 40.0})
    assert eff["factor"] is None


def test_efficiency_separa_execucao_de_decisao():
    t = T.audit_timing(run_events())
    eff = T.efficiency(t, {"mode": "per_activity", "min_hours_per_activity": 40.0})
    assert eff["tool_hours"] == round(60.0 / 3600.0, 4)
    assert eff["decision_hours"] == round(240.0 / 3600.0, 4)


# --------------------------------------------------------------------------- #
# markdown_section - render do relatorio
# --------------------------------------------------------------------------- #
def test_markdown_section_sem_execucao():
    md = T.markdown_section(None, [])
    assert "Ganho de Eficiencia" in md
    assert "nao se aplica" in md


def test_markdown_section_contem_fator_e_ressalvas():
    base = {"mode": "per_activity", "min_hours_per_activity": 40.0}
    md = T.markdown_section(None, run_events(), baseline=base)
    assert "execucao de ferramenta" in md
    assert "decisao/validacao" in md
    assert "Ganho de eficiencia" in md
    # ressalva de guardrail: nao equipara a analista senior e cita o HITL
    assert "analista senior" in md
    assert "gargalo" in md and "intencional by design" in md
    assert "HITL" in md


def test_markdown_section_nao_vaza_comando_do_alvo():
    """Nenhum token dos comandos executados pode aparecer na secao (P1.4)."""
    md = T.markdown_section(None, run_events(),
                            baseline={"mode": "per_activity",
                                      "min_hours_per_activity": 40.0})
    assert "alvo.local" not in md
    assert "feroxbuster_run http" not in md


# --------------------------------------------------------------------------- #
# robustez - entradas malformadas nao quebram o run
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("events", [None, [], [{}], [{"event": "executed"}]])
def test_funcoes_nunca_lancam(events):
    t = T.audit_timing(events or [])
    T.manual_hours(t, {})
    T.efficiency(t, {})


# --------------------------------------------------------------------------- #
# regressao: diretorio de run REUTILIZADO (audit.jsonl append-only)
# --------------------------------------------------------------------------- #
def test_audit_timing_nao_soma_runs_anteriores_do_mesmo_diretorio():
    """O id do run do demo e fixo: o audit acumula execucoes.

    Medir `max(ts) - min(ts)` no arquivo inteiro reportava o TEMPO DE VIDA DO
    ARQUIVO (ja observado: 141 h num demo que levou segundos). A janela deve ser
    a do ULTIMO ciclo de vida, e as execucoes antigas devem sair da conta.
    """
    eventos = [
        # run antigo (dias antes)
        ev("lifecycle", ts="2026-10-08T10:00:00", msg="run criado"),
        ev("executed", ts="2026-10-08T10:00:10", step=1, phase="recon",
           command="nmap antigo", duration_s=99.0),
        ev("lifecycle", ts="2026-10-08T10:00:20", msg="run finalizado"),
        # run atual (20 s de parede, 1 comando de 5 s)
        ev("lifecycle", ts="2026-10-14T11:29:30", msg="run criado"),
        ev("executed", ts="2026-10-14T11:29:40", step=1, phase="recon",
           command="nmap atual", duration_s=5.0),
        ev("lifecycle", ts="2026-10-14T11:29:50", msg="run finalizado"),
    ]
    t = T.audit_timing(eventos)
    assert t["total_s"] == 20.0        # janela do run atual, nao 6 dias
    assert t["executed"] == 1          # o comando antigo nao conta
    assert t["tool_s"] == 5.0


def test_audit_timing_run_atual_sem_lifecycle_de_fim_usa_ultimo_ts():
    """Run interrompido (sem `run finalizado`): a janela vai ate o ultimo ts."""
    eventos = [
        ev("lifecycle", ts="2026-10-08T10:00:00", msg="run criado"),
        ev("lifecycle", ts="2026-10-08T10:00:05", msg="run finalizado"),
        ev("lifecycle", ts="2026-10-14T11:29:30", msg="run criado"),
        ev("executed", ts="2026-10-14T11:29:40", step=1, phase="recon",
           command="nmap", duration_s=5.0),
    ]
    t = T.audit_timing(eventos)
    assert t["total_s"] == 10.0
    assert t["executed"] == 1


def test_run_window_reconhece_action_start_stop_de_trilha_antiga():
    start, end = T.run_window([
        ev("lifecycle", ts="2026-10-08T10:00:00", action="start"),
        ev("lifecycle", ts="2026-10-08T10:05:00", action="stop"),
    ])
    assert (end - start).total_seconds() == 300.0


def test_markdown_section_avisa_fator_irreal_em_run_sub_segundo():
    """Demo/mock roda em sub-segundo: a razao nao descreve carga real.

    O fator continua sendo calculado (matematica deterministica, sem maquiagem),
    mas a secao precisa dizer explicitamente para NAO cita-lo.
    """
    eventos = [
        ev("lifecycle", ts="2026-10-14T11:29:50.100", msg="run criado"),
        ev("executed", ts="2026-10-14T11:29:50.200", step=1, phase="recon",
           command="http_probe alvo.local", duration_s=0.1),
        ev("lifecycle", ts="2026-10-14T11:29:50.400", msg="run finalizado"),
    ]
    md = T.markdown_section(None, eventos,
                            baseline={"mode": "per_activity",
                                      "min_hours_per_activity": 40.0})
    assert "Nao cite este fator" in md


def test_markdown_section_nao_avisa_fator_em_run_real():
    """Run real (>1 s) nao recebe o aviso - o fator segue utilizavel."""
    md = T.markdown_section(None, run_events(),
                            baseline={"mode": "per_activity",
                                      "min_hours_per_activity": 40.0})
    assert "Nao cite este fator" not in md
