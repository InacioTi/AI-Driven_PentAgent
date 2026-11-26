"""
Fase 34 (task #34) - correlacao historica por alvo.

Diferente do modo RETESTE (pentagent/retest/, que compara UM laudo
anterior declarado contra UMA reexecucao nova), `pentagent/reporting/
history.py` correlaciona achados do MESMO host entre TODOS os runs
conhecidos automaticamente - sem o operador precisar declarar qual e "o
laudo anterior". Mesma filosofia fail-closed do RETESTE: nunca afirma
"corrigido" so pela ausencia numa campanha posterior; so classifica
REGRESSAO quando ha evidencia POSITIVA de oscilacao de status observada.
"""
from __future__ import annotations

from pathlib import Path

from pentagent.memory import Finding, RunState
from pentagent.reporting.history import (DIVERGENTE, NOVO, PERSISTENTE,
                                         REGRESSAO, correlate_all,
                                         correlate_host, target_host)
from pentagent.reporting.viewer import render_history, render_history_index


def _make_run(runs_dir: Path, run_id: str, created: str, findings,
             engagement: str = "") -> None:
    d = runs_dir / run_id
    d.mkdir(parents=True, exist_ok=True)
    st = RunState(run_id=run_id, created=created,
                 targets=["https://alvo.cliente.com"], scope=["alvo.cliente.com"],
                 provider="mock", model="mock", mode="auto", engagement=engagement,
                 done=True)
    st.findings.extend(findings)
    st.save(d / "state.json")
    (d / "audit.jsonl").write_text("", encoding="utf-8")


def _f(status: str, title: str = "Injecao SQL no login") -> Finding:
    return Finding(id="F-1", title=title, severity="High",
                   target="https://alvo.cliente.com/login", phase="exploit",
                   category="sqli", status=status)


# --------------------------------------------------------------------------- #
def test_target_host_normaliza_url_para_host():
    assert target_host("https://alvo.cliente.com/login?x=1") == "alvo.cliente.com"
    assert target_host("alvo.cliente.com") == "alvo.cliente.com"
    assert target_host("") == ""


def test_correlate_host_um_run_e_novo():
    from pentagent.reporting.history import Observation
    obs = [Observation(run_id="r1", created="2026-01-01", engagement="",
                       target="t", host="h", finding_id="F-1",
                       title="SQLi", category="sqli", severity="High",
                       status="confirmado")]
    lineages = correlate_host(obs)
    assert len(lineages) == 1
    assert lineages[0].verdict == NOVO


def test_correlate_host_persistente_quando_sempre_confirmado():
    from pentagent.reporting.history import Observation
    obs = [
        Observation("r1", "2026-01-01", "", "t", "h", "F-1", "SQLi", "sqli", "High", "confirmado"),
        Observation("r2", "2026-03-01", "", "t", "h", "F-2", "SQLi", "sqli", "High", "confirmado"),
    ]
    lineages = correlate_host(obs)
    assert len(lineages) == 1
    assert lineages[0].verdict == PERSISTENTE


def test_correlate_host_divergente_quando_deixa_de_confirmar_sem_voltar():
    from pentagent.reporting.history import Observation
    obs = [
        Observation("r1", "2026-01-01", "", "t", "h", "F-1", "SQLi", "sqli", "High", "confirmado"),
        Observation("r2", "2026-03-01", "", "t", "h", "F-2", "SQLi", "sqli", "High", "falso_positivo"),
    ]
    lineages = correlate_host(obs)
    assert lineages[0].verdict == DIVERGENTE


def test_correlate_host_regressao_quando_oscila_e_confirma_de_novo():
    from pentagent.reporting.history import Observation
    obs = [
        Observation("r1", "2026-01-01", "", "t", "h", "F-1", "SQLi", "sqli", "High", "confirmado"),
        Observation("r2", "2026-03-01", "", "t", "h", "F-2", "SQLi", "sqli", "High", "candidato"),
        Observation("r3", "2026-06-01", "", "t", "h", "F-3", "SQLi", "sqli", "High", "confirmado"),
    ]
    lineages = correlate_host(obs)
    assert lineages[0].verdict == REGRESSAO


def test_correlate_all_so_inclui_hosts_com_mais_de_um_run(tmp_path):
    _make_run(tmp_path, "r1", "2026-01-01T00:00:00", [_f("confirmado")])
    by_host = correlate_all(tmp_path)
    assert by_host == {}  # um unico run -> sem historico ainda


def test_correlate_all_agrega_runs_do_mesmo_host(tmp_path):
    _make_run(tmp_path, "r1", "2026-01-01T00:00:00", [_f("confirmado")],
             engagement="ENG-2026")
    _make_run(tmp_path, "r2", "2026-06-01T00:00:00", [_f("confirmado")],
             engagement="ENG-2026")
    by_host = correlate_all(tmp_path)
    assert "alvo.cliente.com" in by_host
    lin = by_host["alvo.cliente.com"][0]
    assert lin.verdict == PERSISTENTE
    assert [o.run_id for o in lin.observations] == ["r1", "r2"]


# --------------------------------------------------------------------------- #
def test_render_history_index_lista_host_com_historico(tmp_path):
    _make_run(tmp_path, "r1", "2026-01-01T00:00:00", [_f("confirmado")])
    _make_run(tmp_path, "r2", "2026-06-01T00:00:00", [_f("candidato")])
    html = render_history_index(tmp_path)
    assert "alvo.cliente.com" in html
    assert "/history/alvo.cliente.com" in html


def test_render_history_mostra_linha_do_tempo(tmp_path):
    _make_run(tmp_path, "r1", "2026-01-01T00:00:00", [_f("confirmado")])
    _make_run(tmp_path, "r2", "2026-03-01T00:00:00", [_f("candidato")])
    _make_run(tmp_path, "r3", "2026-06-01T00:00:00", [_f("confirmado")])
    html = render_history("alvo.cliente.com", tmp_path)
    assert "REGRESSAO" in html
    assert "/run/r1" in html and "/run/r2" in html and "/run/r3" in html


def test_render_history_host_desconhecido_nao_quebra(tmp_path):
    html = render_history("nao-existe.local", tmp_path)
    assert "Sem historico" in html
