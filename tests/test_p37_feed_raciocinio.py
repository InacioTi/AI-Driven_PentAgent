"""
Fase 37 (task #37) - feed de raciocinio ao vivo (stream de eventos).

Ate aqui, acompanhar o que o agente estava fazendo EM TEMPO REAL exigia
abrir `audit.jsonl` manualmente - o viewer so mostrava agregados pos-fato
(fases, achados, tempo). `pentagent/reporting/feed.py` traduz a trilha de
auditoria JA EXISTENTE num feed cronologico legivel, sem inventar ou
reinterpretar nenhum dado - so apresentacao do que ja foi gravado.
"""
from __future__ import annotations

from pathlib import Path

from pentagent.memory import RunState
from pentagent.reporting.feed import build_feed, event_label, summarize_event
from pentagent.reporting.viewer import render_feed
from pentagent.safety.audit import AuditLog


def _make_run(runs_dir: Path, run_id: str, *, done: bool = False) -> Path:
    d = runs_dir / run_id
    d.mkdir(parents=True, exist_ok=True)
    st = RunState(run_id=run_id, created="2026-01-01T00:00:00",
                 targets=["https://alvo.local"], scope=["alvo.local"],
                 provider="mock", model="mock", mode="auto")
    st.done = done
    st.save(d / "state.json")
    return d


# --------------------------------------------------------------------------- #
def test_event_label_conhecido_e_desconhecido():
    assert event_label("guard") == "Decisao do Guard"
    assert event_label("evento_futuro_nao_mapeado") == "evento_futuro_nao_mapeado"


def test_summarize_event_lifecycle():
    out = summarize_event({"ts": "2026-01-01T00:00:00", "event": "lifecycle",
                           "msg": "run iniciado"})
    assert out["label"] == "Ciclo de vida"
    assert "run iniciado" in out["detail"]
    assert out["severity"] == "info"


def test_summarize_event_guard_reprovado_vira_warning():
    out = summarize_event({"event": "guard", "step": 3, "verdict": "bloqueado",
                           "approved": False, "reason": "fora de escopo"})
    assert out["severity"] == "warning"
    assert "bloqueado" in out["detail"]
    assert "fora de escopo" in out["detail"]


def test_summarize_event_executed_falha_vira_warning():
    out = summarize_event({"event": "executed", "step": 1, "exit_code": 1,
                           "duration_s": 0.4})
    assert out["severity"] == "warning"


def test_summarize_event_executed_sucesso_fica_info():
    out = summarize_event({"event": "executed", "step": 1, "exit_code": 0,
                           "duration_s": 0.4})
    assert out["severity"] == "info"


def test_summarize_event_desconhecido_nunca_descarta():
    out = summarize_event({"event": "algo_novo_do_futuro", "campo_x": "valor"})
    assert out["label"] == "algo_novo_do_futuro"
    assert "campo_x" in out["detail"] and "valor" in out["detail"]


def test_build_feed_ordem_mais_recente_primeiro():
    events = [
        {"ts": "1", "event": "lifecycle", "msg": "inicio"},
        {"ts": "2", "event": "lifecycle", "msg": "meio"},
        {"ts": "3", "event": "lifecycle", "msg": "fim"},
    ]
    out = build_feed(events)
    assert [it["ts"] for it in out] == ["3", "2", "1"]


def test_build_feed_respeita_limit():
    events = [{"ts": str(i), "event": "lifecycle", "msg": "x"} for i in range(10)]
    out = build_feed(events, limit=3)
    assert len(out) == 3
    assert [it["ts"] for it in out] == ["9", "8", "7"]


# --------------------------------------------------------------------------- #
def test_render_feed_mostra_eventos_do_audit_jsonl(tmp_path):
    run_dir = _make_run(tmp_path, "r1", done=False)
    log = AuditLog(run_dir)
    log.lifecycle("run iniciado")
    log.command_generated(step=1, tool="nmap", command="nmap -sV alvo.local",
                          objective="varredura inicial")
    log.guard(step=1, command="nmap -sV alvo.local", verdict="permitido",
             reason="dentro do escopo", approved=True)

    html = render_feed("r1", tmp_path)
    assert "run iniciado" in html
    assert "nmap -sV alvo.local" in html
    assert "Decisao do Guard" in html
    # run em andamento -> auto-refresh ligado
    assert "http-equiv='refresh'" in html


def test_render_feed_sem_auto_refresh_quando_run_concluido(tmp_path):
    run_dir = _make_run(tmp_path, "r2", done=True)
    AuditLog(run_dir).lifecycle("fim")
    html = render_feed("r2", tmp_path)
    assert "http-equiv='refresh'" not in html


def test_render_feed_run_inexistente(tmp_path):
    html = render_feed("nao-existe", tmp_path)
    assert "nao encontrado" in html.lower()


def test_render_feed_sem_eventos_nao_quebra(tmp_path):
    _make_run(tmp_path, "r3")
    html = render_feed("r3", tmp_path)
    assert "sem eventos ainda" in html
