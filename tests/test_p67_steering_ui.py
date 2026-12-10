"""
Fase 67 - UI de chat de steering ao vivo no viewer (dashboard).

Cobre a parte de APRESENTACAO que a Fase 66 (bridge + Orchestrator) nao
cobria: o card de steering em `/run/<id>` (historico + formulario) e a
integracao do evento `steering_directive_applied` no feed de raciocinio
ao vivo (Fase 37). O fluxo de ponta a ponta (POST real -> AuditLog ->
proxima decisao do Supervisor) ja esta coberto em
tests/test_p66_steering_viewer_e2e.py - aqui o foco e so o que o operador
VE na pagina.
"""
from __future__ import annotations

from pathlib import Path

from pentagent.memory import RunState
from pentagent.reporting import steering_bridge as steer
from pentagent.reporting.feed import build_feed, event_label, summarize_event
from pentagent.reporting.viewer import render_run, run_summary


def _make_run(runs_dir: Path, run_id: str, *, done: bool = False) -> Path:
    d = runs_dir / run_id
    d.mkdir(parents=True, exist_ok=True)
    st = RunState(run_id=run_id, created="2026-01-01T00:00:00",
                 targets=["https://alvo.local"], scope=["alvo.local"],
                 provider="mock", model="mock", mode="auto")
    st.done = done
    st.save(d / "state.json")
    return d


def test_event_label_steering():
    assert event_label("steering_directive_applied") == \
        "Diretiva do operador (steering)"


def test_summarize_event_steering_directive():
    out = summarize_event({"event": "steering_directive_applied",
                           "author": "admin", "text": "foca no endpoint /admin"})
    assert out["label"] == "Diretiva do operador (steering)"
    assert "admin" in out["detail"]
    assert "foca no endpoint /admin" in out["detail"]
    assert out["severity"] == "info"


def test_build_feed_inclui_diretiva_de_steering():
    feed = build_feed([
        {"event": "lifecycle", "msg": "run criado"},
        {"event": "steering_directive_applied", "author": "admin",
         "text": "prioriza /admin"},
    ])
    labels = [f["label"] for f in feed]
    assert "Diretiva do operador (steering)" in labels


# --------------------------------------------------------------------------- #
def test_render_run_sem_diretivas_mostra_card_vazio(tmp_path):
    _make_run(tmp_path, "r1")
    summary = run_summary("r1", tmp_path)
    html = render_run(summary)
    assert "Diretivas ao operador" in html
    assert "nenhuma diretiva mandada ainda" in html


def test_render_run_mostra_formulario_quando_run_em_andamento(tmp_path):
    _make_run(tmp_path, "r2", done=False)
    summary = run_summary("r2", tmp_path)
    html = render_run(summary)
    assert "/api/run/r2/steer" in html
    assert "Mandar diretiva" in html


def test_render_run_oculta_formulario_quando_run_terminado(tmp_path):
    _make_run(tmp_path, "r3", done=True)
    summary = run_summary("r3", tmp_path)
    html = render_run(summary)
    assert "/api/run/r3/steer" not in html
    # historico continua visivel mesmo apos o run terminar
    assert "Diretivas ao operador" in html


def test_render_run_mostra_historico_de_diretivas(tmp_path):
    run_dir = _make_run(tmp_path, "r4")
    steer.append_directive(run_dir, "foca no endpoint /admin", author="admin")
    steer.append_directive(run_dir, "ja confirmei SQLi em /login", author="admin")
    summary = run_summary("r4", tmp_path)
    html = render_run(summary)
    assert "foca no endpoint /admin" in html
    assert "ja confirmei SQLi em /login" in html


def test_render_run_redige_texto_de_diretiva_com_credencial(tmp_path):
    """C1 do viewer (nada de credencial na UI): o texto da diretiva passa
    pelo MESMO redact_obj de qualquer outro campo do summary - cobre o
    padrao chave=valor que redact.py ja reconhece (ver
    pentagent/safety/redact.py, _BARE_KV_RE). Prosa livre SEM esse padrao
    (ex.: "a senha dela e 123") NAO e coberta - redact.py e deliberadamente
    baseado em padroes estruturados, nao deteccao de segredo em linguagem
    natural; por isso o card de steering avisa o operador para nao digitar
    credenciais reais na diretiva (ver render_run)."""
    run_dir = _make_run(tmp_path, "r5")
    steer.append_directive(
        run_dir, "login com password=SuperSecreta123 pra confirmar",
        author="admin")
    summary = run_summary("r5", tmp_path)
    assert "SuperSecreta123" not in str(summary)
