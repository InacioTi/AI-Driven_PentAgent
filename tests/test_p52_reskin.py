"""Testes da Fase 52 - reskin visual do viewer web (inspirado no layout
claro do ARTEX) + enriquecimento do card "Custo" na pagina `/run/<id>`.

Esta fase NAO muda nenhuma classe/estrutura de HTML usada pelos testes
ja existentes (so o conteudo do `_CSS` e o texto do card de custo) - os
testes aqui cobrem apenas o que e NOVO:
  * `_CSS` continua valido (sem quebrar chaves/aspas) e define tema claro
    por padrao + dark mode automatico via `prefers-color-scheme`, sem
    nenhum `<script>` (o viewer continua zero-JS).
  * O card "Custo" de `/run/<id>` agora mostra o custo REAL em USD (que
    desde a Fase 50 ja era calculado em `run_summary`, mas nunca aparecia
    nesta pagina - so no `/dashboard` agregado) e o provider/modelo/tokens
    usados nesse run especifico.
"""
from pathlib import Path

from pentagent.memory import Finding, RunState
from pentagent.reporting.viewer import _CSS, render_run, run_summary


def _make_run(runs_dir: Path, run_id: str = "run-x", cost_usd: float = 0.0,
             provider: str = "", model: str = "", tokens_in: int = 0,
             tokens_out: int = 0, usage_source: str = "provider") -> Path:
    d = runs_dir / run_id
    d.mkdir(parents=True, exist_ok=True)
    st = RunState(run_id=run_id, created="2026-11-26T00:00:00",
                 targets=["https://x.local"], scope=["x.local"],
                 provider=provider, model=model, mode="auto",
                 phase_status={"recon": "concluida"})
    st.findings.append(Finding(id="F-1", title="X", severity="High",
        target="https://x.local", phase="test", status="confirmado",
        confidence=0.9, confidence_band="alta", evidence_verified=True))
    st.save(d / "state.json")
    import json
    events = []
    if provider or model or cost_usd:
        events.append({
            "event": "llm_call", "provider": provider, "model": model,
            "tokens_in": tokens_in, "tokens_out": tokens_out,
            "cost_usd": cost_usd, "usage_source": usage_source,
        })
    with open(d / "audit.jsonl", "w", encoding="utf-8") as f:
        for e in events:
            f.write(json.dumps(e) + "\n")
    return d


# --------------------------------------------------------------------- #
# _CSS continua integro e zero-JS
# --------------------------------------------------------------------- #

def test_css_balanceado_e_nao_vazio():
    assert isinstance(_CSS, str) and len(_CSS) > 1000
    assert _CSS.count("{") == _CSS.count("}")


def test_css_tema_claro_por_padrao_com_dark_mode_automatico():
    assert ":root{" in _CSS
    assert "prefers-color-scheme:dark" in _CSS
    # tema claro: bg bem claro no :root (fora do media query dark)
    root_block = _CSS.split("@media (prefers-color-scheme:dark)")[0]
    assert "--bg:#f" in root_block or "--bg:#fff" in root_block


def test_viewer_continua_zero_javascript():
    # Decisao de longa data do projeto (Fase 22: "sem JS/websocket") -
    # o reskin da Fase 52 nao pode introduzir nenhum <script>.
    import pentagent.reporting.viewer as viewer_mod
    import inspect
    src = inspect.getsource(viewer_mod)
    assert "<script" not in src


# --------------------------------------------------------------------- #
# Card "Custo" de /run/<id> mostra o custo REAL (nao so llm_calls)
# --------------------------------------------------------------------- #

def test_render_run_mostra_custo_usd_real(tmp_path):
    _make_run(tmp_path, "run-custo", cost_usd=0.0042, provider="openrouter",
             model="deepseek/deepseek-v4.1-flash-1017", tokens_in=500,
             tokens_out=120, usage_source="provider")
    s = run_summary("run-custo", tmp_path)
    html = render_run(s)
    assert "US$ 0.0042" in html
    assert "openrouter/deepseek/deepseek-v4.1-flash-1017" in html
    assert "500" in html and "120" in html
    assert "provider" in html


def test_render_run_sem_chamadas_llm_mostra_zero_sem_quebrar(tmp_path):
    _make_run(tmp_path, "run-sem-llm")
    s = run_summary("run-sem-llm", tmp_path)
    html = render_run(s)
    assert "US$ 0.0000" in html
    assert "chamadas LLM=<b>0</b>" in html


def test_render_run_basis_nao_contradiz_custo_mostrado(tmp_path):
    # Antes da Fase 52 o texto dizia "apenas contagem de chamadas" mesmo
    # quando um custo real em USD ja estava sendo mostrado - contraditorio.
    _make_run(tmp_path, "run-custo2", cost_usd=0.01, provider="anthropic",
             model="claude-sonnet", tokens_in=10, tokens_out=5)
    s = run_summary("run-custo2", tmp_path)
    html = render_run(s)
    assert "apenas contagem de chamadas" not in html
    assert "brl" in html.lower() or "BRL" in html


def test_render_run_cost_brl_continua_none_nunca_inventado(tmp_path):
    # Invariante antigo (P1/Fase 2) preservado: nunca inventamos BRL.
    _make_run(tmp_path, "run-brl", cost_usd=0.02, provider="openrouter",
             model="deepseek")
    s = run_summary("run-brl", tmp_path)
    assert s["cost"]["brl"] is None
