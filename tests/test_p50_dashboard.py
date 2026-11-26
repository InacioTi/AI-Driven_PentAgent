"""Testes da Fase 50 - dashboard agregado de runs (sucesso/custo entre
execucoes) no viewer web.

Cobre:
  * `run_summary()["cost"]` enriquecido com dados REAIS ja gravados no
    audit.jsonl pela Fase 15 (tokens/custo/usage_source/provider/modelo),
    preservando o contrato antigo (`brl` continua None, `basis` continua
    presente - Fase 2).
  * `aggregate_runs` - definicao de "sucesso" (concluido + >=1 achado
    confirmado), separacao de custo por desfecho (sucesso/falha/andamento),
    agregacao por provider/modelo, deterministico e sem rede.
  * `render_dashboard` - renderiza as secoes esperadas e nunca quebra com
    zero runs.
  * Rota HTTP `/dashboard` (GET) via servidor real - 200 sempre, sem exigir
    `--launch-ui`/token (mesma classe de seguranca de `/`, `/inbox`,
    `/history` - C8).
"""
import json
import threading
import urllib.error
import urllib.request
from pathlib import Path

from pentagent.memory import Finding, RunState
from pentagent.reporting.viewer import (
    aggregate_runs,
    build_server,
    render_dashboard,
    run_summary,
)


def _get(url: str):
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def _make_run(runs_dir: Path, run_id: str, provider: str = "", model: str = "",
             cost_usd: float = 0.0, tokens_in: int = 0, tokens_out: int = 0,
             usage_source: str = "provider", confirmado: bool = False,
             done: bool = True, engagement: str = "") -> Path:
    d = runs_dir / run_id
    d.mkdir(parents=True, exist_ok=True)
    st = RunState(
        run_id=run_id, created="2026-11-26T00:00:00",
        targets=["https://x.local"], scope=["x.local"],
        provider=provider, model=model, mode="auto", done=done,
        engagement=engagement, phase_status={"recon": "concluida"},
    )
    if confirmado:
        st.findings.append(Finding(
            id="F-1", title="Achado confirmado", severity="High",
            target="https://x.local", phase="test", status="confirmado",
            confidence=0.9, confidence_band="alta", evidence_verified=True))
    st.save(d / "state.json")
    events = []
    if provider or model or cost_usd or tokens_in or tokens_out:
        events.append({
            "event": "llm_call", "role": "supervisor", "provider": provider,
            "model": model, "prompt_chars": 10, "tokens_in": tokens_in,
            "tokens_out": tokens_out, "cost_usd": cost_usd,
            "usage_source": usage_source, "ts": "2026-11-26T00:00:00.000",
        })
    with open(d / "audit.jsonl", "w", encoding="utf-8") as f:
        for e in events:
            f.write(json.dumps(e) + "\n")
    return d


# --------------------------------------------------------------------- #
# run_summary()["cost"] enriquecido
# --------------------------------------------------------------------- #

def test_run_summary_cost_preserva_contrato_antigo_sem_llm_calls(tmp_path):
    _make_run(tmp_path, "run-vazio")
    s = run_summary("run-vazio", tmp_path)
    assert s["cost"]["brl"] is None
    assert "basis" in s["cost"]
    assert s["cost"]["llm_calls"] == 0
    assert s["cost"]["usd"] == 0.0
    assert s["cost"]["tokens_in"] == 0
    assert s["cost"]["tokens_out"] == 0


def test_run_summary_cost_agrega_tokens_e_custo_real(tmp_path):
    _make_run(tmp_path, "run-x", provider="openrouter",
             model="deepseek/deepseek-v4.1-flash-1017", cost_usd=0.0012,
             tokens_in=120, tokens_out=40, usage_source="provider")
    s = run_summary("run-x", tmp_path)
    c = s["cost"]
    assert c["llm_calls"] == 1
    assert c["usd"] == 0.0012
    assert c["tokens_in"] == 120
    assert c["tokens_out"] == 40
    assert c["usage_source"] == "provider"
    assert c["provider"] == "openrouter"
    assert c["model"] == "deepseek/deepseek-v4.1-flash-1017"
    assert c["brl"] is None  # nunca inventamos BRL


def test_run_summary_cost_provider_modelo_cai_no_state_sem_llm_call(tmp_path):
    # Sem eventos llm_call, mas o run.state ja tem provider/model definidos
    # (ex.: run que ainda nao chamou o LLM nenhuma vez) - nao deve quebrar.
    d = tmp_path / "run-sem-chamada"
    d.mkdir()
    st = RunState(run_id="run-sem-chamada", created="2026-11-26T00:00:00",
                 targets=["https://x.local"], scope=["x.local"],
                 provider="ollama", model="llama3", mode="auto",
                 phase_status={})
    st.save(d / "state.json")
    (d / "audit.jsonl").write_text("", encoding="utf-8")
    s = run_summary("run-sem-chamada", tmp_path)
    assert s["cost"]["llm_calls"] == 0
    assert s["cost"]["provider"] == "ollama"
    assert s["cost"]["model"] == "llama3"


def test_run_summary_cost_dominante_entre_multiplas_chamadas(tmp_path):
    d = tmp_path / "run-multi"
    d.mkdir()
    st = RunState(run_id="run-multi", created="2026-11-26T00:00:00",
                 targets=["https://x.local"], scope=["x.local"],
                 provider="openrouter", model="deepseek", mode="auto",
                 phase_status={})
    st.save(d / "state.json")
    events = [
        {"event": "llm_call", "provider": "openrouter", "model": "deepseek",
         "tokens_in": 10, "tokens_out": 5, "cost_usd": 0.0001,
         "usage_source": "provider"},
        {"event": "llm_call", "provider": "openrouter", "model": "deepseek",
         "tokens_in": 20, "tokens_out": 10, "cost_usd": 0.0002,
         "usage_source": "provider"},
        {"event": "llm_call", "provider": "anthropic", "model": "claude",
         "tokens_in": 30, "tokens_out": 15, "cost_usd": 0.01,
         "usage_source": "estimado"},
    ]
    with open(d / "audit.jsonl", "w", encoding="utf-8") as f:
        for e in events:
            f.write(json.dumps(e) + "\n")
    s = run_summary("run-multi", tmp_path)
    c = s["cost"]
    assert c["llm_calls"] == 3
    assert abs(c["usd"] - 0.0103) < 1e-9
    assert c["tokens_in"] == 60
    assert c["tokens_out"] == 30
    # dominante por contagem (2x openrouter/deepseek vs 1x anthropic/claude)
    assert c["provider"] == "openrouter"
    assert c["model"] == "deepseek"
    assert c["usage_source"] == "provider"


def test_run_summary_cost_campos_malformados_nunca_quebram(tmp_path):
    d = tmp_path / "run-malformado"
    d.mkdir()
    st = RunState(run_id="run-malformado", created="2026-11-26T00:00:00",
                 targets=["https://x.local"], scope=["x.local"],
                 provider="", model="", mode="auto", phase_status={})
    st.save(d / "state.json")
    events = [
        {"event": "llm_call", "provider": "x", "model": "y",
         "tokens_in": "abc", "tokens_out": None, "cost_usd": "nao-numero"},
    ]
    with open(d / "audit.jsonl", "w", encoding="utf-8") as f:
        for e in events:
            f.write(json.dumps(e) + "\n")
    s = run_summary("run-malformado", tmp_path)
    c = s["cost"]
    assert c["tokens_in"] == 0
    assert c["tokens_out"] == 0
    assert c["usd"] == 0.0


# --------------------------------------------------------------------- #
# aggregate_runs
# --------------------------------------------------------------------- #

def test_aggregate_runs_vazio(tmp_path):
    agg = aggregate_runs(tmp_path)
    assert agg["total_runs"] == 0
    assert agg["concluidos"] == 0
    assert agg["em_andamento"] == 0
    assert agg["sucesso"] == 0
    assert agg["taxa_sucesso"] is None
    assert agg["cost_per_success"] is None
    assert agg["cost_usd_total"] == 0.0
    assert agg["por_modelo"] == {}
    assert agg["rows"] == []


def test_aggregate_runs_classifica_sucesso_falha_andamento(tmp_path):
    _make_run(tmp_path, "r-sucesso", provider="openrouter", model="deepseek",
             cost_usd=0.001, confirmado=True, done=True)
    _make_run(tmp_path, "r-falha", provider="anthropic", model="claude-sonnet",
             cost_usd=0.05, confirmado=False, done=True)
    _make_run(tmp_path, "r-andamento", provider="openrouter", model="deepseek",
             cost_usd=0.0005, confirmado=False, done=False)

    agg = aggregate_runs(tmp_path)
    assert agg["total_runs"] == 3
    assert agg["concluidos"] == 2
    assert agg["em_andamento"] == 1
    assert agg["sucesso"] == 1
    assert agg["sem_sucesso"] == 1
    assert agg["taxa_sucesso"] == 0.5
    assert abs(agg["cost_usd_sucesso"] - 0.001) < 1e-9
    assert abs(agg["cost_usd_falha"] - 0.05) < 1e-9
    assert abs(agg["cost_usd_andamento"] - 0.0005) < 1e-9
    assert agg["cost_per_success"] == 0.001
    assert abs(agg["cost_usd_total"] - 0.0515) < 1e-9


def test_aggregate_runs_em_andamento_com_achado_confirmado_nao_conta_sucesso(tmp_path):
    # Um achado ja confirmado, mas o run AINDA nao terminou - nao deve
    # entrar como "sucesso" (veredito prematuro), so quando concluido.
    _make_run(tmp_path, "r-parcial", provider="openrouter", model="deepseek",
             cost_usd=0.002, confirmado=True, done=False)
    agg = aggregate_runs(tmp_path)
    assert agg["sucesso"] == 0
    assert agg["concluidos"] == 0
    assert agg["em_andamento"] == 1
    assert abs(agg["cost_usd_andamento"] - 0.002) < 1e-9


def test_aggregate_runs_agrupa_por_provider_modelo(tmp_path):
    _make_run(tmp_path, "r1", provider="openrouter", model="deepseek",
             cost_usd=0.001, confirmado=True, done=True)
    _make_run(tmp_path, "r2", provider="openrouter", model="deepseek",
             cost_usd=0.002, confirmado=False, done=True)
    _make_run(tmp_path, "r3", provider="anthropic", model="claude-sonnet",
             cost_usd=0.1, confirmado=True, done=True)

    agg = aggregate_runs(tmp_path)
    chave_or = "openrouter/deepseek"
    chave_an = "anthropic/claude-sonnet"
    assert agg["por_modelo"][chave_or]["runs"] == 2
    assert agg["por_modelo"][chave_or]["sucesso"] == 1
    assert abs(agg["por_modelo"][chave_or]["cost_usd"] - 0.003) < 1e-9
    assert agg["por_modelo"][chave_an]["runs"] == 1
    assert agg["por_modelo"][chave_an]["sucesso"] == 1


def test_aggregate_runs_sem_provider_cai_em_desconhecido(tmp_path):
    _make_run(tmp_path, "r-sem-provider", done=True, confirmado=False)
    agg = aggregate_runs(tmp_path)
    assert "(desconhecido)/(desconhecido)" in agg["por_modelo"]


def test_aggregate_runs_rows_tem_campos_esperados(tmp_path):
    _make_run(tmp_path, "r1", provider="openrouter", model="deepseek",
             cost_usd=0.001, confirmado=True, done=True, engagement="VENDITOR")
    agg = aggregate_runs(tmp_path)
    row = agg["rows"][0]
    assert row["run_id"] == "r1"
    assert row["engagement"] == "VENDITOR"
    assert row["done"] is True
    assert row["sucesso"] is True
    assert row["confirmados"] == 1
    assert row["provider"] == "openrouter"
    assert row["model"] == "deepseek"


# --------------------------------------------------------------------- #
# render_dashboard
# --------------------------------------------------------------------- #

def test_render_dashboard_sem_runs_nao_quebra(tmp_path):
    html = render_dashboard(tmp_path)
    assert "Dashboard" in html
    assert "sem runs ainda" in html
    assert "nenhum run encontrado" in html


def test_render_dashboard_mostra_runs_e_custo(tmp_path):
    _make_run(tmp_path, "r-sucesso", provider="openrouter", model="deepseek",
             cost_usd=0.0015, confirmado=True, done=True)
    html = render_dashboard(tmp_path)
    assert "r-sucesso" in html
    assert "openrouter/deepseek" in html
    assert "sucesso" in html
    assert "US$" in html


# --------------------------------------------------------------------- #
# Rota HTTP /dashboard (sem exigir --launch-ui/token - C8)
# --------------------------------------------------------------------- #

def test_dashboard_route_200_sem_launch_enabled_sem_token(tmp_path):
    # C8: mesma classe de / /inbox /history - nao exige opt-in nem token.
    srv, host = build_server(runs_dir=tmp_path, host="127.0.0.1", port=0)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        status, body = _get(f"http://127.0.0.1:{port}/dashboard")
        assert status == 200
        assert "Dashboard" in body
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=2)


def test_dashboard_route_mostra_runs_reais(tmp_path):
    _make_run(tmp_path, "run-web", provider="openrouter", model="deepseek",
             cost_usd=0.003, confirmado=True, done=True)
    srv, host = build_server(runs_dir=tmp_path, host="127.0.0.1", port=0)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        status, body = _get(f"http://127.0.0.1:{port}/dashboard")
        assert status == 200
        assert "run-web" in body
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=2)


def test_sidebar_nav_tem_link_para_dashboard(tmp_path):
    html = render_dashboard(tmp_path)
    assert "<a href='/dashboard'>Dashboard</a>" in html
