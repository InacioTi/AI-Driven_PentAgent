"""Testes da Fase 57 - pagina `/trafego` (log de trafego/requisicoes
cross-run), ultima das quatro paginas inspiradas no ARTEX pedidas pelo
operador.

Cobre:
  * `collect_traffic` - junta `command_generated`+`guard`+`executed` do
    MESMO `step`, filtrando pra `HTTP_TRAFFIC_TOOLS` - so agregacao de
    leitura, nenhum evento novo e gravado;
  * `render_traffic` - renderizacao da tabela + filtro por ferramenta;
  * rota HTTP `/trafego` - 200 sem exigir `--launch-ui` (mesma classe de
    seguranca de `/ativos`/`/llm`, C13);
  * link "Trafego" na sidebar de qualquer pagina.
"""
import json
import threading
import urllib.error
import urllib.request
from pathlib import Path

from pentagent.memory import RunState
from pentagent.reporting import traffic as _traffic
from pentagent.reporting import viewer
from pentagent.reporting.viewer import render_dashboard, render_traffic


def _get(url: str):
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def _make_run(runs_dir: Path, run_id: str, events) -> Path:
    d = runs_dir / run_id
    d.mkdir(parents=True, exist_ok=True)
    st = RunState(run_id=run_id, created="2026-11-26T00:00:00",
                 targets=["https://x.local"], scope=["x.local"], mode="auto",
                 provider="", model="")
    st.save(d / "state.json")
    with (d / "audit.jsonl").open("w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev) + "\n")
    return d


def _cge(step, tool, command="cmd", ts="2026-11-26T00:00:01", objective="obj"):
    return {"ts": ts, "event": "command_generated", "step": step,
            "tool": tool, "command": command, "objective": objective}


def _guard(step, approved=True, verdict="ok", ts="2026-11-26T00:00:02"):
    return {"ts": ts, "event": "guard", "step": step, "verdict": verdict,
            "approved": approved}


def _exec(step, exit_code=0, duration_s=0.5, output_chars=100,
          phase="recon", ts="2026-11-26T00:00:03"):
    return {"ts": ts, "event": "executed", "step": step,
            "exit_code": exit_code, "duration_s": duration_s,
            "output_chars": output_chars, "phase": phase}


# --------------------------------------------------------------------- #
# collect_traffic
# --------------------------------------------------------------------- #

def test_collect_traffic_junta_eventos_do_mesmo_step(tmp_path):
    _make_run(tmp_path, "run-a", [
        _cge(1, "http_probe"), _guard(1, True), _exec(1, 0, 0.42),
    ])
    items = _traffic.collect_traffic(tmp_path)
    assert len(items) == 1
    it = items[0]
    assert it.run_id == "run-a"
    assert it.tool == "http_probe"
    assert it.approved is True
    assert it.exit_code == 0
    assert it.duration_s == 0.42


def test_collect_traffic_ignora_ferramenta_fora_de_http_traffic_tools(tmp_path):
    _make_run(tmp_path, "run-a", [
        _cge(1, "http_probe"), _guard(1, True), _exec(1),
        _cge(2, "bin_hash"), _guard(2, True), _exec(2),
    ])
    items = _traffic.collect_traffic(tmp_path)
    assert len(items) == 1
    assert items[0].tool == "http_probe"


def test_collect_traffic_bloqueado_pelo_guard_ainda_aparece(tmp_path):
    # Mesmo bloqueado pelo Guard (sem evento `executed`), a tentativa de
    # requisicao ainda e trafego relevante de mostrar.
    _make_run(tmp_path, "run-a", [
        _cge(1, "form_probe"), _guard(1, False, verdict="bloqueado: escopo"),
    ])
    items = _traffic.collect_traffic(tmp_path)
    assert len(items) == 1
    assert items[0].approved is False
    assert items[0].exit_code is None


def test_collect_traffic_cross_run(tmp_path):
    _make_run(tmp_path, "run-a", [_cge(1, "http_probe"), _guard(1, True), _exec(1)])
    _make_run(tmp_path, "run-b", [_cge(1, "cors_probe"), _guard(1, True), _exec(1)])
    items = _traffic.collect_traffic(tmp_path)
    assert {i.run_id for i in items} == {"run-a", "run-b"}


def test_collect_traffic_filtro_por_run_id(tmp_path):
    _make_run(tmp_path, "run-a", [_cge(1, "http_probe"), _guard(1, True), _exec(1)])
    _make_run(tmp_path, "run-b", [_cge(1, "cors_probe"), _guard(1, True), _exec(1)])
    items = _traffic.collect_traffic(tmp_path, run_id="run-b")
    assert len(items) == 1
    assert items[0].run_id == "run-b"


def test_collect_traffic_filtro_por_tool(tmp_path):
    _make_run(tmp_path, "run-a", [
        _cge(1, "http_probe"), _guard(1, True), _exec(1),
        _cge(2, "cors_probe"), _guard(2, True), _exec(2),
    ])
    items = _traffic.collect_traffic(tmp_path, tool="cors_probe")
    assert len(items) == 1
    assert items[0].tool == "cors_probe"


def test_collect_traffic_ordenado_mais_recente_primeiro(tmp_path):
    _make_run(tmp_path, "run-a", [
        _cge(1, "http_probe", ts="2026-11-26T00:00:01"), _guard(1, True), _exec(1),
        _cge(2, "cors_probe", ts="2026-11-26T00:05:00"), _guard(2, True), _exec(2),
    ])
    items = _traffic.collect_traffic(tmp_path)
    assert items[0].tool == "cors_probe"
    assert items[1].tool == "http_probe"


def test_collect_traffic_lista_vazia_sem_runs(tmp_path):
    assert _traffic.collect_traffic(tmp_path) == []


def test_collect_traffic_step_sem_command_generated_fica_fora(tmp_path):
    # guard/executed sem o command_generated correspondente nao tem como
    # saber se era trafego HTTP - fica de fora.
    _make_run(tmp_path, "run-a", [_guard(1, True), _exec(1)])
    assert _traffic.collect_traffic(tmp_path) == []


# --------------------------------------------------------------------- #
# render_traffic
# --------------------------------------------------------------------- #

def test_render_traffic_mostra_linha_e_filtro(tmp_path):
    _make_run(tmp_path, "run-a", [
        _cge(1, "http_probe", command="http_probe url=https://x.local/api"),
        _guard(1, True), _exec(1, 0, 0.42, phase="recon"),
    ])
    html = render_traffic(tmp_path)
    assert "http_probe" in html
    assert "run-a" in html
    assert "recon" in html


def test_render_traffic_filtro_tool_reduz_tabela(tmp_path):
    _make_run(tmp_path, "run-a", [
        _cge(1, "http_probe"), _guard(1, True), _exec(1),
        _cge(2, "cors_probe"), _guard(2, True), _exec(2),
    ])
    html_filtrado = render_traffic(tmp_path, tool="cors_probe")
    assert "2 de 2 requisicao" not in html_filtrado
    assert "1 de 2 requisicao" in html_filtrado


def test_render_traffic_sem_trafego_nao_quebra(tmp_path):
    html = render_traffic(tmp_path)
    assert "nenhuma requisicao" in html.lower()


def test_render_traffic_bloqueado_mostra_veredito(tmp_path):
    _make_run(tmp_path, "run-a", [
        _cge(1, "form_probe"), _guard(1, False, verdict="bloqueado: escopo"),
    ])
    html = render_traffic(tmp_path)
    assert "bloqueado" in html


# --------------------------------------------------------------------- #
# Rota HTTP
# --------------------------------------------------------------------- #

def test_rota_trafego_200_sem_launch_ui(tmp_path):
    srv, host = viewer.build_server(runs_dir=tmp_path, host="127.0.0.1", port=0)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        code, body = _get(f"http://127.0.0.1:{port}/trafego")
        assert code == 200
        assert "Trafego" in body
    finally:
        srv.shutdown()
        srv.server_close()


def test_rota_trafego_filtro_tool_via_querystring(tmp_path):
    _make_run(tmp_path, "run-a", [
        _cge(1, "http_probe"), _guard(1, True), _exec(1),
        _cge(2, "cors_probe"), _guard(2, True), _exec(2),
    ])
    srv, host = viewer.build_server(runs_dir=tmp_path, host="127.0.0.1", port=0)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        code, body = _get(f"http://127.0.0.1:{port}/trafego?tool=cors_probe")
        assert code == 200
        assert "1 de 2 requisicao" in body
    finally:
        srv.shutdown()
        srv.server_close()


# --------------------------------------------------------------------- #
# sidebar
# --------------------------------------------------------------------- #

def test_sidebar_tem_link_trafego_em_qualquer_pagina(tmp_path):
    html = render_dashboard(tmp_path)
    assert "<a href='/trafego'>Trafego</a>" in html


def test_sidebar_tem_link_trafego_na_propria_pagina(tmp_path):
    html = render_traffic(tmp_path)
    assert "<a href='/trafego'>Trafego</a>" in html
