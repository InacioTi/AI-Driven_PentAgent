"""Testes da Fase 56 - pagina `/ativos` (inventario de ativos/escopo
cross-run), inspirada na pagina "Assets" do ARTEX.

Cobre:
  * `collect_assets` - agregacao por HOST (reusando `target_host()` da
    Fase 34/`history.py`), contagem de runs/engajamentos/achados/
    severidade - so contagem, nunca reclassifica nada;
  * `render_assets` - renderizacao da tabela;
  * rota HTTP `/ativos` - 200 sem exigir `--launch-ui` (mesma classe de
    seguranca de `/dashboard`/`/llm`, C12);
  * link "Ativos" na sidebar de qualquer pagina.
"""
import threading
import urllib.error
import urllib.request
from pathlib import Path

from pentagent.memory import Finding, RunState
from pentagent.reporting import assets as _assets
from pentagent.reporting import viewer
from pentagent.reporting.viewer import render_assets, render_dashboard


def _get(url: str):
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def _make_run(runs_dir: Path, run_id: str, targets, findings,
              engagement: str = "", created: str = "2026-11-26T00:00:00") -> Path:
    d = runs_dir / run_id
    d.mkdir(parents=True, exist_ok=True)
    st = RunState(run_id=run_id, created=created, targets=targets,
                 scope=list(targets), mode="auto", provider="", model="")
    st.engagement = engagement
    for fid, sev, status, target in findings:
        st.findings.append(Finding(id=fid, title=f"achado {fid}",
            severity=sev, target=target, phase="test", status=status,
            confidence=0.8, confidence_band="alta",
            evidence_verified=(status == "confirmado")))
    st.save(d / "state.json")
    return d


# --------------------------------------------------------------------- #
# collect_assets
# --------------------------------------------------------------------- #

def test_collect_assets_agrega_por_host(tmp_path):
    _make_run(tmp_path, "run-a", ["https://x.local"],
              [("F-1", "Critical", "confirmado", "https://x.local")],
              engagement="camp-1")
    items = _assets.collect_assets(tmp_path)
    assert len(items) == 1
    assert items[0].host == "x.local"
    assert items[0].runs == ["run-a"]
    assert items[0].engagements == ["camp-1"]
    assert items[0].total_findings == 1
    assert items[0].confirmados == 1
    assert items[0].por_severidade == {"Critical": 1}


def test_collect_assets_junta_mesmo_host_entre_runs_diferentes(tmp_path):
    _make_run(tmp_path, "run-a", ["https://x.local"],
              [("F-1", "High", "confirmado", "https://x.local")])
    _make_run(tmp_path, "run-b", ["http://x.local/outra/rota"],
              [("F-2", "Low", "candidato", "http://x.local/outra/rota")])
    items = _assets.collect_assets(tmp_path)
    assert len(items) == 1
    assert sorted(items[0].runs) == ["run-a", "run-b"]
    assert items[0].total_findings == 2
    assert items[0].confirmados == 1
    assert items[0].por_severidade == {"High": 1, "Low": 1}


def test_collect_assets_inclui_host_so_de_achado_fora_dos_targets(tmp_path):
    # achado num host fora da lista original de alvos (ex: redirecionamento/
    # subdominio descoberto durante o proprio run) ainda conta como ativo.
    _make_run(tmp_path, "run-a", ["https://x.local"],
              [("F-1", "Medium", "candidato", "https://descoberto.x.local")])
    items = _assets.collect_assets(tmp_path)
    hosts = {i.host for i in items}
    assert "x.local" in hosts
    assert "descoberto.x.local" in hosts


def test_collect_assets_ordenado_por_confirmados_depois_total(tmp_path):
    _make_run(tmp_path, "run-a", ["https://a.local"],
              [("F-1", "Low", "candidato", "https://a.local")])
    _make_run(tmp_path, "run-b", ["https://b.local"],
              [("F-2", "High", "confirmado", "https://b.local")])
    items = _assets.collect_assets(tmp_path)
    assert [i.host for i in items] == ["b.local", "a.local"]


def test_collect_assets_lista_vazia_sem_runs(tmp_path):
    assert _assets.collect_assets(tmp_path) == []


def test_asset_item_to_dict():
    item = _assets.AssetItem(host="x.local", runs=["r1"],
                              engagements=["c1"], total_findings=2,
                              confirmados=1, por_severidade={"Low": 2},
                              last_seen="2026-11-26T00:00:00")
    d = item.to_dict()
    assert d["host"] == "x.local"
    assert d["runs"] == ["r1"]
    assert d["por_severidade"] == {"Low": 2}


# --------------------------------------------------------------------- #
# render_assets
# --------------------------------------------------------------------- #

def test_render_assets_mostra_host_e_contagens(tmp_path):
    _make_run(tmp_path, "run-a", ["https://x.local"],
              [("F-1", "Critical", "confirmado", "https://x.local")],
              engagement="camp-1")
    html = render_assets(tmp_path)
    assert "x.local" in html
    assert "camp-1" in html
    assert "Critical" in html


def test_render_assets_sem_ativos_nao_quebra(tmp_path):
    html = render_assets(tmp_path)
    assert "nenhum ativo" in html.lower()


def test_render_assets_link_para_history(tmp_path):
    html = render_assets(tmp_path)
    assert "/history" in html


# --------------------------------------------------------------------- #
# Rota HTTP
# --------------------------------------------------------------------- #

def test_rota_ativos_200_sem_launch_ui(tmp_path):
    srv, host = viewer.build_server(runs_dir=tmp_path, host="127.0.0.1", port=0)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        code, body = _get(f"http://127.0.0.1:{port}/ativos")
        assert code == 200
        assert "Ativos" in body
    finally:
        srv.shutdown()
        srv.server_close()


# --------------------------------------------------------------------- #
# sidebar
# --------------------------------------------------------------------- #

def test_sidebar_tem_link_ativos_em_qualquer_pagina(tmp_path):
    html = render_dashboard(tmp_path)
    assert "<a href='/ativos'>Ativos</a>" in html


def test_sidebar_tem_link_ativos_na_propria_pagina(tmp_path):
    html = render_assets(tmp_path)
    assert "<a href='/ativos'>Ativos</a>" in html
