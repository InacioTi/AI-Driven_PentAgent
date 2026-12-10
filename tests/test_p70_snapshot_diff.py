"""
Fase 70 - snapshot versionado + diff de TargetGraph entre execucoes.

Modo continuo/CTEM, fase 1 (decisao do operador: so o mecanismo de diff
agora, sem agendamento real). Cobre os 3 casos que importam - novo/sumiu/
mudou - com grafos construidos via TargetGraph.ingest() realista (mesmo
pipeline usado pelas ferramentas nativas), mais round-trip de
serializacao do snapshot em disco.
"""
from __future__ import annotations

from pentagent.knowledge import TargetGraph
from pentagent.knowledge.snapshot import GraphSnapshot, diff_graphs, diff_snapshots


def _probe(g: TargetGraph, url: str, status: int, method: str = "GET"):
    g.ingest("http_probe", {"urls": [{"url": url, "status": status}]},
            command=f"http_probe {url}")
    # method so e setado por http_request; para simplificar o fixture,
    # ajustamos diretamente apos o ingest (equivalente a um http_request
    # real com outro verbo).
    if method != "GET":
        g.endpoints[url]["method"] = method


def test_endpoint_novo_aparece_em_new():
    old = TargetGraph()
    _probe(old, "http://alvo/a", 200)
    new = TargetGraph()
    _probe(new, "http://alvo/a", 200)
    _probe(new, "http://alvo/b", 200)
    d = diff_graphs(old, new)
    assert d["endpoints"]["new"] == ["http://alvo/b"]
    assert d["endpoints"]["removed"] == []
    assert d["endpoints"]["changed"] == []


def test_endpoint_sumido_aparece_em_removed():
    old = TargetGraph()
    _probe(old, "http://alvo/a", 200)
    _probe(old, "http://alvo/b", 200)
    new = TargetGraph()
    _probe(new, "http://alvo/a", 200)
    d = diff_graphs(old, new)
    assert d["endpoints"]["removed"] == ["http://alvo/b"]
    assert d["endpoints"]["new"] == []


def test_endpoint_muda_de_403_para_200_aparece_em_changed():
    old = TargetGraph()
    _probe(old, "http://alvo/admin", 403)
    new = TargetGraph()
    _probe(new, "http://alvo/admin", 200)
    d = diff_graphs(old, new)
    assert d["endpoints"]["changed"] == [
        {"url": "http://alvo/admin", "old_status": 403, "new_status": 200,
         "old_method": "GET", "new_method": "GET"},
    ]


def test_endpoint_sem_mudanca_nao_aparece_em_nenhuma_lista():
    old = TargetGraph()
    _probe(old, "http://alvo/a", 200)
    new = TargetGraph()
    _probe(new, "http://alvo/a", 200)
    d = diff_graphs(old, new)
    assert d["endpoints"] == {"new": [], "removed": [], "changed": []}


def test_asset_novo_e_sumido_via_nmap():
    old = TargetGraph()
    old.ingest("nmap_scan", {"hosts": [{"address": "10.0.0.5", "ports": []}]})
    new = TargetGraph()
    new.ingest("nmap_scan", {"hosts": [{"address": "10.0.0.6", "ports": []}]})
    d = diff_graphs(old, new)
    assert d["assets"]["new"] == ["10.0.0.6"]
    assert d["assets"]["removed"] == ["10.0.0.5"]


def test_vuln_nova_e_sumida():
    old = TargetGraph()
    old.vulns.append({"id": "V-1", "target": "http://alvo/a", "category": "sqli",
                      "parameter": "id", "title": "SQLi", "technique": ""})
    new = TargetGraph()
    new.vulns.append({"id": "V-2", "target": "http://alvo/b", "category": "xss",
                      "parameter": "q", "title": "XSS", "technique": ""})
    d = diff_graphs(old, new)
    assert len(d["vulns"]["new"]) == 1
    assert d["vulns"]["new"][0]["title"] == "XSS"
    assert len(d["vulns"]["removed"]) == 1
    assert d["vulns"]["removed"][0]["title"] == "SQLi"


def test_vuln_identica_por_titulo_alvo_categoria_nao_aparece_como_mudanca():
    old = TargetGraph()
    old.vulns.append({"id": "V-1", "target": "t", "category": "sqli",
                      "parameter": "id", "title": "SQLi", "technique": ""})
    new = TargetGraph()
    # mesmo id NAO importa pra chave de dedupe - so titulo/alvo/categoria.
    new.vulns.append({"id": "V-99", "target": "t", "category": "sqli",
                      "parameter": "id", "title": "SQLi", "technique": ""})
    d = diff_graphs(old, new)
    assert d["vulns"]["new"] == []
    assert d["vulns"]["removed"] == []


# --------------------------------------------------------------------------- #
def test_snapshot_round_trip_serializacao(tmp_path):
    g = TargetGraph()
    _probe(g, "http://alvo/a", 200)
    g.ingest("nmap_scan", {"hosts": [{"address": "10.0.0.5", "ports": []}]})
    g.vulns.append({"id": "V-1", "target": "t", "category": "sqli",
                    "parameter": "id", "title": "SQLi", "technique": ""})
    snap = GraphSnapshot(target="alvo.local", run_id="run-1", graph=g,
                        created="2026-01-01T00:00:00")
    path = tmp_path / "snap.json"
    snap.save(path)

    loaded = GraphSnapshot.load(path)
    assert loaded.target == "alvo.local"
    assert loaded.run_id == "run-1"
    assert loaded.created == "2026-01-01T00:00:00"
    assert loaded.graph.to_dict() == g.to_dict()


def test_diff_snapshots_carrega_metadados_de_run_id():
    old = GraphSnapshot(target="t", run_id="run-1", graph=TargetGraph(),
                        created="2026-01-01T00:00:00")
    new_graph = TargetGraph()
    _probe(new_graph, "http://alvo/a", 200)
    new = GraphSnapshot(target="t", run_id="run-2", graph=new_graph,
                        created="2026-01-02T00:00:00")
    d = diff_snapshots(old, new)
    assert d["from_run_id"] == "run-1"
    assert d["to_run_id"] == "run-2"
    assert d["endpoints"]["new"] == ["http://alvo/a"]


# --------------------------------------------------------------------------- #
# CLI: pentagent snapshot save/list/diff
def test_cli_snapshot_save_list_diff_ponta_a_ponta(tmp_path, capsys):
    from pentagent.cli import main
    from pentagent.memory import RunState

    runs_dir = tmp_path / "runs"
    snaps_dir = tmp_path / "snapshots"

    def _make_run(run_id, endpoints):
        d = runs_dir / run_id
        d.mkdir(parents=True)
        st = RunState(run_id=run_id, created="2026-01-01T00:00:00",
                     targets=["https://alvo.local"], scope=["alvo.local"],
                     provider="mock", model="mock", mode="auto")
        for url, status in endpoints:
            st.graph.ingest("http_probe", {"urls": [{"url": url, "status": status}]})
        st.save(d / "state.json")

    _make_run("run-1", [("http://alvo.local/a", 200),
                        ("http://alvo.local/admin", 403)])
    _make_run("run-2", [("http://alvo.local/a", 200),
                        ("http://alvo.local/admin", 200),
                        ("http://alvo.local/novo", 200)])

    rc = main(["snapshot", "save", "--run-id", "run-1", "--target", "alvo.local",
              "--runs-dir", str(runs_dir), "--snapshots-dir", str(snaps_dir)])
    assert rc == 0
    rc = main(["snapshot", "save", "--run-id", "run-2", "--target", "alvo.local",
              "--runs-dir", str(runs_dir), "--snapshots-dir", str(snaps_dir)])
    assert rc == 0

    capsys.readouterr()
    rc = main(["snapshot", "list", "--target", "alvo.local",
              "--snapshots-dir", str(snaps_dir)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "run-1" in out and "run-2" in out

    rc = main(["snapshot", "diff", "--target", "alvo.local",
              "--from-run", "run-1", "--to-run", "run-2",
              "--snapshots-dir", str(snaps_dir), "--json"])
    assert rc == 0
    out = capsys.readouterr().out
    import json as _json
    d = _json.loads(out)
    assert d["endpoints"]["new"] == ["http://alvo.local/novo"]
    assert d["endpoints"]["changed"][0]["url"] == "http://alvo.local/admin"
    assert d["endpoints"]["changed"][0]["old_status"] == 403
    assert d["endpoints"]["changed"][0]["new_status"] == 200


def test_cli_snapshot_save_run_inexistente_retorna_erro(tmp_path):
    from pentagent.cli import main
    rc = main(["snapshot", "save", "--run-id", "nao-existe",
              "--target", "t", "--runs-dir", str(tmp_path / "runs"),
              "--snapshots-dir", str(tmp_path / "snapshots")])
    assert rc == 2
