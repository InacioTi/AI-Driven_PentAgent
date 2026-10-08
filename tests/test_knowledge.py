"""
Testes da memoria ESTRUTURADA - grafo do alvo (Fase 4).

Cobrem:
  - ingestao de saidas estruturadas (nmap/http_probe/dir_fuzz) no grafo;
  - aliases de nome nativo (dirfuzz -> dir_fuzz) alimentando o parser;
  - deduplicacao de nos (assets/portas/endpoints);
  - credenciais e sessoes persistidas e reutilizaveis (session_headers);
  - round-trip de serializacao e retrocompatibilidade (state.json sem graph);
  - projecao do estado incluindo o resumo do grafo (relevance-aware);
  - dedup de achados por (categoria, alvo, parametro);
  - integracao E2E: execucao tipada alimenta o grafo e audita graph_update.
"""
from __future__ import annotations

import importlib.util
import json
import threading
from pathlib import Path

import pytest

from pentagent.knowledge import TargetGraph
from pentagent.llm import MockClient
from pentagent.memory import Finding, RunState
from pentagent.orchestrator import Orchestrator, RunConfig
from pentagent.safety.audit import AuditLog
from pentagent.tools.spec import parse_output

PROJECT_ROOT = Path(__file__).resolve().parent.parent

NMAP_XML = (
    'nmap output...\n<nmaprun scanner="nmap">'
    '<host><address addr="10.0.0.5" addrtype="ipv4"/>'
    '<ports>'
    '<port protocol="tcp" portid="80"><state state="open"/>'
    '<service name="http" product="nginx" version="1.18"/></port>'
    '<port protocol="tcp" portid="22"><state state="open"/>'
    '<service name="ssh" product="OpenSSH" version="8.9"/></port>'
    '</ports></host></nmaprun>\n'
)


# --------------------------------------------------------------------------- #
# Ingestao de saidas parseadas
def test_ingest_nmap_cria_asset_com_portas():
    g = TargetGraph()
    parsed = parse_output("nmap_scan", NMAP_XML)
    added = g.ingest("nmap_scan", parsed, "nmap -Pn -sT -p 1-1000 10.0.0.5")
    assert added["assets"] == 1
    assert "10.0.0.5" in g.assets
    ports = g.assets["10.0.0.5"]["ports"]
    assert {p["port"] for p in ports} == {80, 22}
    assert g.assets["10.0.0.5"]["ports"][0]["service"] == "http"
    assert any(e["kind"] == "port" for e in g.edges)


def test_ingest_nmap_deduplica_asset_e_portas():
    g = TargetGraph()
    parsed = parse_output("nmap_scan", NMAP_XML)
    g.ingest("nmap_scan", parsed)
    added2 = g.ingest("nmap_scan", parsed)
    assert added2["assets"] == 0
    assert len(g.assets["10.0.0.5"]["ports"]) == 2  # sem duplicar portas


def test_ingest_http_probe_cria_endpoints():
    g = TargetGraph()
    txt = ("http://alvo/ -> HTTP 200 | server=nginx | len=42 | title='Home'\n"
           "http://alvo/admin -> HTTP 403 | server=nginx | len=0 | title=''")
    parsed = parse_output("http_probe", txt)
    added = g.ingest("http_probe", parsed, "http_probe http://alvo/ http://alvo/admin")
    assert added["endpoints"] == 2
    assert g.endpoints["http://alvo/admin"]["status"] == 403


def test_ingest_dir_fuzz_por_alias_nativo():
    # o comando nativo e "dirfuzz"; o alias deve resolver para o mesmo spec
    g = TargetGraph()
    txt = "http://alvo/robots.txt [200]\nhttp://alvo/backup.zip [200]\n"
    parsed = parse_output("dirfuzz", txt)
    assert parsed.get("found")
    added = g.ingest("dirfuzz", parsed, "dirfuzz http://alvo")
    assert added["endpoints"] == 2


def test_ingest_http_request_usa_url_do_comando():
    g = TargetGraph()
    parsed = parse_output("http_request", "HTTP 200 OK\n...")
    added = g.ingest("http_request", parsed,
                     "http_request get http://alvo/debug")
    assert added["endpoints"] == 1
    assert "http://alvo/debug" in g.endpoints
    assert g.endpoints["http://alvo/debug"]["method"] == "GET"
    assert g.endpoints["http://alvo/debug"]["status"] == 200


# --------------------------------------------------------------------------- #
# Credenciais / sessoes
def test_credenciais_e_sessoes_reutilizaveis():
    g = TargetGraph()
    g.add_credential("admin", "s3cr3t", target="http://alvo", source="auth_login")
    g.add_credential("admin", "s3cr3t", target="http://alvo")  # duplicada
    assert len(g.credentials) == 1
    g.add_session("http://alvo", cookies={"sid": "abc"},
                  headers={"X-CSRF": "tok"})
    hdrs = g.session_headers("http://alvo")
    assert hdrs["Cookie"] == "sid=abc"
    assert hdrs["X-CSRF"] == "tok"
    assert g.session_headers("http://outro") == {}


# --------------------------------------------------------------------------- #
# Serializacao / retrocompatibilidade
def test_graph_roundtrip_serde():
    g = TargetGraph()
    g.ingest("nmap_scan", parse_output("nmap_scan", NMAP_XML))
    g.add_credential("u", "p", target="10.0.0.5")
    g.sync_vuln("F-01", "10.0.0.5", "Debug exposto", "exposure", "version")
    d = g.to_dict()
    g2 = TargetGraph.from_dict(json.loads(json.dumps(d)))
    assert g2.assets == g.assets
    assert g2.endpoints == g.endpoints
    assert g2.credentials == g.credentials
    assert g2.vulns == g.vulns


def test_runstate_serde_inclui_graph():
    st = RunState(run_id="r1", created="t", targets=["http://alvo"],
                  scope=["http://alvo"], provider="mock", model="mock")
    st.graph.ingest("http_probe", parse_output(
        "http_probe", "http://alvo/ -> HTTP 200 | server=x | len=1 | title=''"))
    d = st.to_dict()
    assert "graph" in d and d["graph"]["endpoints"]
    st2 = RunState.from_dict(d)
    assert "http://alvo/" in st2.graph.endpoints


def test_runstate_retrocompat_sem_graph():
    # estado antigo (sem a chave "graph") deve carregar com grafo vazio
    st = RunState(run_id="r1", created="t", targets=["http://alvo"],
                  scope=["http://alvo"], provider="mock", model="mock")
    d = st.to_dict()
    d.pop("graph")
    st2 = RunState.from_dict(d)
    assert isinstance(st2.graph, TargetGraph)
    assert st2.graph.assets == {}


# --------------------------------------------------------------------------- #
# Projecao relevance-aware
def test_project_inclui_resumo_do_grafo():
    st = RunState(run_id="r1", created="t", targets=["http://alvo"],
                  scope=["http://alvo"], provider="mock", model="mock")
    st.graph.ingest("http_probe", parse_output(
        "http_probe", "http://alvo/ -> HTTP 200 | server=x | len=1 | title=''"))
    proj = st.project(phase="recon")
    assert "ENDPOINTS" in proj and "http://alvo/" in proj


def test_project_fase_verify_foca_em_vulns():
    st = RunState(run_id="r1", created="t", targets=["http://alvo"],
                  scope=["http://alvo"], provider="mock", model="mock")
    st.graph.sync_vuln("F-01", "http://alvo", "IDOR", "access_control", "id")
    proj = st.project(phase="verify")
    assert "VULNS NO GRAFO" in proj
    assert "ATIVOS" not in proj  # nao relevante na fase verify


# --------------------------------------------------------------------------- #
# Deduplicacao de achados por (categoria, alvo, parametro)
def _finding(**kw):
    base = dict(id="", title="t", severity="High", target="http://alvo",
                phase="test")
    base.update(kw)
    return Finding(**base)


def test_merge_findings_dedup_por_categoria_parametro():
    st = RunState(run_id="r1", created="t", targets=["http://alvo"],
                  scope=["http://alvo"], provider="mock", model="mock")
    n = st.merge_findings([
        _finding(title="SQLi no param id", category="sqli", parameter="id"),
        _finding(title="Outro titulo qualquer", category="sqli", parameter="id"),
    ])
    assert n == 1  # mesma (categoria, alvo, parametro) -> deduplicado
    n2 = st.merge_findings([
        _finding(title="SQLi no param id", category="sqli", parameter="name"),
    ])
    assert n2 == 1  # parametro diferente -> novo achado


def test_merge_findings_legado_por_titulo():
    st = RunState(run_id="r1", created="t", targets=["http://alvo"],
                  scope=["http://alvo"], provider="mock", model="mock")
    assert st.merge_findings([_finding(title="XSS refletido")]) == 1
    assert st.merge_findings([_finding(title="xss refletido!")]) == 0


# --------------------------------------------------------------------------- #
# Integracao E2E
@pytest.fixture()
def lab_url(tmp_path):
    spec = importlib.util.spec_from_file_location(
        "labapp_k", PROJECT_ROOT / "lab" / "app.py")
    assert spec and spec.loader
    labapp = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(labapp)
    labapp.seed_files()
    labapp.init_db()
    srv = labapp.ThreadingHTTPServer(("127.0.0.1", 0), labapp.LabHandler)
    srv.daemon_threads = True
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever,
                          kwargs={"poll_interval": 0.05}, daemon=True)
    th.start()
    yield f"http://127.0.0.1:{port}"
    srv.shutdown()
    srv.server_close()


def test_e2e_execucao_tipada_alimenta_grafo(lab_url, tmp_path):
    base = lab_url
    playbook = [
        {"role": "supervisor", "response": json.dumps(
            {"action": "task", "phase": "recon", "objective": "probe"})},
        {"role": "executor", "response": json.dumps(
            {"tool": "http_request", "params": {"url": f"{base}/debug"},
             "rationale": "endpoint de debug"})},
        {"role": "supervisor", "response": '{"action":"done"}'},
        {"role": "synth", "response": "[]"},
    ]
    cfg = RunConfig(targets=[base], scope_entries=[base], provider="mock",
                    model="mock", mode="auto", max_steps=6, runs_dir=tmp_path,
                    run_id="e2e-knowledge")
    orch = Orchestrator(cfg, llm=MockClient(playbook=playbook))
    state = orch.run()
    # o grafo registrou o endpoint sondado
    assert f"{base}/debug" in state.graph.endpoints
    # e o evento de auditoria graph_update foi emitido
    events = AuditLog(orch.run_dir).read_all()
    assert any(e.get("event") == "graph_update" for e in events)
