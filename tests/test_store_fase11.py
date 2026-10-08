"""
Testes da Fase 11 - banco persistente por engajamento ("Findings DB").

Cobre: deduplicacao por chave natural com contador de ocorrencias, credenciais
hasheadas (nunca em texto claro), sincronizacao a partir do RunState, export
JSON e handoff Markdown de continuidade.
"""
from __future__ import annotations

import json

from pentagent.engagements.store import (
    EngagementStore, finding_key, sha256_secret,
)
from pentagent.knowledge import TargetGraph
from pentagent.memory import Finding, RunState


def _state(engagement="acme", findings=None, graph=None, run_id="run-1"):
    st = RunState(run_id=run_id, created="2026-10-07T00:00:00",
                  targets=["app.exemplo.com"], scope=["app.exemplo.com"],
                  provider="mock", model="m", pentest_type="web",
                  engagement=engagement, standard="OWASP WSTG")
    st.findings = list(findings or [])
    if graph is not None:
        st.graph = graph
    return st


def _finding(fid="F-01", title="SQL injection", target="app.exemplo.com"):
    return Finding(id=fid, title=title, severity="High", target=target,
                   phase="test", category="sqli", parameter="id",
                   description="x", evidence="y", remediation="z")


# --------------------------------------------------------------------------- #
def test_finding_key_normaliza_e_dedup():
    a = finding_key("app.exemplo.com", "SQL Injection", "sqli", "id")
    b = finding_key("app.exemplo.com", "sql injection", "SQLI", "id")
    assert a == b
    assert a != finding_key("outro.exemplo.com", "SQL Injection", "sqli", "id")
    assert a != finding_key("app.exemplo.com", "SQL Injection", "sqli", "page")


def test_sha256_secret_nunca_texto_claro():
    h = sha256_secret("S3nh4!")
    assert len(h) == 64
    assert "S3nh4" not in h
    assert h == sha256_secret("S3nh4!")


def test_upsert_get_list_engajamento(tmp_path):
    db = tmp_path / "e.db"
    with EngagementStore(db) as store:
        store.upsert_engagement("acme", pentest_type="web",
                                standard="OWASP WSTG",
                                scope=["app.exemplo.com"],
                                scope_deny=["10.0.0.5"])
        eng = store.get_engagement("acme")
        assert eng["pentest_type"] == "web"
        assert eng["scope"] == ["app.exemplo.com"]
        assert eng["scope_deny"] == ["10.0.0.5"]
        assert [e["name"] for e in store.list_engagements()] == ["acme"]
        # update nao apaga campos existentes quando vazio
        store.upsert_engagement("acme", notes="segunda sessao")
        assert store.get_engagement("acme")["pentest_type"] == "web"
        assert store.get_engagement("acme")["notes"] == "segunda sessao"


def test_sync_state_dedup_e_ocorrencias(tmp_path):
    db = tmp_path / "e.db"
    with EngagementStore(db) as store:
        c1 = store.sync_state(_state(findings=[_finding()]))
        assert c1["findings_new"] == 1 and c1["findings_seen"] == 0
        st = store.stats("acme")
        assert st["findings"] == 1 and st["occurrences"] == 1
        # mesmo achado em outro run -> recorrente, occurrences++
        c2 = store.sync_state(_state(findings=[_finding(fid="F-07")],
                                     run_id="run-2"))
        assert c2["findings_new"] == 0 and c2["findings_seen"] == 1
        st = store.stats("acme")
        assert st["findings"] == 1 and st["occurrences"] == 2
        assert st["runs"] == 2


def test_sync_graph_hosts_servicos_creds_hash(tmp_path):
    db = tmp_path / "e.db"
    g = TargetGraph()
    g.assets["app.exemplo.com"] = {
        "host": "app.exemplo.com",
        "ports": [{"port": 443, "proto": "tcp", "state": "open",
                   "service": "https"}],
        "sources": ["nmap_scan"],
    }
    g.credentials.append({"username": "admin", "secret": "P@ssw0rd",
                          "target": "app.exemplo.com", "source": "auth_login"})
    with EngagementStore(db) as store:
        counts = store.sync_state(_state(graph=g))
        assert counts["hosts"] == 1 and counts["services"] == 1
        assert counts["credentials"] == 1
        creds = store.credentials("acme")
        assert len(creds) == 1
        assert creds[0]["username"] == "admin"
        # nunca guardamos o texto claro, apenas o hash
        assert "P@ssw0rd" not in json.dumps(creds)
        assert creds[0]["secret_hash"] == sha256_secret("P@ssw0rd")


def test_export_json_e_handoff(tmp_path):
    db = tmp_path / "e.db"
    with EngagementStore(db) as store:
        store.sync_state(_state(findings=[_finding()]))
        out = store.export("acme", tmp_path / "acme.json")
        data = json.loads(out.read_text(encoding="utf-8"))
        assert data["engagement"]["name"] == "acme"
        assert data["stats"]["findings"] == 1
        assert data["findings"][0]["technique_id"]  # MITRE mapeado

        md = store.write_handoff("acme", tmp_path / "handoff.md")
        text = md.read_text(encoding="utf-8")
        assert "Handoff de Engajamento: acme" in text
        assert "Achados unicos" in text
