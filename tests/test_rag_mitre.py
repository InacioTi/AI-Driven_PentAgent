"""
Testes da Fase 5 - RAG de exploracao (offline) + mapeamento MITRE ATT&CK.

Criterios de aceite cobertos (docs/ROADMAP.md, Fase 5):
  - ``search_exploit`` retorna k resultados, sempre com a fonte citada;
  - o indice funciona OFFLINE por padrao (corpus embutido) e aceita corpus
    extra via ``PENTAGENT_RAG_PATH``;
  - ``map_finding`` classifica categorias conhecidas em tecnicas ATT&CK;
  - ``coverage``/``table_rows`` produzem a visao de kill-chain do relatorio;
  - a ferramenta tipada (build + parse) e o dispatch nativo funcionam;
  - E2E: o agente executa ``search_exploit`` (SAFE) e o relatorio sai com a
    secao "Mapeamento MITRE ATT&CK".
"""
from __future__ import annotations

import importlib.util
import json
import threading
from pathlib import Path

import pytest

from pentagent.knowledge import mitre, rag
from pentagent.knowledge.rag import parse_results, search_exploit_cli
from pentagent.llm import MockClient
from pentagent.memory import Finding
from pentagent.orchestrator import Orchestrator, RunConfig
from pentagent.reporting.report import generate_report
from pentagent.safety.audit import AuditLog
from pentagent.tools import spec as tspec
from pentagent.tools.base import run_native

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def mk_finding(title="Achado", category="", parameter="", **kw) -> Finding:
    return Finding(
        id=kw.pop("id", "F-01"),
        title=title,
        severity=kw.pop("severity", "High"),
        target=kw.pop("target", "http://127.0.0.1/"),
        phase=kw.pop("phase", "test"),
        description=kw.pop("description", ""),
        evidence=kw.pop("evidence", ""),
        remediation="",
        status=kw.pop("status", "candidato"),
        category=category,
        parameter=parameter,
    )


# --------------------------------------------------------------------------- #
# 1. Retrieval offline (BM25)
def test_corpus_embutido_carrega_e_deduplica():
    docs = rag.load_docs()
    assert len(docs) >= 15, "corpus embutido deveria ter >= 15 documentos"
    ids = [d.id for d in docs]
    assert len(ids) == len(set(ids)), "ids do corpus devem ser unicos"
    # todo documento precisa ser citavel e ter tecnica MITRE (crit. de aceite)
    for d in docs:
        assert d.source, f"documento {d.id} sem fonte (source)"
        assert d.technique.get("id"), f"documento {d.id} sem tecnica ATT&CK"


def test_search_retorna_k_com_fonte_citada():
    res = rag.search("sql injection login", k=3)
    assert 1 <= len(res) <= 3
    assert all(r["source"] for r in res), "todo resultado deve citar a fonte"
    assert all("score" in r and r["score"] > 0 for r in res)
    # o topo deve ser o documento de SQLi (que e mais especifico que os demais)
    assert res[0]["id"] == "EXP-SQLI"
    assert res[0]["technique"]["id"] == "T1190"


def test_search_deterministico():
    a = [(r["id"], r["score"]) for r in rag.search("path traversal arquivo", k=4)]
    b = [(r["id"], r["score"]) for r in rag.search("path traversal arquivo", k=4)]
    assert a == b


def test_search_limita_k():
    res = rag.search("web application", k=2)
    assert len(res) <= 2


def test_cite_inclui_fonte_e_mitre():
    txt = rag.cite(rag.search("sql injection", k=2))
    assert "fonte:" in txt and "MITRE:" in txt



def test_corpus_tem_pelo_menos_41_documentos_fase20():
    """Fase 20: corpus de exploracao foi ampliado (17 -> 41+ docs)."""
    docs = rag.load_docs()
    assert len(docs) >= 41


@pytest.mark.parametrize("query,expected_id", [
    ("csrf token anti forgery", "EXP-CSRF"),
    ("escalonamento de privilegio vertical horizontal", "EXP-PRIV-ESC-WEB"),
    ("ausencia de expiracao de sessao apos logout", "EXP-SESSION-TIMEOUT"),
    ("html injection sem execucao de script", "EXP-HTML-INJECTION"),
    ("http parameter pollution parametro duplicado", "EXP-HTTP-PARAM-POLLUTION"),
    ("injecao de comando de sistema operacional shell", "EXP-OS-COMMAND-INJECTION"),
    ("server side template injection jinja2 twig", "EXP-SSTI"),
    ("xml external entity xxe billion laughs", "EXP-XXE"),
    ("deserializacao insegura gadgets rce", "EXP-INSECURE-DESERIALIZATION"),
    ("jwt alg none chave fraca kid injection", "EXP-JWT-WEAKNESS"),
    ("mass assignment bopla propriedade nao autorizada", "EXP-MASS-ASSIGNMENT"),
    ("rate limiting ausente brute force otp", "EXP-RATE-LIMIT-ABUSE"),
    ("graphql introspeccao schema exposto", "EXP-GRAPHQL-INTROSPECTION"),
    ("upload de arquivo webshell irrestrito", "EXP-UNRESTRICTED-UPLOAD"),
    ("clickjacking iframe x-frame-options", "EXP-CLICKJACKING"),
    ("injecao ldap filtro diretorio", "EXP-LDAP-INJECTION"),
    ("injecao nosql mongodb where", "EXP-NOSQL-INJECTION"),
    ("subdomain takeover cname desprovisionado", "EXP-SUBDOMAIN-TAKEOVER"),
    ("transferencia de zona dns axfr", "EXP-DNS-ZONE-TRANSFER"),
    ("snmp community string padrao public private", "EXP-SNMP-DEFAULT-COMMUNITY"),
    ("ssh cifras legadas algoritmos fracos", "EXP-SSH-WEAK-CONFIG"),
    ("ssrf metadados de instancia cloud imds credenciais", "EXP-CLOUD-IMDS-SSRF"),
    ("pivot a partir de storage cloud publico bucket", "EXP-CLOUD-STORAGE-PIVOT"),
    ("recon osint multi-fonte bbot subdominio esquecido", "EXP-OSINT-MULTISOURCE-RECON"),
])
def test_search_encontra_novas_entradas_fase20(query, expected_id):
    res = rag.search(query, k=5)
    assert any(r["id"] == expected_id for r in res), (
        f"esperava {expected_id} no top-5 para '{query}', veio "
        f"{[r['id'] for r in res]}"
    )


def test_novas_entradas_tem_fonte_e_tecnica_mitre_fase20():
    novos_ids = {
        "EXP-CSRF", "EXP-PRIV-ESC-WEB", "EXP-SESSION-TIMEOUT",
        "EXP-HTML-INJECTION", "EXP-HTTP-PARAM-POLLUTION",
        "EXP-OS-COMMAND-INJECTION", "EXP-SSTI", "EXP-XXE",
        "EXP-INSECURE-DESERIALIZATION", "EXP-JWT-WEAKNESS",
        "EXP-MASS-ASSIGNMENT", "EXP-RATE-LIMIT-ABUSE",
        "EXP-GRAPHQL-INTROSPECTION", "EXP-UNRESTRICTED-UPLOAD",
        "EXP-CLICKJACKING", "EXP-LDAP-INJECTION", "EXP-NOSQL-INJECTION",
        "EXP-SUBDOMAIN-TAKEOVER", "EXP-DNS-ZONE-TRANSFER",
        "EXP-SNMP-DEFAULT-COMMUNITY", "EXP-SSH-WEAK-CONFIG",
        "EXP-CLOUD-IMDS-SSRF", "EXP-CLOUD-STORAGE-PIVOT",
        "EXP-OSINT-MULTISOURCE-RECON",
    }
    docs = {d.id: d for d in rag.load_docs()}
    assert novos_ids <= set(docs.keys())
    for doc_id in novos_ids:
        d = docs[doc_id]
        assert d.source, f"{doc_id} sem fonte"
        assert d.technique.get("id"), f"{doc_id} sem tecnica ATT&CK"


def test_cloud_imds_mapeado_para_tecnica_especifica_fase20():
    docs = {d.id: d for d in rag.load_docs()}
    assert docs["EXP-CLOUD-IMDS-SSRF"].technique["id"] == "T1552.005"
    assert docs["EXP-CLOUD-STORAGE-PIVOT"].technique["id"] == "T1619"


def test_rag_path_extra(monkeypatch, tmp_path):
    extra = tmp_path / "extra.jsonl"
    extra.write_text(json.dumps({
        "id": "EXP-EXTRA-TEST", "title": "writeup customizado zztop",
        "text": "payload zztop unico de laboratorio", "source": "custom/lab",
        "tags": ["zztop"], "technique": {"id": "T1190", "name": "x",
                                          "tactic": "Initial Access"},
    }) + "\n", encoding="utf-8")
    monkeypatch.setenv("PENTAGENT_RAG_PATH", str(extra))
    idx = rag.BM25Index(rag.load_docs())
    res = idx.search("zztop", k=3)
    assert any(r["id"] == "EXP-EXTRA-TEST" for r in res)
    assert all(r["id"] != "EXP-EXTRA-TEST" for r in rag.get_index().search("zztop"))
    # a indexacao padrao (cacheada global) nao deve conter o doc extra
    rag.get_index(force=True)


# --------------------------------------------------------------------------- #
# 2. Ferramenta nativa search_exploit
def test_cli_sem_consulta():
    out = search_exploit_cli("")
    assert "[erro]" in out and "uso:" in out


def test_cli_retorna_resultados_e_k():
    out = search_exploit_cli('"sql injection login" --k 3')
    assert "3" in out.split("\n")[0]
    parsed = parse_results(out)
    assert 1 <= parsed["count"] <= 3
    assert "EXP-SQLI" in parsed["results"]


def test_run_native_search_exploit():
    res = run_native("search_exploit", '"cross site scripting" --k 2')
    assert res.exit_code == 0
    assert "resultado" in res.output
    assert "fonte:" in res.output


# --------------------------------------------------------------------------- #
# 3. Ferramenta tipada (build + parse + validate)
def test_tool_spec_build_e_parse():
    cmd = tspec.build_command("search_exploit",
                              {"query": "sql injection", "k": 3})
    assert cmd == 'search_exploit "sql injection" --k 3'
    out = search_exploit_cli('"sql injection" --k 3')
    parsed = tspec.parse_output("search_exploit", out)
    assert parsed["count"] >= 1 and "EXP-SQLI" in parsed["results"]


def test_tool_spec_k_fora_do_limite():
    with pytest.raises(tspec.ToolValidationError):
        tspec.build_command("search_exploit", {"query": "x", "k": 99})


def test_tool_spec_risk_safe():
    assert tspec.TOOL_SPECS["search_exploit"].risk == "safe"


# --------------------------------------------------------------------------- #
# 4. Mapeamento MITRE
@pytest.mark.parametrize("category,expected", [
    ("sqli", "T1190"),
    ("xss", "T1059.007"),
    ("idor", "T1078"),
    ("path traversal", "T1005"),
    ("ssrf", "T1071"),
    ("open redirect", "T1566"),
    ("broken access control", "T1548"),
    ("default credential", "T1078.001"),
    ("credenciais em config", "T1552.001"),
])
def test_map_finding_por_categoria(category, expected):
    m = mitre.map_finding(mk_finding(category=category))
    assert m["technique_id"] == expected
    assert m["confidence"] == "alta"  # casou por categoria estruturada


def test_map_finding_por_titulo_tem_confianca_media():
    m = mitre.map_finding(mk_finding(title="Endpoint de debug exposto",
                                     category=""))
    assert m["technique_id"] == "T1592"
    assert m["confidence"] == "media"


def test_map_finding_fallback():
    m = mitre.map_finding(mk_finding(title="algo totalmente generico xyz"))
    assert m["technique_id"] == mitre._FALLBACK["id"]
    assert m["tactic"] == mitre._FALLBACK["tactic"]
    assert m["confidence"] == "baixa"


def test_technique_string_tem_id_e_nome():
    m = mitre.map_finding(mk_finding(category="sqli"))
    assert m["technique"].startswith("T1190 - ")


def test_coverage_ordena_por_kill_chain():
    fs = [
        mk_finding(id="F-01", title="robots.txt revela caminhos", category="recon"),
        mk_finding(id="F-02", title="SQL injection", category="sqli"),
        mk_finding(id="F-03", title="PATH traversal", category="path traversal"),
    ]
    cov = mitre.coverage(fs)
    assert cov["technique_count"] == 3
    # Reconnaissance (T1594) vem antes de Initial Access (T1190) na kill-chain
    tactics = cov["tactics"]
    assert tactics.index("Reconnaissance") < tactics.index("Initial Access")
    by_id = {e["technique_id"]: e for e in cov["by_technique"]}
    assert by_id["T1190"]["count"] == 1
    assert by_id["T1190"]["ids"] == ["F-02"]


def test_coverage_agrega_mesma_tecnica():
    fs = [mk_finding(id="F-01", category="sqli"),
          mk_finding(id="F-02", title="SQL injection refletida", category="sqli")]
    cov = mitre.coverage(fs)
    assert cov["technique_count"] == 1
    assert cov["by_technique"][0]["count"] == 2
    assert cov["by_technique"][0]["ids"] == ["F-01", "F-02"]


def test_table_rows():
    rows = mitre.table_rows([mk_finding(id="F-07", title="IDOR em /user",
                                        category="idor")])
    assert rows[0]["id"] == "F-07"
    assert rows[0]["technique_id"] == "T1078"
    assert rows[0]["tactic"] == "Defense Evasion"


# --------------------------------------------------------------------------- #
# 5. Relatorio: secao MITRE
def test_report_inclui_secao_mitre(tmp_path):
    from pentagent.memory import RunState
    st = RunState(run_id="r1", created="2026-01-01T00:00:00", targets=["http://x"],
                  scope=["http://x"], provider="mock", model="mock", mode="dry")
    st.findings = [mk_finding(id="F-01", title="SQL injection", category="sqli"),
                   mk_finding(id="F-02", title="robots.txt", category="recon")]
    out = generate_report(st, tmp_path)
    txt = out.read_text(encoding="utf-8")
    assert "## Mapeamento MITRE ATT&CK" in txt
    assert "T1190" in txt and "T1594" in txt
    assert "MITRE ATT&CK:**" in txt  # linha por achado


def test_report_sem_achados(tmp_path):
    from pentagent.memory import RunState
    st = RunState(run_id="r2", created="2026-01-01T00:00:00", targets=["http://x"],
                  scope=["http://x"], provider="mock", model="mock", mode="dry")
    out = generate_report(st, tmp_path)
    txt = out.read_text(encoding="utf-8")
    assert "## Mapeamento MITRE ATT&CK" in txt
    assert "_Nenhum achado para mapear._" in txt


# --------------------------------------------------------------------------- #
# 6. E2E: agente chama search_exploit e o relatorio sai com MITRE
@pytest.fixture()
def lab_url(tmp_path):
    spec_ = importlib.util.spec_from_file_location(
        "labapp_rag", PROJECT_ROOT / "lab" / "app.py")
    assert spec_ and spec_.loader
    labapp = importlib.util.module_from_spec(spec_)
    spec_.loader.exec_module(labapp)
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


def build_playbook(base: str) -> list:
    findings = [
        {"title": "Injecao SQL no parametro user", "severity": "High",
         "target": f"{base}/login", "phase": "test",
         "description": "Erro de banco ao injetar aspa simples.",
         "evidence": "HTTP 500 com traceback SQLite",
         "remediation": "Consultas parametrizadas.", "status": "candidato",
         "category": "sqli", "parameter": "user"},
        {"title": "robots.txt revela /admin", "severity": "Low",
         "target": f"{base}/robots.txt", "phase": "recon",
         "description": "Disallow /admin.", "evidence": "Disallow: /admin",
         "remediation": "Revisar robots.", "status": "confirmado",
         "category": "recon", "parameter": ""},
    ]
    return [
        {"role": "supervisor", "response":
            json.dumps({"action": "task", "phase": "recon",
                        "objective": "Consultar conhecimento de exploracao"})},
        {"role": "executor", "response":
            json.dumps({"tool": "search_exploit",
                        "command": 'search_exploit "sql injection login" --k 3',
                        "rationale": "buscar PoC/tecnica relevante",
                        "expected_evidence": "ids citados"})},
        {"role": "supervisor", "response":
            json.dumps({"action": "task", "phase": "recon",
                        "objective": f"Probe inicial {base}"})},
        {"role": "executor", "response":
            json.dumps({"tool": "http_probe",
                        "command": f"http_probe {base}/robots.txt",
                        "rationale": "recon", "expected_evidence": "paths"})},
        {"role": "supervisor", "response": '{"action":"update_findings"}'},
        {"role": "executor", "response": json.dumps(findings)},
        {"role": "supervisor", "response": '{"action":"done"}'},
    ]


def test_e2e_search_exploit_e_relatorio_mitre(lab_url, tmp_path):
    base = lab_url
    cfg = RunConfig(targets=[base], scope_entries=[base], provider="mock",
                    model="mock", mode="auto", max_steps=10,
                    runs_dir=tmp_path, run_id="e2e-rag")
    orch = Orchestrator(cfg, llm=MockClient(playbook=build_playbook(base)))
    state = orch.run()
    assert state.done is True

    # search_exploit (SAFE) executou de fato e a saida citou fonte
    audit = AuditLog(orch.run_dir)
    events = audit.read_all()
    rag_hist = [h for h in state.history
                if "search_exploit" in (h.get("command") or "")]
    assert rag_hist, "o agente deveria ter executado search_exploit"
    assert "fonte:" in (rag_hist[0].get("digest") or "")

    # achados sintetizados ganharam tecnica MITRE no audit
    fin_events = [e for e in events if e.get("event") == "finding"]
    assert fin_events and all(e.get("technique") for e in fin_events)

    # relatorio com secao MITRE e tecnica do SQLi
    out = generate_report(state, orch.run_dir, audit)
    txt = out.read_text(encoding="utf-8")
    assert "## Mapeamento MITRE ATT&CK" in txt
    assert "T1190" in txt
    assert "kill-chain" in txt
