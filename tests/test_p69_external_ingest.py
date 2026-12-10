"""
Fase 69 - fundacao de ingestao ao vivo (proxy/extensao) no TargetGraph.

Testa tres camadas, isoladas e integradas:
  - pentagent.knowledge.external_ingest.ingest_external_http: a funcao pura
    que valida Scope ANTES de tocar o grafo, e reaproveita o MESMO
    TargetGraph.ingest("http_probe", ...) ja usado pelas ferramentas
    nativas (http_probe/http_request/dir_fuzz) - nunca um caminho paralelo;
  - pentagent.reporting.ingest_bridge: a fila append-only (mesmo espirito
    de steering_bridge.py, Fase 66);
  - Orchestrator._apply_external_ingest: uma captura fora de escopo e
    SEMPRE auditada (nunca descartada em silencio) e NUNCA muta o grafo -
    exatamente a mesma garantia que a Fase 66 deu para diretivas de
    steering fora de escopo.
"""
from __future__ import annotations

import json

from pentagent.knowledge import TargetGraph
from pentagent.knowledge.external_ingest import ingest_external_http
from pentagent.llm import MockClient
from pentagent.orchestrator import Orchestrator, RunConfig
from pentagent.reporting import ingest_bridge as ingest
from pentagent.safety.scope import Scope


# --------------------------------------------------------------------------- #
# ingest_external_http (funcao pura)
def test_url_dentro_do_escopo_e_aceita_e_entra_no_grafo():
    g = TargetGraph()
    scope = Scope(["alvo.local"])
    result = ingest_external_http(g, scope, "http://alvo.local/admin",
                                  status=403, method="GET")
    assert result["accepted"] is True
    assert result["endpoints"] == 1
    assert "http://alvo.local/admin" in g.endpoints


def test_url_fora_do_escopo_e_rejeitada_e_nao_toca_o_grafo():
    g = TargetGraph()
    scope = Scope(["alvo.local"])
    result = ingest_external_http(g, scope, "http://fora-de-escopo.invalid/",
                                  status=200)
    assert result["accepted"] is False
    assert "fora do escopo" in result["reason"]
    assert g.endpoints == {}


def test_url_na_denylist_e_rejeitada_mesmo_se_tambem_na_allowlist():
    g = TargetGraph()
    scope = Scope(["alvo.local"], ["interno.alvo.local"])
    result = ingest_external_http(g, scope, "http://interno.alvo.local/", status=200)
    assert result["accepted"] is False
    assert "denylist" in result["reason"]
    assert g.endpoints == {}


def test_url_vazia_ou_invalida_nunca_levanta_excecao():
    g = TargetGraph()
    scope = Scope(["alvo.local"])
    assert ingest_external_http(g, scope, "")["accepted"] is False
    assert ingest_external_http(g, scope, "nao-e-uma-url")["accepted"] is False
    assert g.endpoints == {}


def test_reaproveita_pipeline_ingest_existente_nao_duplica_endpoint():
    """O MESMO endpoint ja visto por um http_probe nativo nao e duplicado
    quando a captura externa manda a mesma URL de novo (dedupe ja existente
    em TargetGraph.ingest/_add_endpoint, reaproveitado aqui sem reescrever
    nada)."""
    g = TargetGraph()
    scope = Scope(["alvo.local"])
    g.ingest("http_probe", {"urls": [{"url": "http://alvo.local/x", "status": 200}]})
    assert len(g.endpoints) == 1
    result = ingest_external_http(g, scope, "http://alvo.local/x", status=200)
    assert result["accepted"] is True
    assert len(g.endpoints) == 1  # nao duplicou


# --------------------------------------------------------------------------- #
# Bridge isolado (mesmo padrao de tests/test_p66_steering_bridge.py)
def test_append_capture_grava_linha_jsonl(tmp_path):
    entry = ingest.append_capture(tmp_path, "http://alvo.local/x", status=200)
    assert entry["url"] == "http://alvo.local/x"
    assert entry["method"] == "GET"
    lines = (tmp_path / ingest.QUEUE_FILENAME).read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0])["url"] == "http://alvo.local/x"


def test_append_capture_url_vazia_levanta_valueerror(tmp_path):
    import pytest
    with pytest.raises(ValueError):
        ingest.append_capture(tmp_path, "")


def test_ingest_queue_poll_so_devolve_capturas_novas(tmp_path):
    q = ingest.ExternalIngestQueue(tmp_path)
    assert q.poll() == []
    ingest.append_capture(tmp_path, "http://alvo.local/a")
    first = q.poll()
    assert len(first) == 1
    assert q.poll() == []  # ja consumido
    ingest.append_capture(tmp_path, "http://alvo.local/b")
    second = q.poll()
    assert len(second) == 1
    assert second[0]["url"] == "http://alvo.local/b"


# --------------------------------------------------------------------------- #
# Integracao com Orchestrator
def test_apply_external_ingest_vazia_sem_fila_injetada():
    cfg = RunConfig(targets=["http://127.0.0.1:1"], scope_entries=["127.0.0.1"],
                    provider="mock", model="demo", mode="dry")
    orch = Orchestrator(cfg, llm=MockClient(playbook=[]))
    orch._apply_external_ingest()  # nao quebra sem self._external_ingest


def test_captura_dentro_do_escopo_e_auditada_e_entra_no_grafo(tmp_path):
    cfg = RunConfig(targets=["http://alvo.local/"], scope_entries=["alvo.local"],
                    provider="mock", model="demo", mode="dry",
                    runs_dir=tmp_path, run_id="ingest-ok")
    orch = Orchestrator(cfg, llm=MockClient(playbook=[]))
    orch._external_ingest = ingest.ExternalIngestQueue(orch.run_dir)
    ingest.append_capture(orch.run_dir, "http://alvo.local/admin", status=403)

    orch._apply_external_ingest()

    assert "http://alvo.local/admin" in orch.state.graph.endpoints
    events = orch.audit.read_all()
    accepted = [e for e in events if e.get("event") == "external_ingest_accepted"]
    assert len(accepted) == 1
    assert accepted[0]["host"] == "alvo.local"


def test_captura_fora_de_escopo_e_auditada_mas_nao_entra_no_grafo(tmp_path):
    cfg = RunConfig(targets=["http://alvo.local/"], scope_entries=["alvo.local"],
                    provider="mock", model="demo", mode="dry",
                    runs_dir=tmp_path, run_id="ingest-fora-de-escopo")
    orch = Orchestrator(cfg, llm=MockClient(playbook=[]))
    orch._external_ingest = ingest.ExternalIngestQueue(orch.run_dir)
    ingest.append_capture(orch.run_dir, "http://fora-de-escopo.invalid/x", status=200)

    orch._apply_external_ingest()

    assert orch.state.graph.endpoints == {}
    events = orch.audit.read_all()
    rejected = [e for e in events if e.get("event") == "external_ingest_rejected"]
    assert len(rejected) == 1
    assert "fora do escopo" in rejected[0]["reason"]
    assert rejected[0]["severity"] == "warning"
