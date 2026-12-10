"""
Fase 69 - integracao ponta-a-ponta: Orchestrator + ExternalIngestQueue +
viewer HTTP, mandando capturas REAIS pelo `POST /api/run/<id>/ingest`.

Mesmo espirito de tests/test_p66_steering_viewer_e2e.py: sobe o viewer HTTP
numa thread e o orquestrador rodando noutra, um "operador" fake que so
conhece a API HTTP - fechando o loop completo que a CLI liga via
`pentagent run --ingest-ui` + `pentagent viewer --ingest-ui`.
"""
from __future__ import annotations

import json
import threading
import urllib.error
import urllib.parse
import urllib.request

from pentagent.llm import MockClient
from pentagent.orchestrator import Orchestrator, RunConfig
from pentagent.reporting import ingest_bridge as ingest
from pentagent.reporting.viewer import build_server, render_run, run_summary

TARGET = "http://127.0.0.1:1"


def _playbook():
    return [
        {"role": "supervisor", "response":
            '{"action":"task","phase":"recon","objective":"recon inicial"}'},
        {"role": "executor", "response":
            '{"tool":"http_probe","command":"http_probe http://127.0.0.1:1/",'
            '"rationale":"probe","expected_evidence":"status"}'},
        {"role": "supervisor", "response": '{"action":"done"}'},
    ]


def test_captura_mandada_pela_pagina_web_chega_ao_orchestrator_e_entra_no_grafo(tmp_path):
    cfg = RunConfig(targets=[TARGET], scope_entries=["127.0.0.1"],
                    provider="mock", model="demo", mode="auto", max_steps=4,
                    runs_dir=tmp_path, run_id="e2e-ingest-1", hitl_steps="off")
    orch = Orchestrator(cfg, llm=MockClient(playbook=_playbook()))
    orch._external_ingest = ingest.ExternalIngestQueue(orch.run_dir)

    srv, _ = build_server(runs_dir=tmp_path, host="127.0.0.1", port=0,
                          ingest_enabled=True)
    port = srv.server_address[1]
    viewer_th = threading.Thread(target=srv.serve_forever, daemon=True)
    viewer_th.start()
    base = f"http://127.0.0.1:{port}"

    try:
        payload = urllib.parse.urlencode(
            {"url": "http://127.0.0.1:1/admin", "method": "GET",
             "status": "403"}).encode()
        req = urllib.request.Request(
            f"{base}/api/run/e2e-ingest-1/ingest", data=payload, method="POST")
        with urllib.request.urlopen(req, timeout=5) as r:
            assert r.status in (200, 303)

        state = orch.run()
    finally:
        srv.shutdown()
        srv.server_close()

    assert state is not None
    events = orch.audit.read_all()
    accepted = [e for e in events if e.get("event") == "external_ingest_accepted"]
    assert len(accepted) == 1
    assert "http://127.0.0.1:1/admin" in state.graph.endpoints


def test_ingest_desabilitado_por_padrao_responde_403(tmp_path):
    srv, _ = build_server(runs_dir=tmp_path, host="127.0.0.1", port=0)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    base = f"http://127.0.0.1:{port}"
    try:
        payload = urllib.parse.urlencode({"url": "http://x/"}).encode()
        req = urllib.request.Request(
            f"{base}/api/run/nao-importa/ingest", data=payload, method="POST")
        try:
            urllib.request.urlopen(req, timeout=5)
            assert False, "esperava HTTPError 403"
        except urllib.error.HTTPError as e:
            assert e.code == 403
    finally:
        srv.shutdown()
        srv.server_close()


def test_ingest_run_inexistente_responde_404(tmp_path):
    srv, _ = build_server(runs_dir=tmp_path, host="127.0.0.1", port=0,
                          ingest_enabled=True)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    base = f"http://127.0.0.1:{port}"
    try:
        payload = urllib.parse.urlencode({"url": "http://x/"}).encode()
        req = urllib.request.Request(
            f"{base}/api/run/nao-existe-mesmo/ingest", data=payload, method="POST")
        try:
            urllib.request.urlopen(req, timeout=5)
            assert False, "esperava HTTPError 404"
        except urllib.error.HTTPError as e:
            assert e.code == 404
    finally:
        srv.shutdown()
        srv.server_close()


def test_ingest_url_vazia_responde_400(tmp_path):
    run_dir = tmp_path / "e2e-ingest-vazio"
    run_dir.mkdir(parents=True)
    (run_dir / "state.json").write_text(
        json.dumps({"run_id": "e2e-ingest-vazio"}), encoding="utf-8")
    srv, _ = build_server(runs_dir=tmp_path, host="127.0.0.1", port=0,
                          ingest_enabled=True)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    base = f"http://127.0.0.1:{port}"
    try:
        payload = urllib.parse.urlencode({"url": ""}).encode()
        req = urllib.request.Request(
            f"{base}/api/run/e2e-ingest-vazio/ingest", data=payload, method="POST")
        try:
            urllib.request.urlopen(req, timeout=5)
            assert False, "esperava HTTPError 400"
        except urllib.error.HTTPError as e:
            assert e.code == 400
    finally:
        srv.shutdown()
        srv.server_close()


# --------------------------------------------------------------------------- #
# Card na pagina /run/<id>
def test_render_run_mostra_historico_de_capturas(tmp_path):
    from pentagent.memory import RunState

    run_dir = tmp_path / "r1"
    run_dir.mkdir(parents=True)
    RunState(run_id="r1", created="2026-01-01T00:00:00",
             targets=["https://alvo.local"], scope=["alvo.local"],
             provider="mock", model="mock", mode="auto").save(
        run_dir / "state.json")
    ingest.append_capture(run_dir, "http://alvo.local/x", method="GET", status=200)
    summary = run_summary("r1", tmp_path)
    html = render_run(summary)
    assert "Ingestao externa" in html
    assert "http://alvo.local/x" in html


def test_render_run_sem_capturas_mostra_card_vazio(tmp_path):
    from pentagent.memory import RunState

    run_dir = tmp_path / "r2"
    run_dir.mkdir(parents=True)
    RunState(run_id="r2", created="2026-01-01T00:00:00",
             targets=["https://alvo.local"], scope=["alvo.local"],
             provider="mock", model="mock", mode="auto").save(
        run_dir / "state.json")
    summary = run_summary("r2", tmp_path)
    html = render_run(summary)
    assert "nenhuma captura mandada ainda" in html
