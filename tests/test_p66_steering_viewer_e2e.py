"""
Fase 66 - integracao ponta-a-ponta: Orchestrator + SteeringQueue + viewer
HTTP, mandando diretivas REAIS pelo `POST /api/run/<id>/steer`.

Mesmo espirito de tests/test_hitl_ui_e2e.py (Fase 23-B): sobe o viewer HTTP
numa thread e o orquestrador rodando numa outra, e um "operador" fake que
so conhece a API HTTP (como um navegador real usaria) - fechando o loop
completo que a CLI liga via `pentagent run --steering-ui` +
`pentagent viewer --steering-ui`.
"""
from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from pentagent.llm import MockClient
from pentagent.orchestrator import Orchestrator, RunConfig
from pentagent.reporting import steering_bridge as steer
from pentagent.reporting.viewer import build_server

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


def test_diretiva_mandada_pela_pagina_web_chega_ao_orchestrator(tmp_path):
    cfg = RunConfig(targets=[TARGET], scope_entries=["127.0.0.1"],
                    provider="mock", model="demo", mode="auto", max_steps=4,
                    runs_dir=tmp_path, run_id="e2e-steer-1", hitl_steps="off")
    orch = Orchestrator(cfg, llm=MockClient(playbook=_playbook()))
    orch._steering = steer.SteeringQueue(orch.run_dir)

    srv, _ = build_server(runs_dir=tmp_path, host="127.0.0.1", port=0,
                          steering_enabled=True)
    port = srv.server_address[1]
    viewer_th = threading.Thread(target=srv.serve_forever, daemon=True)
    viewer_th.start()
    base = f"http://127.0.0.1:{port}"

    try:
        payload = urllib.parse.urlencode(
            {"text": "prioriza o endpoint /admin"}).encode()
        req = urllib.request.Request(
            f"{base}/api/run/e2e-steer-1/steer", data=payload, method="POST")
        with urllib.request.urlopen(req, timeout=5) as r:
            assert r.status in (200, 303)

        state = orch.run()
    finally:
        srv.shutdown()
        srv.server_close()

    assert state is not None
    events = orch.audit.read_all()
    applied = [e for e in events if e.get("event") == "steering_directive_applied"]
    assert len(applied) == 1
    assert applied[0]["text"] == "prioriza o endpoint /admin"


def test_steer_desabilitado_por_padrao_responde_403(tmp_path):
    srv, _ = build_server(runs_dir=tmp_path, host="127.0.0.1", port=0)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    base = f"http://127.0.0.1:{port}"
    try:
        payload = urllib.parse.urlencode({"text": "qualquer coisa"}).encode()
        req = urllib.request.Request(
            f"{base}/api/run/nao-importa/steer", data=payload, method="POST")
        try:
            urllib.request.urlopen(req, timeout=5)
            assert False, "esperava HTTPError 403"
        except urllib.error.HTTPError as e:
            assert e.code == 403
    finally:
        srv.shutdown()
        srv.server_close()


def test_steer_run_inexistente_responde_404(tmp_path):
    srv, _ = build_server(runs_dir=tmp_path, host="127.0.0.1", port=0,
                          steering_enabled=True)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    base = f"http://127.0.0.1:{port}"
    try:
        payload = urllib.parse.urlencode({"text": "qualquer coisa"}).encode()
        req = urllib.request.Request(
            f"{base}/api/run/nao-existe-mesmo/steer", data=payload, method="POST")
        try:
            urllib.request.urlopen(req, timeout=5)
            assert False, "esperava HTTPError 404"
        except urllib.error.HTTPError as e:
            assert e.code == 404
    finally:
        srv.shutdown()
        srv.server_close()


def test_steer_texto_vazio_responde_400(tmp_path):
    run_dir = tmp_path / "e2e-steer-vazio"
    run_dir.mkdir(parents=True)
    (run_dir / "state.json").write_text(
        json.dumps({"run_id": "e2e-steer-vazio"}), encoding="utf-8")
    srv, _ = build_server(runs_dir=tmp_path, host="127.0.0.1", port=0,
                          steering_enabled=True)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    base = f"http://127.0.0.1:{port}"
    try:
        payload = urllib.parse.urlencode({"text": "   "}).encode()
        req = urllib.request.Request(
            f"{base}/api/run/e2e-steer-vazio/steer", data=payload, method="POST")
        try:
            urllib.request.urlopen(req, timeout=5)
            assert False, "esperava HTTPError 400"
        except urllib.error.HTTPError as e:
            assert e.code == 400
    finally:
        srv.shutdown()
        srv.server_close()
