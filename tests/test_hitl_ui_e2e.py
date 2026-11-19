"""
Fase 23-B - integracao ponta-a-ponta: Orchestrator + FileApprover + viewer
HTTP, respondendo portoes HITL REAIS pelo `POST /api/run/<id>/approve`.

Diferente de tests/test_hitl_fase10.py (que injeta um ``approver`` Python
direto) e de tests/test_hitl_bridge.py (que testa o bridge isolado), este
teste sobe as TRES pecas reais juntas - orquestrador rodando numa thread,
viewer HTTP numa outra - e um "operador" fake que so conhece a API HTTP do
viewer (como um navegador real usaria), fechando o loop completo que a CLI
liga via ``--hitl-ui``.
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
from pentagent.reporting import hitl_bridge as hb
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


def test_orchestrator_hitl_aprovado_pela_pagina_web(tmp_path):
    cfg = RunConfig(targets=[TARGET], scope_entries=["127.0.0.1"],
                    provider="mock", model="demo", mode="auto", max_steps=4,
                    runs_dir=tmp_path, run_id="e2e-hitl-1",
                    pentest_type="web", hitl_steps="phase")
    orch = Orchestrator(cfg, llm=MockClient(playbook=_playbook()))
    # exatamente o que `cmd_run --hitl-ui` liga na CLI real.
    orch._approver = hb.FileApprover(orch.run_dir, poll_s=0.05).decide

    srv, _ = build_server(runs_dir=tmp_path, host="127.0.0.1", port=0,
                          hitl_enabled=True)
    port = srv.server_address[1]
    viewer_th = threading.Thread(target=srv.serve_forever, daemon=True)
    viewer_th.start()
    base = f"http://127.0.0.1:{port}"

    result = {}

    def run_orch():
        result["state"] = orch.run()

    orch_th = threading.Thread(target=run_orch)
    orch_th.start()

    approved_kinds = []
    deadline = time.time() + 20
    try:
        while orch_th.is_alive() and time.time() < deadline:
            try:
                with urllib.request.urlopen(
                        f"{base}/api/run/e2e-hitl-1", timeout=5) as r:
                    data = json.loads(r.read().decode())
            except (urllib.error.URLError, urllib.error.HTTPError):
                time.sleep(0.05)
                continue
            pending = data.get("hitl_pending")
            if pending:
                payload = urllib.parse.urlencode({
                    "kind": pending["kind"], "key": pending["key"],
                    "decision": "aprovar",
                }).encode()
                req = urllib.request.Request(
                    f"{base}/api/run/e2e-hitl-1/approve", data=payload,
                    method="POST")
                try:
                    urllib.request.urlopen(req, timeout=5)
                except urllib.error.HTTPError:
                    pass
                approved_kinds.append((pending["kind"], pending["key"]))
            time.sleep(0.05)
        orch_th.join(timeout=5)
    finally:
        srv.shutdown()
        srv.server_close()

    assert not orch_th.is_alive(), "orquestrador nao terminou a tempo"
    state = result["state"]
    assert state.gates, "nenhum portao HITL foi registrado"
    assert all(g["approved"] for g in state.gates)
    assert ("fase", "recon") in approved_kinds
    # o viewer NUNCA viu nada que nao fosse kind/key/what - sem segredo, sem
    # comando - e a aprovacao foi concedida pela mesma via usada pela CLI.
