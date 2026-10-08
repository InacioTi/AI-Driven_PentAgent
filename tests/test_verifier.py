"""
Testes do Verificador (Fase 2).

Cobrem:
  - logica deterministica de contraste controle x exploit (evidence_differs);
  - parsing do plano do verificador;
  - fluxo E2E: fase verify promove candidato a confirmado usando o lab real,
    com evidencia pareada registrada no achado e na auditoria.

Mudanca de comportamento assumida na Fase 14 / P2.3: a promocao agora exige,
alem do contraste bruto, que a evidencia declarada pelo Synth esteja ANCORADA na
captura crua do exploit. Por isso a evidencia do candidato aqui e um trecho que
realmente aparece na saida do probe do lab (`server=CorpLab/1.0.7 len=366`); a
alegacao generica antiga ("JSON com version e db_path") deixou de promover - o
que e exatamente o endurecimento desejado. Ver tests/test_p23_evidence_path.py.
"""
from __future__ import annotations

import importlib.util
import json
import threading
from pathlib import Path

import pytest

from pentagent.llm import MockClient
from pentagent.orchestrator import Orchestrator, RunConfig
from pentagent.reporting.report import generate_report
from pentagent.safety.audit import AuditLog
from pentagent.verifier import evidence_differs, parse_verification

PROJECT_ROOT = Path(__file__).resolve().parent.parent


# --------------------------------------------------------------------------- #
# Unidade: contraste controle x exploit
def test_evidence_differs_confirmada():
    ctrl = {"status": "ok", "output": "HTTP 404 Not Found"}
    exp = {"status": "ok", "output": "HTTP 200 {\"version\":\"1.0.7\",\"db_path\":\"/x\"}"}
    differs, motivo = evidence_differs(ctrl, exp)
    assert differs is True
    assert "difere" in motivo


def test_evidence_differs_identicas_nao_confirma():
    ctrl = {"status": "ok", "output": "HTTP 404 Not Found"}
    exp = {"status": "ok", "output": "HTTP 404 Not Found"}
    differs, motivo = evidence_differs(ctrl, exp)
    assert differs is False
    assert "identic" in motivo


def test_evidence_differs_exploit_falhou():
    ctrl = {"status": "ok", "output": "a"}
    exp = {"status": "falha", "output": "erro"}
    differs, motivo = evidence_differs(ctrl, exp)
    assert differs is False
    assert "exploit" in motivo


def test_evidence_differs_controle_falhou_confirma():
    ctrl = {"status": "falha", "output": ""}
    exp = {"status": "ok", "output": "HTTP 200 dados"}
    differs, _ = evidence_differs(ctrl, exp)
    assert differs is True


def test_parse_verification():
    raw = json.dumps({"baseline_command": "http_probe http://x/nao-existe",
                      "exploit_command": "http_probe http://x/debug",
                      "rationale": "contraste", "expected_difference": "404 vs 200"})
    plan = parse_verification(raw)
    assert plan.ok()
    assert plan.baseline_command.endswith("/nao-existe")
    assert plan.exploit_command.endswith("/debug")


# --------------------------------------------------------------------------- #
@pytest.fixture()
def lab_url(tmp_path):
    spec = importlib.util.spec_from_file_location(
        "labapp_v", PROJECT_ROOT / "lab" / "app.py")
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


def test_e2e_verificacao_promove_a_confirmado(lab_url, tmp_path):
    base = lab_url
    candidato = [{
        "title": "Vazamento de informacao em /debug", "severity": "Medium",
        "target": f"{base}/debug", "phase": "test",
        "description": "Endpoint de debug expoe versao e caminhos.",
        "evidence": "server=CorpLab/1.0.7 len=366",
        "remediation": "Desabilitar endpoint de debug.", "status": "candidato",
    }]
    playbook = [
        # passo 1: recon real -> gera historico (pre-requisito da sintese)
        {"role": "supervisor", "response": json.dumps(
            {"action": "task", "phase": "recon", "objective": "enumerar endpoints"})},
        {"role": "executor", "response": json.dumps(
            {"tool": "http_probe", "command": f"http_probe {base}/debug",
             "rationale": "procurar endpoint de debug"})},
        # passo 2: sintese cria o candidato a partir do historico real
        {"role": "supervisor", "response": '{"action":"update_findings"}'},
        {"role": "synth", "response": json.dumps(candidato)},
        # passo 3: fase de verificacao (pareada)
        {"role": "supervisor", "response": json.dumps(
            {"action": "task", "phase": "verify", "objective": "validar achados"})},
        {"role": "verifier", "response": json.dumps({
            "baseline_command": f"http_probe {base}/recurso-inexistente-xyz",
            "exploit_command": f"http_probe {base}/debug",
            "rationale": "404 no controle vs 200 no exploit confirma exposicao",
            "expected_difference": "404 vs 200 com JSON",
        })},
        # passo 4: conclusao
        {"role": "supervisor", "response": '{"action":"done"}'},
        # sintese final (sem novos achados)
        {"role": "synth", "response": "[]"},
    ]
    cfg = RunConfig(targets=[base], scope_entries=[base], provider="mock",
                    model="mock", mode="auto", max_steps=8, runs_dir=tmp_path,
                    run_id="e2e-verify")
    orch = Orchestrator(cfg, llm=MockClient(playbook=playbook))
    state = orch.run()

    # achado promovido a confirmado pela verificacao pareada
    assert len(state.findings) == 1
    f = state.findings[0]
    assert f.status == "confirmado"
    assert "CONFIRMADO" in f.verification
    # evidencia de controle (baseline 404) registrada
    assert f.evidence_control
    assert "404" in f.evidence_control

    # evento de auditoria 'verify' persistido
    events = AuditLog(orch.run_dir).read_all()
    ver = [e for e in events if e.get("event") == "verify"]
    assert ver and ver[0]["finding"] == f.id
    assert ver[0]["exploit_status"] == "ok"

    # historico registra a fase verify
    assert any(h.get("phase") == "verify" for h in state.history)

    # relatorio inclui a evidencia pareada
    out = generate_report(state, orch.run_dir, AuditLog(orch.run_dir))
    txt = out.read_text(encoding="utf-8")
    assert "Evidencia de controle (baseline)" in txt
    assert "Verificacao (controle x exploit)" in txt


def test_verificacao_mantem_candidato_sem_contraste(lab_url, tmp_path):
    """Controle e exploit identicos (mesmo recurso) -> nao confirma."""
    base = lab_url
    candidato = [{
        "title": "Achado sem contraste", "severity": "Low",
        "target": f"{base}/robots.txt", "phase": "recon",
        "description": "teste", "evidence": "x", "remediation": "y",
        "status": "candidato",
    }]
    playbook = [
        # recon real -> historico
        {"role": "supervisor", "response": json.dumps(
            {"action": "task", "phase": "recon", "objective": "enumerar"})},
        {"role": "executor", "response": json.dumps(
            {"tool": "http_probe", "command": f"http_probe {base}/robots.txt",
             "rationale": "base de recon"})},
        {"role": "supervisor", "response": '{"action":"update_findings"}'},
        {"role": "synth", "response": json.dumps(candidato)},
        {"role": "supervisor", "response": json.dumps(
            {"action": "task", "phase": "verify", "objective": "validar"})},
        # controle e exploit apontam para o MESMO recurso -> saida identica
        {"role": "verifier", "response": json.dumps({
            "baseline_command": f"http_probe {base}/robots.txt",
            "exploit_command": f"http_probe {base}/robots.txt",
            "rationale": "sem contraste", "expected_difference": "nenhuma",
        })},
        {"role": "supervisor", "response": '{"action":"done"}'},
        {"role": "synth", "response": "[]"},
    ]
    cfg = RunConfig(targets=[base], scope_entries=[base], provider="mock",
                    model="mock", mode="auto", max_steps=8, runs_dir=tmp_path,
                    run_id="e2e-verify-neg")
    orch = Orchestrator(cfg, llm=MockClient(playbook=playbook))
    state = orch.run()
    f = state.findings[0]
    assert f.status == "candidato"
    assert "candidato" in f.verification
