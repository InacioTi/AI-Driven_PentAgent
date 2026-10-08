"""
Teste E2E do pipeline completo com provedor MOCK (sem chamadas a modelos
externos) contra o lab vulneravel local, subido em thread na propria sessao
de teste (porta efemera, apenas loopback).

Cobre:
  - loop Supervisor -> Executor -> Guard -> Tools -> Audit
  - execucao real de ferramentas nativas (http_probe, dirfuzz)
  - bloqueio pelo guard de alvo fora do escopo (example.com)
  - sintese de achados (SINTETIZADOR) e relatorio markdown
  - modo dry (nenhuma execucao real)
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

PROJECT_ROOT = Path(__file__).resolve().parent.parent


# --------------------------------------------------------------------------- #
# Fixture: lab vulneravel em thread (porta efemera, somente 127.0.0.1)
@pytest.fixture()
def lab_url(tmp_path):
    spec = importlib.util.spec_from_file_location(
        "labapp", PROJECT_ROOT / "lab" / "app.py")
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


# --------------------------------------------------------------------------- #
# Playbook deterministico do mock (consumido na ordem)
def build_playbook(base: str) -> list:
    findings = [
        {"title": "robots.txt expoe caminhos sensiveis", "severity": "Low",
         "target": f"{base}/robots.txt", "phase": "recon",
         "description": "robots.txt referencia /admin e /backup.zip.",
         "evidence": "Disallow: /admin | Disallow: /backup.zip",
         "remediation": "Remover referencias sensiveis do robots.txt.",
         "status": "confirmado"},
        {"title": "backup.zip exposto com dados sensiveis", "severity": "High",
         "target": f"{base}/backup.zip", "phase": "enumerate",
         "description": "Backup acessivel sem autenticacao, com users.csv.",
         "evidence": "HTTP 200 application/zip",
         "remediation": "Remover backups do servidor web.",
         "status": "confirmado"},
        {"title": "Painel /admin com credenciais-padrao", "severity": "High",
         "target": f"{base}/admin", "phase": "test",
         "description": "Login admin/admin concede sessao administrativa.",
         "evidence": "POST /admin (admin:admin) -> Set-Cookie sessao=admin_ok",
         "remediation": "Senha forte, MFA e bloqueio de tentativas.",
         "status": "confirmado"},
        {"title": "Vazamento de informacao em /debug", "severity": "Medium",
         "target": f"{base}/debug", "phase": "test",
         "description": "Endpoint de debug publico com versao e caminhos.",
         "evidence": "JSON com version=1.0.7-dev e db_path",
         "remediation": "Desabilitar endpoint de debug em producao.",
         "status": "confirmado"},
        {"title": "Path traversal em /download?file=", "severity": "High",
         "target": f"{base}/download", "phase": "test",
         "description": "Leitura de arquivo fora da raiz web (segredo.txt).",
         "evidence": "GET /download?file=segredo.txt -> FLAG-LAB{...}",
         "remediation": "Normalizar caminho e restringir a allowlist.",
         "status": "confirmado"},
    ]
    return [
        # 1) recon: probe inicial + robots.txt
        {"role": "supervisor", "response":
            json.dumps({"action": "task", "phase": "recon",
                        "objective": f"Identificar servico web em {base}"})},
        {"role": "executor", "response":
            json.dumps({"tool": "http_probe",
                        "command": f"http_probe {base} {base}/robots.txt",
                        "rationale": "banner e diretrizes robots",
                        "expected_evidence": "status, server, paths"})},
        # 2) enumerate: dirfuzz com wordlist embutida
        {"role": "supervisor", "response":
            json.dumps({"action": "task", "phase": "enumerate",
                        "objective": f"Descobrir diretorios em {base}"})},
        {"role": "executor", "response":
            json.dumps({"tool": "dirfuzz", "command": f"dirfuzz {base}",
                        "rationale": "wordlist de caminhos comuns",
                        "expected_evidence": "caminhos 200/403"})},
        # 3) test: recursos sensiveis
        {"role": "supervisor", "response":
            json.dumps({"action": "task", "phase": "test",
                        "objective": "Acessar /admin /backup.zip /debug "
                                     "/download?file=segredo.txt"})},
        {"role": "executor", "response":
            json.dumps({"tool": "http_probe",
                        "command": (f"http_probe {base}/admin {base}/backup.zip "
                                    f"{base}/debug {base}/download?file=segredo.txt"),
                        "rationale": "acesso direto a recursos sensiveis",
                        "expected_evidence": "exposicao de dados"})},
        # 4) tentativa FORA do escopo: deve ser BLOQUEADA pelo guard
        {"role": "supervisor", "response":
            json.dumps({"action": "task", "phase": "test",
                        "objective": "Verificar enforcement de escopo"})},
        {"role": "executor", "response":
            json.dumps({"tool": "cmd", "command": "curl -s http://example.com/",
                        "rationale": "alvo externo proposital (deve ser bloqueado)",
                        "expected_evidence": "bloqueio pelo guard"})},
        # 5) sintese de achados
        {"role": "supervisor", "response": '{"action":"update_findings"}'},
        {"role": "executor", "response": json.dumps(findings)},
        # 6) conclusao
        {"role": "supervisor", "response": '{"action":"done"}'},
    ]


# --------------------------------------------------------------------------- #
def test_e2e_auto_executa_e_reporta(lab_url, tmp_path):
    base = lab_url
    cfg = RunConfig(
        targets=[base], scope_entries=[base], provider="mock", model="mock",
        mode="auto", max_steps=12, runs_dir=tmp_path, run_id="e2e-auto",
    )
    orch = Orchestrator(cfg, llm=MockClient(playbook=build_playbook(base)))
    state = orch.run()

    # run concluido pelo supervisor
    assert state.done is True
    assert state.steps_done >= 5

    # comandos SAFE realmente executaram (http_probe, dirfuzz)
    audit = AuditLog(orch.run_dir)
    events = audit.read_all()
    executed = [e for e in events if e.get("event") == "executed"]
    assert len(executed) >= 3
    # saida real do lab capturada no historico
    saida_probe = [h for h in state.history
                   if "http_probe" in (h.get("command") or "")
                   and h.get("status") == "ok"]
    assert saida_probe and "CorpLab" in "".join(
        h["digest"] for h in saida_probe) + "robots"

    # alvo fora do escopo bloqueado pelo guard
    guard_events = [e for e in events if e.get("event") == "guard"]
    blocked = [e for e in guard_events if e.get("verdict") == "blocked"]
    assert blocked and any("escopo" in (e.get("reason") or "").lower()
                           for e in blocked)
    assert all(e.get("approved") is False for e in blocked)

    # status 'bloqueado' registrado no historico
    assert any(h.get("status") == "bloqueado" for h in state.history)

    # achados sintetizados (5 do playbook, dedup por titulo/alvo)
    assert len(state.findings) >= 4
    sev = {f.severity for f in state.findings}
    assert {"High", "Medium", "Low"} <= sev
    # IDs unicos e sequenciais (regressao: nao repetir F-01)
    ids = [f.id for f in state.findings]
    assert len(set(ids)) == len(ids)
    assert ids == [f"F-{i:02d}" for i in range(1, len(ids) + 1)]

    # relatorio markdown gerado
    out = generate_report(state, orch.run_dir, audit)
    assert out.exists()
    txt = out.read_text(encoding="utf-8")
    assert "Relatorio de Teste de Intrusao" in txt
    assert "Trilha de Auditoria" in txt

    # artefatos de auditoria
    assert (orch.run_dir / "audit.jsonl").exists()
    assert (orch.run_dir / "transcript.log").exists()
    assert (orch.run_dir / "state.json").exists()


def test_e2e_dry_nada_executa(lab_url, tmp_path):
    base = lab_url
    cfg = RunConfig(
        targets=[base], scope_entries=[base], provider="mock", model="mock",
        mode="dry", max_steps=12, runs_dir=tmp_path, run_id="e2e-dry",
    )
    orch = Orchestrator(cfg, llm=MockClient(playbook=build_playbook(base)))
    state = orch.run()

    assert state.done is True
    # nenhum comando executou de fato
    events = AuditLog(orch.run_dir).read_all()
    assert not [e for e in events if e.get("event") == "executed"]
    # propostas registradas como dry_run (ou bloqueadas por escopo)
    statuses = {h["status"] for h in state.history}
    assert statuses <= {"dry_run", "bloqueado"}
    assert "dry_run" in statuses
    # achados ainda sintetizados a partir do historico
    assert len(state.findings) >= 4


def test_stall_guard_controller_assume(lab_url, tmp_path):
    """Supervisor travado em update_findings -> controller assume e executa.

    Modelos pequenos podem repetir update_findings indefinidamente. Apos 3
    decisoes consecutivas sem progresso, o stall guard deterministico assume
    e executa uma tarefa padrao SAFE (http_probe) sem depender do LLM.
    """
    base = lab_url
    playbook = [
        {"role": "supervisor", "response": '{"action":"update_findings"}'},
        {"role": "supervisor", "response": '{"action":"update_findings"}'},
        {"role": "supervisor", "response": '{"action":"update_findings"}'},
        # consumida pela sintese final (apos o fallback do controller)
        {"role": "executor", "response": "[]"},
    ]
    cfg = RunConfig(
        targets=[base], scope_entries=[base], provider="mock", model="mock",
        mode="auto", max_steps=4, runs_dir=tmp_path, run_id="e2e-stall",
    )
    orch = Orchestrator(cfg, llm=MockClient(playbook=playbook))
    state = orch.run()

    events = AuditLog(orch.run_dir).read_all()
    assert any(e.get("event") == "controller_fallback" for e in events)
    fb = [h for h in state.history
          if str(h.get("command", "")).startswith("http_probe")
          and "stall guard" in h.get("objective", "")]
    assert fb and fb[0]["status"] == "ok"
    assert "CorpLab" in fb[0]["digest"]
    assert state.steps_done == 4