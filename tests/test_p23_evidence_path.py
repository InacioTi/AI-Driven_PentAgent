"""
Testes da Fase 14 / P2.3 - caminho de evidencia INDEPENDENTE do parser do Synth.

Problema tratado: a promocao de um achado a 'confirmado' usava apenas o
contraste entre controle e exploit, ambos produzidos pelo MESMO encanamento
(execucao + parse). Um defeito sistematico nesse encanamento, ou uma alegacao
de evidencia feita pelo LLM sem lastro no que foi observado, podia "confirmar"
achado. Aqui a promocao passa a exigir DOIS sinais independentes:

  1. contraste BRUTO material entre as duas capturas cruas (diff proprio);
  2. ancoragem textual da evidencia alegada pelo Synth na captura bruta do
     exploit (fail-closed: apenas bloqueia, nunca confirma).

As capturas cruas ficam em runs/<run>/evidence/<achado>/{control,exploit}.txt
com SHA-256 no manifest.json, para reconferencia posterior.

Decisoes de guardrail verificadas aqui:
  * nenhuma execucao nova e disparada pela captura (P1.2/P1.3 intactos: tudo
    passa pelo Guard antes);
  * o texto cru do alvo nao entra no audit.jsonl (P1.4) - ficam hashes/caminhos;
  * redacao de credenciais do P1.1 continua valendo no evento (via AuditLog.log);
  * evidencia sem conteudo verificavel NAO promove (fail-closed).
"""
from __future__ import annotations

import importlib.util
import json
import threading
from pathlib import Path

import pytest

from pentagent.llm import MockClient
from pentagent.orchestrator import Orchestrator, RunConfig
from pentagent.safety.audit import AuditLog
from pentagent.safety.evidence import (
    capture_evidence,
    confirm_finding,
    diff_raw,
    support_in_raw,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent

INVENTADO = "cve-9999-00000 inventado sem lastro no observado"
# Evidencia que REALMENTE aparece na saida crua do probe (lab/app.py): assim o
# teste exercita a promocao legitima, ancorada no observado.
ANCORADA = "server=CorpLab/1.0.7 len=366"


# --------------------------------------------------------------------------- #
# 1) Unidade: diff bruto
def test_diff_raw_identico_nao_e_contraste():
    d = diff_raw("HTTP/1.1 200 OK\ncorpo\n", "HTTP/1.1 200 OK\ncorpo\n")
    assert d.identical is True
    assert d.different is False
    assert d.added_lines == 0 and d.removed_lines == 0


def test_diff_raw_so_espaco_nao_e_contraste():
    d = diff_raw("HTTP/1.1 200 OK\n", "\n  HTTP/1.1 200 OK\n\n")
    assert d.identical is True
    assert d.different is False


def test_diff_raw_conta_linhas_e_gera_diff_unificado():
    d = diff_raw("linha comum\n404 nao encontrado\n",
                 "linha comum\n200 OK com {\"version\": \"1.0.7\"}\n")
    assert d.different is True
    assert d.identical is False
    assert d.removed_lines >= 1 and d.added_lines >= 1
    assert "controle" in d.unified and "exploit" in d.unified


def test_diff_raw_quase_igual_nao_e_contraste_material():
    a = "A" * 3000
    d = diff_raw(a + "\nok", a + "\nOK")
    assert d.different is False
    assert "praticamente identicas" in d.reason


# --------------------------------------------------------------------------- #
# 2) Unidade: ancoragem textual (fail-closed)
def test_support_ancora_texto_presente_na_captura_bruta():
    raw = '{"service": "portal", "version": "1.0.7-dev", "db_path": "/app/db.sqlite"}'
    s = support_in_raw("JSON com version e db_path", raw)
    assert s.supported is True
    assert s.matched >= 1
    assert "db_path" in s.samples or "version" in s.samples


def test_support_bloqueia_evidencia_inventada():
    raw = '{"service": "portal", "version": "1.0.7-dev"}'
    s = support_in_raw(INVENTADO, raw)
    assert s.supported is False
    assert "NAO ancorada" in s.reason


def test_support_bloqueia_evidencia_vazia_ou_generica():
    for claim in ("", "   ", "!!! ???", "123 456 7890"):
        s = support_in_raw(claim, "qualquer coisa")
        assert s.supported is False, claim
    assert "sem conteudo verificavel" in support_in_raw("", "x").reason


def test_support_nao_confirma_por_texto_do_lado_errado():
    """O que aparece so no CONTROLE nao ancora a evidencia do exploit."""
    s = support_in_raw("version db_path", "apenas erro 404 generico")
    assert s.supported is False


# --------------------------------------------------------------------------- #
# 3) Unidade: captura bruta + manifesto
def test_capture_grava_arquivos_e_sha256(tmp_path):
    cap = capture_evidence(tmp_path, "F-01", "exploit",
                           "http_probe http://alvo/debug",
                           "HTTP/1.1 200 OK\n{\"version\": \"1.0.7\"}", "ok")
    p = Path(cap.path)
    assert p.exists() and p.name == "exploit.txt"
    assert p.read_text(encoding="utf-8").startswith("HTTP/1.1 200 OK")
    import hashlib
    assert cap.sha256 == hashlib.sha256(
        p.read_bytes()).hexdigest()
    assert cap.command == "http_probe http://alvo/debug"
    assert cap.lines == 2

    manifest = json.loads((p.parent / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["finding_id"] == "F-01"
    assert manifest["exploit"]["sha256"] == cap.sha256

    capture_evidence(tmp_path, "F-01", "control", "http_probe http://alvo/xyz",
                     "HTTP/1.1 404 Not Found", "ok")
    manifest = json.loads((p.parent / "manifest.json").read_text(encoding="utf-8"))
    assert set(manifest) >= {"finding_id", "control", "exploit"}


def test_capture_sanitiza_id_do_achado(tmp_path):
    cap = capture_evidence(tmp_path, "F-01/../../etc", "exploit", "c", "x", "ok")
    p = Path(cap.path).resolve()
    assert p.is_relative_to(Path(tmp_path).resolve()), p


# --------------------------------------------------------------------------- #
# 4) Unidade: confirmacao combinada (a decisao)
def _par(ctrl_out: str, exp_out: str, status_ctrl="ok", status_exp="ok"):
    return ({"status": status_ctrl, "output": ctrl_out, "ran": True,
             "command": "ctrl-cmd"},
            {"status": status_exp, "output": exp_out, "ran": True,
             "command": "exp-cmd"})


def test_confirm_finding_confirma_com_os_dois_sinais(tmp_path):
    ctrl, exp = _par("HTTP/1.1 404 Not Found\nsem corpo",
                     "HTTP/1.1 200 OK\n{\"version\": \"1.0.7-dev\"}")
    conf = confirm_finding(tmp_path, "F-01", "version 1.0.7-dev", ctrl, exp)
    assert conf.confirmed is True
    assert conf.verdict == "confirmado"
    assert Path(conf.exploit.path).exists()
    assert conf.diff.different is True and conf.support.supported is True
    assert "dois sinais independentes" in conf.reason


def test_confirm_finding_bloqueia_quando_evidencia_nao_ancorada(tmp_path):
    """O coracao do P2.3: contraste existe, mas a evidencia alegada pelo Synth
    nao tem lastro no observado -> NAO promove."""
    ctrl, exp = _par("HTTP/1.1 404 Not Found",
                     "HTTP/1.1 200 OK\n{\"service\": \"portal\"}")
    conf = confirm_finding(tmp_path, "F-01", INVENTADO, ctrl, exp)
    assert conf.confirmed is False
    assert conf.verdict == "nao_confirmado"
    assert conf.diff.different is True
    assert conf.support.supported is False
    assert "mantido como candidato" in conf.reason
    # o manifesto continua gravado para revisao humana
    assert Path(conf.exploit.path).exists()


def test_confirm_finding_nao_confirma_por_evidencia_plantada(tmp_path):
    """Textos que o Synth poderia 'inventar' (e que nao existem no observado)
    nunca promovem, por mais plausiveis que sejam."""
    ctrl, exp = _par("200 OK portal", "200 OK portal com admin")
    for claim in ("SQL injection confirmada com dump de usuarios",
                  "CVE-2024-9999 exploitavel remotamente"):
        assert confirm_finding(tmp_path, "F-02", claim, ctrl, exp).confirmed is False


def test_confirm_finding_exige_contraste_material(tmp_path):
    ctrl, exp = _par("HTTP/1.1 200 OK\nversion 1.0.7-dev",
                     "HTTP/1.1 200 OK\nversion 1.0.7-dev")
    conf = confirm_finding(tmp_path, "F-01", "version 1.0.7-dev", ctrl, exp)
    assert conf.confirmed is False
    assert "sem contraste bruto material" in conf.reason


def test_confirm_finding_exploit_com_falha_nunca_confirma(tmp_path):
    ctrl, exp = _par("404", "timeout total", status_exp="timeout")
    conf = confirm_finding(tmp_path, "F-01", "version 1.0.7-dev", ctrl, exp)
    assert conf.confirmed is False
    assert "exploit nao executou" in conf.reason


def test_confirm_finding_controle_falho_ainda_pode_confirma_com_ancoragem(tmp_path):
    ctrl, exp = _par("connection refused", "200 OK version 1.0.7-dev",
                     status_ctrl="falha")
    conf = confirm_finding(tmp_path, "F-01", "version 1.0.7-dev", ctrl, exp)
    assert conf.diff.different is True
    assert conf.confirmed is True
    assert "controle falhou" in conf.diff.reason


# --------------------------------------------------------------------------- #
# 5) Integracao: o orchestrator usa o caminho independente
@pytest.fixture(scope="module")
def lab_url():
    spec = importlib.util.spec_from_file_location(
        "labapp_p23", PROJECT_ROOT / "lab" / "app.py")
    assert spec and spec.loader
    labapp = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(labapp)
    labapp.seed_files()
    labapp.init_db()
    srv = labapp.ThreadingHTTPServer(("127.0.0.1", 0), labapp.LabHandler)
    srv.daemon_threads = True
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever,
                     kwargs={"poll_interval": 0.05}, daemon=True).start()
    yield f"http://127.0.0.1:{port}"
    srv.shutdown()
    srv.server_close()


def _playbook(base: str, evidencia: str):
    candidato = [{
        "title": "Vazamento de informacao em /debug", "severity": "Medium",
        "target": f"{base}/debug", "phase": "test",
        "description": "Endpoint de debug expoe versao e caminhos.",
        "evidence": evidencia,
        "remediation": "Desabilitar endpoint de debug.", "status": "candidato",
    }]
    return [
        {"role": "supervisor", "response": json.dumps(
            {"action": "task", "phase": "recon", "objective": "enumerar endpoints"})},
        {"role": "executor", "response": json.dumps(
            {"tool": "http_probe", "command": f"http_probe {base}/debug",
             "rationale": "procurar endpoint de debug"})},
        {"role": "supervisor", "response": '{"action":"update_findings"}'},
        {"role": "synth", "response": json.dumps(candidato)},
        {"role": "supervisor", "response": json.dumps(
            {"action": "task", "phase": "verify", "objective": "validar achados"})},
        {"role": "verifier", "response": json.dumps({
            "baseline_command": f"http_probe {base}/recurso-inexistente-xyz",
            "exploit_command": f"http_probe {base}/debug",
            "rationale": "404 no controle vs 200 no exploit",
            "expected_difference": "404 vs 200 com JSON"})},
        {"role": "supervisor", "response": '{"action":"done"}'},
        {"role": "synth", "response": "[]"},
    ]


def _run(tmp_path, base, evidencia, run_id):
    cfg = RunConfig(targets=[base], scope_entries=[base], provider="mock",
                    model="mock", mode="auto", max_steps=8, runs_dir=tmp_path,
                    run_id=run_id)
    orch = Orchestrator(cfg, llm=MockClient(playbook=_playbook(base, evidencia)))
    return orch, orch.run()


def test_e2e_promocao_ancorada_grava_captura_e_auditoria(lab_url, tmp_path):
    orch, state = _run(tmp_path, lab_url, ANCORADA, "p23-ok")
    f = state.findings[0]
    assert f.status == "confirmado", f.verification
    assert "dois sinais independentes" in f.verification

    # captura bruta reproduzivel no disco, com hash coerente
    exp_path = Path(f.evidence_raw_path)
    ctrl_path = Path(f.evidence_control_path)
    assert exp_path.exists() and ctrl_path.exists()
    assert "CorpLab" in exp_path.read_text(encoding="utf-8")
    assert "404" in ctrl_path.read_text(encoding="utf-8")
    import hashlib
    assert f.evidence_sha256 == hashlib.sha256(exp_path.read_bytes()).hexdigest()
    manifest = json.loads(
        (exp_path.parent / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["exploit"]["sha256"] == f.evidence_sha256

    # evento tipado com hashes e veredito
    ev = [e for e in AuditLog(orch.run_dir).read_all()
          if e.get("event") == "verify_evidence"]
    assert ev and ev[0]["finding"] == f.id
    assert ev[0]["confirmed"] is True
    assert ev[0]["exploit_sha256"] == f.evidence_sha256
    assert ev[0]["support_matched"] >= 1
    assert ev[0]["severity"] == "info"


def test_e2e_promocao_bloqueada_por_evidencia_sem_lastro(lab_url, tmp_path):
    """Mesmo com contraste real (404 x 200), evidencia alegada pelo Synth que
    nao existe no observado NAO promove o achado."""
    orch, state = _run(tmp_path, lab_url, INVENTADO, "p23-bloqueado")
    f = state.findings[0]
    assert f.status == "candidato", f.verification
    assert "mantido como candidato" in f.verification
    assert "NAO ancorada" in f.evidence_support
    # a captura bruta continua no disco (auditavel)
    assert Path(f.evidence_raw_path).exists()

    ev = [e for e in AuditLog(orch.run_dir).read_all()
          if e.get("event") == "verify_evidence"]
    assert ev and ev[0]["confirmed"] is False
    assert ev[0]["support_matched"] == 0
    assert ev[0]["severity"] == "warning"


def test_e2e_texto_cru_do_alvo_nao_vaza_para_a_auditoria(lab_url, tmp_path):
    """P1.4: a captura bruta fica em disco, mas o corpo do alvo nao entra no
    audit.jsonl (apenas hashes/caminhos)."""
    orch, _ = _run(tmp_path, lab_url, ANCORADA, "p23-vazamento")
    audit_txt = (orch.run_dir / "audit.jsonl").read_text(encoding="utf-8")
    assert "FLAG-LAB{debug-endpoint-publico}" not in audit_txt
    assert "corporation-portal" not in audit_txt


def test_e2e_gerar_relatorio_nao_quebra_com_novos_campos(lab_url, tmp_path):
    orch, state = _run(tmp_path, lab_url, ANCORADA, "p23-relatorio")
    from pentagent.reporting.report import generate_report
    out = generate_report(state, orch.run_dir)
    assert Path(out).exists()


def test_backward_compat_state_json_sem_campos_novos(tmp_path):
    """state.json antigo (sem os campos de P2.3) continua carregando."""
    from pentagent.memory import Finding, RunState
    f = Finding.from_dict({"id": "F-01", "title": "t", "severity": "Low",
                           "target": "x", "phase": "recon"})
    assert f.evidence_raw_path == "" and f.evidence_sha256 == ""
    assert f.evidence_support == "" and f.evidence_control_path == ""
    state = RunState.from_dict({
        "run_id": "r", "created": "c", "targets": ["x"], "scope": ["x"],
        "provider": "mock", "model": "mock",
        "findings": [f.to_dict()],
    })
    assert state.findings[0].evidence_raw_path == ""
