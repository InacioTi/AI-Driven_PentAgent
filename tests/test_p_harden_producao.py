"""
P-HARDEN1/2 - testes das correcoes de hardening para producao:

  P-HARDEN1: PENTAGENT_DISABLE_SHELL_CMD bloqueia a ferramenta 'cmd' (shell
             generico, shell=True) e --yes (auto_yes) nunca bypassa o HITL
             de forma silenciosa (fica registrado na auditoria).
  P-HARDEN2: Guard eleva para CAUTION comandos que encadeiam/substituem
             (;, &&, ||, pipe, crase, $(...)) mesmo quando nenhum padrao
             BLOCKED/CAUTION individual casou.
"""
from __future__ import annotations

import json

from pentagent.llm import MockClient
from pentagent.orchestrator import Orchestrator, RunConfig
from pentagent.safety.audit import AuditLog
from pentagent.safety.guard import BLOCKED, CAUTION, SAFE, Guard
from pentagent.safety.scope import Scope


def _guard():
    return Guard(Scope(["127.0.0.1"]))


# --------------------------------------------------------------------------- #
# P-HARDEN2: encadeamento/substituicao eleva para CAUTION
def test_guard_comando_simples_continua_safe():
    g = _guard()
    d = g.evaluate("http_probe http://127.0.0.1:8008")
    assert d.verdict == SAFE


def test_guard_eleva_caution_para_ponto_e_virgula():
    g = _guard()
    d = g.evaluate("cmd echo oi; curl http://127.0.0.1:8008")
    assert d.verdict == CAUTION
    assert "encadeado" in d.reason


def test_guard_eleva_caution_para_and_logico():
    g = _guard()
    d = g.evaluate("curl http://127.0.0.1:8008 && echo done")
    assert d.verdict == CAUTION


def test_guard_eleva_caution_para_or_logico():
    g = _guard()
    d = g.evaluate("curl http://127.0.0.1:8008 || echo falhou")
    assert d.verdict == CAUTION


def test_guard_eleva_caution_para_pipe():
    g = _guard()
    d = g.evaluate("curl -s http://127.0.0.1:8008 | sh")
    assert d.verdict == CAUTION


def test_guard_eleva_caution_para_substituicao_crase():
    g = _guard()
    d = g.evaluate("echo `whoami`")
    assert d.verdict == CAUTION


def test_guard_eleva_caution_para_substituicao_dolar():
    g = _guard()
    d = g.evaluate("echo $(whoami)")
    assert d.verdict == CAUTION


def test_guard_blocked_tem_precedencia_sobre_encadeamento():
    g = _guard()
    d = g.evaluate("rm -rf /tmp/x && echo done")
    assert d.verdict == BLOCKED


def test_guard_nao_falso_positiva_url_com_query_string():
    # '&' simples (query string normal) nao deve ser confundido com '&&'.
    g = _guard()
    d = g.evaluate("http_probe http://127.0.0.1:8008/x?a=1&b=2")
    assert d.verdict == SAFE


# --------------------------------------------------------------------------- #
# P-HARDEN1: PENTAGENT_DISABLE_SHELL_CMD bloqueia a ferramenta 'cmd'
def test_disable_shell_cmd_bloqueia_ferramenta_cmd(tmp_path, monkeypatch):
    monkeypatch.setenv("PENTAGENT_DISABLE_SHELL_CMD", "1")
    playbook = [
        {"role": "supervisor", "response":
            json.dumps({"action": "task", "phase": "recon",
                        "objective": "tentar shell generico"})},
        {"role": "executor", "response":
            json.dumps({"tool": "cmd", "command": "curl -s http://127.0.0.1:8008",
                        "rationale": "deve ser bloqueado por configuracao"})},
        {"role": "supervisor", "response": '{"action":"done"}'},
    ]
    cfg = RunConfig(
        targets=["127.0.0.1"], scope_entries=["127.0.0.1"], provider="mock",
        model="mock", mode="auto", max_steps=5, runs_dir=tmp_path,
        run_id="harden1-disable-cmd",
    )
    orch = Orchestrator(cfg, llm=MockClient(playbook=playbook))
    orch.run()

    audit = AuditLog(orch.run_dir).read_all()
    disabled = [e for e in audit if e.get("event") == "tool_disabled"]
    assert disabled, "esperava evento tool_disabled na auditoria"
    assert disabled[0]["motivo"] == "PENTAGENT_DISABLE_SHELL_CMD"
    # nenhum 'executed' deve ter ocorrido para o comando bloqueado
    executed_cmds = [e.get("command") for e in audit if e.get("event") == "executed"]
    assert "curl -s http://127.0.0.1:8008" not in executed_cmds


def test_disable_shell_cmd_desligado_por_padrao_nao_afeta_outros_runs(
    tmp_path, monkeypatch
):
    monkeypatch.delenv("PENTAGENT_DISABLE_SHELL_CMD", raising=False)
    playbook = [
        {"role": "supervisor", "response": '{"action":"done"}'},
    ]
    cfg = RunConfig(
        targets=["127.0.0.1"], scope_entries=["127.0.0.1"], provider="mock",
        model="mock", mode="auto", max_steps=2, runs_dir=tmp_path,
        run_id="harden1-no-disable",
    )
    orch = Orchestrator(cfg, llm=MockClient(playbook=playbook))
    orch.run()
    audit = AuditLog(orch.run_dir).read_all()
    assert not [e for e in audit if e.get("event") == "tool_disabled"]


# --------------------------------------------------------------------------- #
# P-HARDEN1: --yes (auto_yes) fica registrado na auditoria, nunca silencioso
def test_auto_yes_bypass_registrado_na_auditoria(tmp_path):
    playbook = [
        {"role": "supervisor", "response": '{"action":"done"}'},
    ]
    cfg = RunConfig(
        targets=["127.0.0.1"], scope_entries=["127.0.0.1"], provider="mock",
        model="mock", mode="auto", max_steps=2, runs_dir=tmp_path,
        run_id="harden1-auto-yes", auto_yes=True,
    )
    orch = Orchestrator(cfg, llm=MockClient(playbook=playbook))
    orch.run()
    audit = AuditLog(orch.run_dir).read_all()
    bypass_events = [e for e in audit if e.get("event") == "lifecycle"
                     and e.get("msg") == "auto_yes_caution_bypass_ativo"]
    assert bypass_events, "esperava evento auto_yes_caution_bypass_ativo na auditoria"
    run_criado = [e for e in audit if e.get("event") == "lifecycle"
                  and e.get("msg") == "run criado"]
    assert run_criado and run_criado[0].get("auto_yes_caution_bypass") is True


def test_sem_auto_yes_nao_gera_evento_de_bypass(tmp_path):
    playbook = [
        {"role": "supervisor", "response": '{"action":"done"}'},
    ]
    cfg = RunConfig(
        targets=["127.0.0.1"], scope_entries=["127.0.0.1"], provider="mock",
        model="mock", mode="auto", max_steps=2, runs_dir=tmp_path,
        run_id="harden1-sem-auto-yes", auto_yes=False,
    )
    orch = Orchestrator(cfg, llm=MockClient(playbook=playbook))
    orch.run()
    audit = AuditLog(orch.run_dir).read_all()
    assert not [e for e in audit if e.get("event") == "lifecycle"
                and e.get("msg") == "auto_yes_caution_bypass_ativo"]
    run_criado = [e for e in audit if e.get("event") == "lifecycle"
                  and e.get("msg") == "run criado"]
    assert run_criado and run_criado[0].get("auto_yes_caution_bypass") is False
