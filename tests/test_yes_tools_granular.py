"""
Testes de --yes GRANULAR por ferramenta (``--yes-tools``, Fase 21).

Resolve a limitacao apontada no README: "--yes ainda e tudo-ou-nada por run
(desliga HITL para toda CAUTION, nao por classe de acao)". Agora, quando o
operador passa ``auto_yes_tools`` (CLI: ``--yes-tools``), ``--yes`` so
aprova automaticamente as ferramentas listadas; qualquer OUTRA ferramenta
CAUTION continua pedindo aprovacao pela politica normal (ask/never), que em
ambiente nao-interativo (stdin fechado, como nos testes) nega por padrao -
fail-closed, nunca fail-open.
"""
from __future__ import annotations

import json

from pentagent.llm import MockClient
from pentagent.orchestrator import Orchestrator, RunConfig
from pentagent.safety.audit import AuditLog


def _playbook_duas_tarefas_caution():
    return [
        {"role": "supervisor", "response":
            json.dumps({"action": "task", "phase": "test",
                        "objective": "scan com nikto"})},
        {"role": "executor", "response":
            json.dumps({"tool": "nikto",
                        "command": "nikto -h http://127.0.0.1",
                        "rationale": "scan de vulnerabilidades web",
                        "expected_evidence": "relatorio nikto"})},
        {"role": "supervisor", "response":
            json.dumps({"action": "task", "phase": "test",
                        "objective": "sqlmap no parametro id"})},
        {"role": "executor", "response":
            json.dumps({"tool": "sqlmap",
                        "command": "sqlmap -u http://127.0.0.1/?id=1",
                        "rationale": "testar SQLi",
                        "expected_evidence": "payload refletido"})},
        {"role": "supervisor", "response": '{"action":"done"}'},
    ]


def _run(tmp_path, run_id, auto_yes_tools=frozenset()):
    cfg = RunConfig(
        targets=["127.0.0.1"], scope_entries=["127.0.0.1"], provider="mock",
        model="mock", mode="auto", max_steps=10, runs_dir=tmp_path,
        run_id=run_id, auto_yes=True, auto_yes_tools=auto_yes_tools,
    )
    orch = Orchestrator(cfg, llm=MockClient(playbook=_playbook_duas_tarefas_caution()))
    orch.run()
    return orch


def _approved_por_comando(orch):
    audit = AuditLog(orch.run_dir).read_all()
    return {
        e["command"]: e["approved"]
        for e in audit if e.get("event") == "guard"
    }


def test_yes_tools_vazio_preserva_comportamento_legado_aprova_tudo(tmp_path):
    orch = _run(tmp_path, "yes-tools-legado")
    aprovado = _approved_por_comando(orch)
    assert aprovado.get("nikto -h http://127.0.0.1") is True
    assert aprovado.get("sqlmap -u http://127.0.0.1/?id=1") is True


def test_yes_tools_escopado_so_aprova_a_ferramenta_listada(tmp_path):
    orch = _run(tmp_path, "yes-tools-escopado", auto_yes_tools=frozenset({"nikto"}))
    aprovado = _approved_por_comando(orch)
    assert aprovado.get("nikto -h http://127.0.0.1") is True
    # sqlmap NAO esta na lista - continua exigindo aprovacao; sem stdin (teste)
    # a politica "ask" nega por padrao (fail-closed), nunca fail-open.
    assert aprovado.get("sqlmap -u http://127.0.0.1/?id=1") is False


def test_yes_tools_gera_evento_de_auditoria_proprio_com_lista_de_ferramentas(tmp_path):
    orch = _run(tmp_path, "yes-tools-audit", auto_yes_tools=frozenset({"nikto"}))
    audit = AuditLog(orch.run_dir).read_all()
    bypass_events = [e for e in audit if e.get("event") == "lifecycle"
                     and e.get("msg") == "auto_yes_caution_bypass_ativo"]
    assert bypass_events
    assert bypass_events[0].get("ferramentas") == ["nikto"]
    run_criado = [e for e in audit if e.get("event") == "lifecycle"
                  and e.get("msg") == "run criado"]
    assert run_criado and run_criado[0].get("auto_yes_tools") == ["nikto"]


def test_yes_tools_vazio_nao_registra_lista_de_ferramentas_no_evento(tmp_path):
    orch = _run(tmp_path, "yes-tools-vazio-audit")
    audit = AuditLog(orch.run_dir).read_all()
    bypass_events = [e for e in audit if e.get("event") == "lifecycle"
                     and e.get("msg") == "auto_yes_caution_bypass_ativo"]
    assert bypass_events
    assert "ferramentas" not in bypass_events[0]
    run_criado = [e for e in audit if e.get("event") == "lifecycle"
                  and e.get("msg") == "run criado"]
    assert run_criado and run_criado[0].get("auto_yes_tools") == []


def test_yes_tools_case_insensitive(tmp_path):
    orch = _run(tmp_path, "yes-tools-case", auto_yes_tools=frozenset({"NIKTO"}))
    aprovado = _approved_por_comando(orch)
    assert aprovado.get("nikto -h http://127.0.0.1") is True
