"""
Aprovacao HITL por TAREFA (2026-10-21).

Motivacao: no modo interativo, cada comando CAUTION pedia aprovacao
individual - mesmo quando varios comandos pertenciam a UMA mesma
tarefa/objetivo escolhida pelo Supervisor. Isso tornava o processo moroso e
exigia o analista 100% colado na tela, contrariando a proposta de um agente
"autonomo com supervisao humana".

Agora o operador pode responder 't' (em vez de 's') a um gate CAUTION para
aprovar toda a TAREFA atual (fase+objetivo) de uma vez; os proximos comandos
CAUTION da MESMA tarefa executam sem perguntar de novo, at'e:
  - o Supervisor mudar de objetivo/fase (comparacao simples, sem acao); ou
  - o teto `task_approval_max_reuse` ser atingido (forca novo prompt).

A resposta 'a' (aprovar TODOS os caution do run) tambem passou a funcionar
de fato - antes era apenas texto no prompt, nunca lida pelo chamador
(Guard.request_approval devolvia so um bool, descartando qual tecla foi
digitada), entao 'a' se comportava identico a 's' (so aquele comando).

Nada disso afeta BLOCKED nem o escopo: o Guard.evaluate() roda ANTES de
qualquer logica de aprovacao e essas duas checagens continuam absolutas.
"""
from __future__ import annotations

import json

from pentagent.llm import MockClient
from pentagent.orchestrator import Orchestrator, RunConfig
from pentagent.safety.audit import AuditLog
from pentagent.safety.guard import Guard
from pentagent.safety.scope import Scope


# --------------------------------------------------------------------------- #
# Guard.request_approval: o escopo escolhido ('once'/'task'/'run') agora e
# relatado via scope_sink - correção do bug em que 'a' nunca tinha efeito.
def test_request_approval_scope_sink_once_para_resposta_s(monkeypatch):
    g = Guard(Scope(["127.0.0.1"]))
    d = g.evaluate("sqlmap -u http://127.0.0.1/x")
    monkeypatch.setattr("builtins.input", lambda *a: "s")
    sink: list = []
    assert Guard.request_approval(
        "sqlmap -u http://127.0.0.1/x", d,
        {"safe": "auto", "caution": "ask", "blocked": "never"},
        scope_sink=sink,
    ) is True
    assert sink == ["once"]


def test_request_approval_scope_sink_task_para_resposta_t(monkeypatch):
    g = Guard(Scope(["127.0.0.1"]))
    d = g.evaluate("sqlmap -u http://127.0.0.1/x")
    monkeypatch.setattr("builtins.input", lambda *a: "t")
    sink: list = []
    assert Guard.request_approval(
        "sqlmap -u http://127.0.0.1/x", d,
        {"safe": "auto", "caution": "ask", "blocked": "never"},
        scope_sink=sink,
    ) is True
    assert sink == ["task"]


def test_request_approval_scope_sink_run_para_resposta_a(monkeypatch):
    # Bug corrigido: antes 'a' aprovava so o comando atual (igual a 's') e
    # nunca sinalizava nada ao chamador. Agora relata scope="run".
    g = Guard(Scope(["127.0.0.1"]))
    d = g.evaluate("sqlmap -u http://127.0.0.1/x")
    monkeypatch.setattr("builtins.input", lambda *a: "a")
    sink: list = []
    assert Guard.request_approval(
        "sqlmap -u http://127.0.0.1/x", d,
        {"safe": "auto", "caution": "ask", "blocked": "never"},
        scope_sink=sink,
    ) is True
    assert sink == ["run"]


def test_request_approval_negado_nao_preenche_scope_sink(monkeypatch):
    g = Guard(Scope(["127.0.0.1"]))
    d = g.evaluate("sqlmap -u http://127.0.0.1/x")
    monkeypatch.setattr("builtins.input", lambda *a: "n")
    sink: list = []
    assert Guard.request_approval(
        "sqlmap -u http://127.0.0.1/x", d,
        {"safe": "auto", "caution": "ask", "blocked": "never"},
        scope_sink=sink,
    ) is False
    assert sink == []


def test_request_approval_sem_scope_sink_continua_funcionando(monkeypatch):
    # chamada legada (sem scope_sink) nao pode quebrar - compatibilidade.
    g = Guard(Scope(["127.0.0.1"]))
    d = g.evaluate("sqlmap -u http://127.0.0.1/x")
    monkeypatch.setattr("builtins.input", lambda *a: "t")
    assert Guard.request_approval(
        "sqlmap -u http://127.0.0.1/x", d,
        {"safe": "auto", "caution": "ask", "blocked": "never"},
    ) is True


# --------------------------------------------------------------------------- #
# Orchestrator: aprovacao por tarefa de ponta a ponta.
def _ask_sequence(answers):
    """Devolve um fake de input() que consome `answers` em ordem e falha
    (em vez de bloquear o teste) se for chamado mais vezes que o esperado -
    e exatamente isso que comprova que o 2o comando CAUTION NAO perguntou
    de novo."""
    it = iter(answers)

    def _fake(*_a, **_k):
        try:
            return next(it)
        except StopIteration:
            raise AssertionError(
                "input() foi chamado mais vezes do que o esperado - a "
                "aprovacao por tarefa deveria ter reaproveitado o aval"
            )
    return _fake


def test_aprovacao_por_tarefa_evita_novo_prompt_na_mesma_tarefa(
    tmp_path, monkeypatch
):
    monkeypatch.delenv("PENTAGENT_DISABLE_SHELL_CMD", raising=False)
    playbook = [
        {"role": "supervisor", "response": json.dumps(
            {"action": "task", "phase": "test", "objective": "testar SQLi no endpoint X"})},
        {"role": "executor", "response": json.dumps(
            {"tool": "cmd", "command": "sqlmap -u http://127.0.0.1/a --batch",
             "rationale": "sondagem 1"})},
        {"role": "supervisor", "response": json.dumps(
            # MESMA fase+objetivo do passo anterior -> deve reaproveitar o aval
            {"action": "task", "phase": "test", "objective": "testar SQLi no endpoint X"})},
        {"role": "executor", "response": json.dumps(
            {"tool": "cmd", "command": "sqlmap -u http://127.0.0.1/b --batch",
             "rationale": "sondagem 2"})},
        {"role": "supervisor", "response": '{"action":"done"}'},
    ]
    monkeypatch.setattr("builtins.input", _ask_sequence(["t"]))
    cfg = RunConfig(
        targets=["127.0.0.1"], scope_entries=["127.0.0.1"], provider="mock",
        model="mock", mode="interactive", max_steps=5, runs_dir=tmp_path,
        run_id="hitl-task-reuse",
    )
    orch = Orchestrator(cfg, llm=MockClient(playbook=playbook))
    orch.run()

    audit = AuditLog(orch.run_dir).read_all()
    granted = [e for e in audit if e.get("event") == "task_approval_granted"]
    assert len(granted) == 1 and granted[0]["scope"] == "task"
    reused = [e for e in audit if e.get("event") == "task_approval_reused"]
    assert len(reused) == 1
    executed = [e.get("command") for e in audit if e.get("event") == "executed"]
    assert "sqlmap -u http://127.0.0.1/a --batch" in executed
    assert "sqlmap -u http://127.0.0.1/b --batch" in executed


def test_aprovacao_por_tarefa_resposta_a_aprova_todo_o_run(tmp_path, monkeypatch):
    # Corrige o bug: 'a' agora realmente liga approve_all_caution.
    monkeypatch.delenv("PENTAGENT_DISABLE_SHELL_CMD", raising=False)
    playbook = [
        {"role": "supervisor", "response": json.dumps(
            {"action": "task", "phase": "test", "objective": "objetivo 1"})},
        {"role": "executor", "response": json.dumps(
            {"tool": "cmd", "command": "sqlmap -u http://127.0.0.1/a --batch",
             "rationale": "x"})},
        {"role": "supervisor", "response": json.dumps(
            # objetivo DIFERENTE - so 'run' (nao 'task') cobre isso sem perguntar
            {"action": "task", "phase": "test", "objective": "objetivo 2 totalmente distinto"})},
        {"role": "executor", "response": json.dumps(
            {"tool": "cmd", "command": "sqlmap -u http://127.0.0.1/b --batch",
             "rationale": "y"})},
        {"role": "supervisor", "response": '{"action":"done"}'},
    ]
    monkeypatch.setattr("builtins.input", _ask_sequence(["a"]))
    cfg = RunConfig(
        targets=["127.0.0.1"], scope_entries=["127.0.0.1"], provider="mock",
        model="mock", mode="interactive", max_steps=5, runs_dir=tmp_path,
        run_id="hitl-run-reuse",
    )
    orch = Orchestrator(cfg, llm=MockClient(playbook=playbook))
    orch.run()
    assert orch.approve_all_caution is True
    audit = AuditLog(orch.run_dir).read_all()
    granted = [e for e in audit if e.get("event") == "task_approval_granted"]
    assert len(granted) == 1 and granted[0]["scope"] == "run"
    executed = [e.get("command") for e in audit if e.get("event") == "executed"]
    assert "sqlmap -u http://127.0.0.1/a --batch" in executed
    assert "sqlmap -u http://127.0.0.1/b --batch" in executed


def test_aprovacao_por_tarefa_muda_de_objetivo_pede_de_novo(tmp_path, monkeypatch):
    # 't' so cobre a MESMA tarefa; objetivo diferente volta a perguntar.
    monkeypatch.delenv("PENTAGENT_DISABLE_SHELL_CMD", raising=False)
    playbook = [
        {"role": "supervisor", "response": json.dumps(
            {"action": "task", "phase": "test", "objective": "objetivo 1"})},
        {"role": "executor", "response": json.dumps(
            {"tool": "cmd", "command": "sqlmap -u http://127.0.0.1/a --batch",
             "rationale": "x"})},
        {"role": "supervisor", "response": json.dumps(
            {"action": "task", "phase": "test", "objective": "objetivo 2 diferente"})},
        {"role": "executor", "response": json.dumps(
            {"tool": "cmd", "command": "sqlmap -u http://127.0.0.1/b --batch",
             "rationale": "y"})},
        {"role": "supervisor", "response": '{"action":"done"}'},
    ]
    # dois prompts esperados - um por objetivo, pois 't' nao se estende a um
    # objetivo diferente.
    monkeypatch.setattr("builtins.input", _ask_sequence(["t", "t"]))
    cfg = RunConfig(
        targets=["127.0.0.1"], scope_entries=["127.0.0.1"], provider="mock",
        model="mock", mode="interactive", max_steps=5, runs_dir=tmp_path,
        run_id="hitl-task-muda-objetivo",
    )
    orch = Orchestrator(cfg, llm=MockClient(playbook=playbook))
    orch.run()
    audit = AuditLog(orch.run_dir).read_all()
    granted = [e for e in audit if e.get("event") == "task_approval_granted"]
    assert len(granted) == 2
    assert not [e for e in audit if e.get("event") == "task_approval_reused"]


def test_aprovacao_por_tarefa_teto_forca_novo_prompt(tmp_path, monkeypatch):
    monkeypatch.delenv("PENTAGENT_DISABLE_SHELL_CMD", raising=False)
    playbook = [
        {"role": "supervisor", "response": json.dumps(
            {"action": "task", "phase": "test", "objective": "mesma tarefa"})},
        {"role": "executor", "response": json.dumps(
            {"tool": "cmd", "command": "sqlmap -u http://127.0.0.1/a --batch",
             "rationale": "1"})},
        {"role": "supervisor", "response": json.dumps(
            {"action": "task", "phase": "test", "objective": "mesma tarefa"})},
        {"role": "executor", "response": json.dumps(
            {"tool": "cmd", "command": "sqlmap -u http://127.0.0.1/b --batch",
             "rationale": "2 (reaproveita, teto=1)"})},
        {"role": "supervisor", "response": json.dumps(
            {"action": "task", "phase": "test", "objective": "mesma tarefa"})},
        {"role": "executor", "response": json.dumps(
            {"tool": "cmd", "command": "sqlmap -u http://127.0.0.1/c --batch",
             "rationale": "3 (teto atingido, pede de novo)"})},
        {"role": "supervisor", "response": '{"action":"done"}'},
    ]
    # cap=1: passo 1 pergunta, passo 2 reaproveita, passo 3 atinge o teto e
    # pergunta de novo -> exatamente 2 chamadas de input().
    monkeypatch.setattr("builtins.input", _ask_sequence(["t", "t"]))
    cfg = RunConfig(
        targets=["127.0.0.1"], scope_entries=["127.0.0.1"], provider="mock",
        model="mock", mode="interactive", max_steps=6, runs_dir=tmp_path,
        run_id="hitl-task-teto", task_approval_max_reuse=1,
    )
    orch = Orchestrator(cfg, llm=MockClient(playbook=playbook))
    orch.run()
    audit = AuditLog(orch.run_dir).read_all()
    granted = [e for e in audit if e.get("event") == "task_approval_granted"]
    assert len(granted) == 2
    reused = [e for e in audit if e.get("event") == "task_approval_reused"]
    assert len(reused) == 1
    teto = [e for e in audit if e.get("event") == "task_approval_teto_atingido"]
    assert len(teto) == 1


def test_blocked_nunca_e_afetado_por_aprovacao_de_tarefa(tmp_path, monkeypatch):
    # Garantia central: 't'/'a' so tocam CAUTION. BLOCKED continua absoluto.
    monkeypatch.delenv("PENTAGENT_DISABLE_SHELL_CMD", raising=False)
    playbook = [
        {"role": "supervisor", "response": json.dumps(
            {"action": "task", "phase": "test", "objective": "tentar algo destrutivo"})},
        {"role": "executor", "response": json.dumps(
            {"tool": "cmd", "command": "rm -rf /tmp/x", "rationale": "nao deveria rodar"})},
        {"role": "supervisor", "response": '{"action":"done"}'},
    ]
    def _fail_if_called(*_a, **_k):
        raise AssertionError("BLOCKED nunca deveria chegar a pedir aprovacao")
    monkeypatch.setattr("builtins.input", _fail_if_called)
    cfg = RunConfig(
        targets=["127.0.0.1"], scope_entries=["127.0.0.1"], provider="mock",
        model="mock", mode="interactive", max_steps=3, runs_dir=tmp_path,
        run_id="hitl-blocked-absoluto",
    )
    orch = Orchestrator(cfg, llm=MockClient(playbook=playbook))
    orch.approve_all_caution = True  # mesmo com 'run' ja aprovado...
    orch.run()
    audit = AuditLog(orch.run_dir).read_all()
    executed = [e.get("command") for e in audit if e.get("event") == "executed"]
    assert "rm -rf /tmp/x" not in executed
