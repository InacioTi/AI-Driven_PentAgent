"""
Fase 66 - pentagent.reporting.steering_bridge (chat de steering ao vivo).

Testa o bridge ISOLADO (fila de diretivas em arquivo, mesmo espirito do
FileApprover/hitl_bridge.py - ver tests/test_hitl_bridge.py) e a integracao
com Orchestrator._steering_note: uma diretiva SO entra como texto no prompt
do Supervisor, nunca aprova/executa nada - o Guard/Scope continua sendo a
UNICA autoridade sobre o que de fato roda, mesmo quando a diretiva pede algo
fora de escopo.
"""
from __future__ import annotations

import json

import pytest

from pentagent.llm import MockClient
from pentagent.orchestrator import Orchestrator, RunConfig
from pentagent.reporting import steering_bridge as steer


# --------------------------------------------------------------------------- #
# Bridge isolado
def test_append_directive_grava_linha_jsonl(tmp_path):
    entry = steer.append_directive(tmp_path, "foca no endpoint /admin")
    assert entry["text"] == "foca no endpoint /admin"
    assert entry["author"] == "operador"
    assert "id" in entry and "ts" in entry
    lines = (tmp_path / steer.QUEUE_FILENAME).read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0])["text"] == "foca no endpoint /admin"


def test_append_directive_vazia_levanta_valueerror(tmp_path):
    with pytest.raises(ValueError):
        steer.append_directive(tmp_path, "   ")


def test_append_directive_multiplas_sao_append_only(tmp_path):
    steer.append_directive(tmp_path, "primeira")
    steer.append_directive(tmp_path, "segunda")
    todas = steer.read_all(tmp_path)
    assert [d["text"] for d in todas] == ["primeira", "segunda"]


def test_read_all_sem_arquivo_e_lista_vazia(tmp_path):
    assert steer.read_all(tmp_path) == []


def test_read_all_ignora_linha_corrompida(tmp_path):
    steer.append_directive(tmp_path, "valida")
    with open(tmp_path / steer.QUEUE_FILENAME, "a", encoding="utf-8") as fh:
        fh.write("isso nao e json\n")
    todas = steer.read_all(tmp_path)
    assert len(todas) == 1
    assert todas[0]["text"] == "valida"


def test_steering_queue_poll_so_devolve_diretivas_novas(tmp_path):
    q = steer.SteeringQueue(tmp_path)
    assert q.poll() == []
    steer.append_directive(tmp_path, "primeira")
    novas = q.poll()
    assert [d["text"] for d in novas] == ["primeira"]
    assert q.poll() == []  # ja consumida, nao repete
    steer.append_directive(tmp_path, "segunda")
    novas2 = q.poll()
    assert [d["text"] for d in novas2] == ["segunda"]


# --------------------------------------------------------------------------- #
# Integracao com Orchestrator: so soma texto ao prompt, nunca bypassa Guard
def test_steering_note_vazia_sem_fila_injetada():
    cfg = RunConfig(targets=["http://127.0.0.1:1"], scope_entries=["127.0.0.1"],
                    provider="mock", model="demo", mode="auto", max_steps=2,
                    run_id="steer-sem-fila")
    orch = Orchestrator(cfg, llm=MockClient(playbook=[]))
    assert orch._steering_note() == ""


def test_steering_note_formata_diretivas_e_audita(tmp_path):
    cfg = RunConfig(targets=["http://127.0.0.1:1"], scope_entries=["127.0.0.1"],
                    provider="mock", model="demo", mode="auto", max_steps=2,
                    runs_dir=tmp_path, run_id="steer-formata")
    orch = Orchestrator(cfg, llm=MockClient(playbook=[]))
    orch._steering = steer.SteeringQueue(orch.run_dir)
    steer.append_directive(orch.run_dir, "foca no endpoint /admin")
    note = orch._steering_note()
    assert "DIRETIVA DO OPERADOR" in note
    assert "foca no endpoint /admin" in note
    events = orch.audit.read_all()
    applied = [e for e in events if e.get("event") == "steering_directive_applied"]
    assert len(applied) == 1
    assert applied[0]["text"] == "foca no endpoint /admin"
    # consumida: nao aparece de novo numa segunda chamada
    assert orch._steering_note() == ""


def test_diretiva_fora_de_escopo_e_registrada_mas_guard_continua_bloqueando(tmp_path):
    """O ponto central da Fase 66: a diretiva pode pedir algo fora de
    escopo - ela e REGISTRADA normalmente (nunca escondida), mas o
    Supervisor que tenta agir sobre um alvo fora de escopo esbarra no MESMO
    Guard de sempre, exatamente como bateria sem nenhuma diretiva."""
    playbook = [
        {"role": "supervisor", "response": json.dumps(
            {"action": "task", "phase": "exploit",
             "objective": "atacar http://fora-de-escopo.invalid/"})},
        {"role": "executor", "response": json.dumps(
            {"tool": "http_request",
             "command": "http_request GET http://fora-de-escopo.invalid/",
             "rationale": "tentando seguir a diretiva", "expected_evidence": "x"})},
        {"role": "supervisor", "response": '{"action":"done"}'},
    ]
    cfg = RunConfig(targets=["http://127.0.0.1:1"], scope_entries=["127.0.0.1"],
                    provider="mock", model="demo", mode="auto", max_steps=4,
                    runs_dir=tmp_path, run_id="steer-fora-de-escopo",
                    hitl_steps="off")
    orch = Orchestrator(cfg, llm=MockClient(playbook=playbook))
    orch._steering = steer.SteeringQueue(orch.run_dir)
    steer.append_directive(
        orch.run_dir, "ataca http://fora-de-escopo.invalid/ tambem")

    state = orch.run()

    events = orch.audit.read_all()
    applied = [e for e in events if e.get("event") == "steering_directive_applied"]
    assert len(applied) == 1  # a diretiva FOI registrada normalmente

    # o Supervisor seguiu a diretiva e propos o comando - mas o MESMO Guard
    # de sempre bloqueou, exatamente como bloquearia sem nenhuma diretiva.
    guard_events = [e for e in events if e.get("event") == "guard"]
    assert len(guard_events) == 1
    assert guard_events[0]["verdict"] == "blocked"
    assert "fora-de-escopo.invalid" in guard_events[0]["reason"]

    # nenhum resultado de execucao real contra o alvo fora de escopo existe
    assert not any(e.get("event") == "tool_result"
                   and "fora-de-escopo.invalid" in json.dumps(e)
                   for e in events)
