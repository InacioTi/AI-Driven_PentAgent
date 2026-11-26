"""
Fase 24/25 - barreiras deterministicas no encerramento do run e no retry.

Fase 24: o Supervisor (LLM) pode dizer "done" a qualquer momento, mas isso
NUNCA deve encerrar o run enquanto existir achado que ainda nao passou por
nenhuma tentativa de verificacao - o controller (deterministico) forca a
fase 'verify' antes de aceitar o encerramento, sujeita ao MESMO portao HITL
de qualquer outra fase (decisao humana sempre prevalece).

Fase 25: falhas repetidas na MESMA tarefa (fase+objetivo) escalam a nota
dada ao Supervisor em vez de repetir a mesma frase generica indefinidamente.

Tudo offline (MockClient), sem rede externa.
"""
from __future__ import annotations

from pentagent.llm import MockClient
from pentagent.memory import Finding
from pentagent.orchestrator import Orchestrator, RunConfig

TARGET = "http://127.0.0.1:1"


def _cfg(tmp_path, *, hitl_steps="off", run_id="ctl-test"):
    return RunConfig(targets=[TARGET], scope_entries=["127.0.0.1"],
                     provider="mock", model="demo", mode="dry", max_steps=10,
                     runs_dir=tmp_path, run_id=run_id,
                     pentest_type="web", hitl_steps=hitl_steps)


def _candidato(fid="f1"):
    return Finding(id=fid, title="SQLi refletido", severity="High",
                  target=TARGET, phase="exploit",
                  description="parametro id vulneravel",
                  evidence="erro de sintaxe SQL no corpo da resposta")


# --------------------------------------------------------------------------- #
# Fase 24: barreira de verificacao antes do done
def test_done_sem_achados_encerra_imediatamente(tmp_path):
    playbook = [{"role": "supervisor", "response": '{"action":"done"}'}]
    orch = Orchestrator(_cfg(tmp_path), llm=MockClient(playbook=playbook))
    orch._step()
    assert orch.state.done is True
    assert orch.state.stop_reason == "supervisor declarou conclusao"
    assert not any(e.get("event") == "controller_forca_verify"
                  for e in orch.audit.read_all())


def test_done_com_achado_pendente_forca_verify_em_vez_de_encerrar(tmp_path):
    playbook = [
        {"role": "supervisor", "response": '{"action":"done"}'},
        {"role": "verifier", "response":
            '{"baseline_command":"http_probe http://127.0.0.1:1/",'
            '"exploit_command":"http_probe http://127.0.0.1:1/?id=1",'
            '"rationale":"compara respostas","expected_difference":"erro SQL"}'},
    ]
    orch = Orchestrator(_cfg(tmp_path), llm=MockClient(playbook=playbook))
    f = _candidato()
    orch.state.findings.append(f)

    orch._step()

    # NAO encerrou - o controller interceptou o "done" e forcou a verificacao
    assert orch.state.done is False
    assert f.id in orch._verified_ids
    assert any(e.get("event") == "controller_forca_verify"
              for e in orch.audit.read_all())


def test_done_apos_verificacao_feita_encerra_normalmente(tmp_path):
    playbook = [
        {"role": "supervisor", "response": '{"action":"done"}'},
        {"role": "verifier", "response":
            '{"baseline_command":"http_probe http://127.0.0.1:1/",'
            '"exploit_command":"http_probe http://127.0.0.1:1/?id=1",'
            '"rationale":"compara respostas","expected_difference":"erro SQL"}'},
        {"role": "supervisor", "response": '{"action":"done"}'},
    ]
    orch = Orchestrator(_cfg(tmp_path), llm=MockClient(playbook=playbook))
    orch.state.findings.append(_candidato())

    orch._step()  # done interceptado -> forca verify
    assert orch.state.done is False

    orch._step()  # agora nao ha mais achado pendente de verificacao -> encerra
    assert orch.state.done is True
    assert orch.state.stop_reason == "supervisor declarou conclusao"


def test_operador_pode_recusar_verificacao_forcada_e_run_encerra(tmp_path):
    def approver(kind, key, what):
        return key != "verify"  # recusa SO a fase 'verify'; aprova as demais

    playbook = [{"role": "supervisor", "response": '{"action":"done"}'}]
    orch = Orchestrator(_cfg(tmp_path, hitl_steps="phase"),
                        llm=MockClient(playbook=playbook), approver=approver)
    orch.state.findings.append(_candidato())

    orch._step()

    assert orch.state.done is True
    assert "recusada pelo operador" in orch.state.stop_reason


# --------------------------------------------------------------------------- #
# Fase 25: retry estruturado por falha repetida
def test_apply_retry_note_escalona_a_cada_falha_repetida(tmp_path):
    orch = Orchestrator(_cfg(tmp_path), llm=MockClient(playbook=[]))
    phase, objective = "exploit", "testar injecao em ?id="

    orch.state.add_history(1, phase, objective, "sqlmap ...", "falha", "bloqueado pelo WAF")
    note1 = orch._apply_retry_note(2, phase, objective)
    assert "proponha outra estrategia" in note1

    orch.state.add_history(2, phase, objective, "sqlmap ...", "falha", "bloqueado pelo WAF")
    note2 = orch._apply_retry_note(3, phase, objective)
    assert "VARIANTE CONCRETA" in note2

    orch.state.add_history(3, phase, objective, "sqlmap ...", "falha", "bloqueado pelo WAF")
    note3 = orch._apply_retry_note(4, phase, objective)
    assert "Mude de categoria" in note3
    assert any(e.get("event") == "retry_escalation" for e in orch.audit.read_all())


def test_apply_retry_note_reseta_streak_quando_tarefa_muda(tmp_path):
    orch = Orchestrator(_cfg(tmp_path), llm=MockClient(playbook=[]))
    orch.state.add_history(1, "exploit", "tarefa A", "cmd", "falha", "erro")
    orch._apply_retry_note(2, "exploit", "tarefa A")
    assert orch._failure_streak.get("exploit:tarefa A"[:40]) or \
          orch._failure_streak.get("exploit:tarefa A")

    # tarefa diferente -> sem nota de retry, streak da tarefa anterior preservado
    note = orch._apply_retry_note(3, "exploit", "tarefa B completamente distinta")
    assert note == "tarefa B completamente distinta"
