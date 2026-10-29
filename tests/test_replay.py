"""
Testes do REPLAY de um run salvo (Fase 21) - pentagent/reporting/replay.py
e o comando `pentagent replay` (pentagent/cli.py).

Resolve o item "Itens menores" do README ("replay de run (state.json)").
Diferente de `retest` (que RE-EXECUTA achados contra o alvo real), replay
e SO LEITURA: reconstroi a timeline a partir de state.json + audit.jsonl
sem executar nenhum comando, sem Guard, sem rede.
"""
from __future__ import annotations

import json

import pytest

from pentagent.cli import build_parser, cmd_replay
from pentagent.llm import MockClient
from pentagent.orchestrator import Orchestrator, RunConfig
from pentagent.reporting.replay import load_replay


def _run_simples(tmp_path, run_id="replay-x"):
    playbook = [
        {"role": "supervisor", "response": json.dumps(
            {"action": "task", "phase": "test", "objective": "probe inicial"})},
        {"role": "executor", "response": json.dumps(
            {"tool": "http_probe", "command": "http_probe http://127.0.0.1:1/",
             "rationale": "x", "expected_evidence": "y"})},
        {"role": "supervisor", "response": '{"action":"done"}'},
    ]
    cfg = RunConfig(targets=["127.0.0.1"], scope_entries=["127.0.0.1"],
                    provider="mock", model="mock", mode="auto", max_steps=5,
                    runs_dir=tmp_path, run_id=run_id)
    orch = Orchestrator(cfg, llm=MockClient(playbook=playbook))
    orch.run()
    return orch


# --------------------------------------------------------------------------- #
# pentagent.reporting.replay
def test_load_replay_sem_state_json_lanca_filenotfound(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_replay(tmp_path)


def test_load_replay_reconstroi_timeline_com_guard_e_execucao(tmp_path):
    orch = _run_simples(tmp_path)
    result = load_replay(orch.run_dir)
    assert result.run_id == "replay-x"
    assert result.targets == ["127.0.0.1"]
    assert result.steps_done == 1
    assert result.done is True
    assert len(result.steps) == 1
    step = result.steps[0]
    assert step.step == 1
    assert step.phase == "test"
    assert step.objective == "probe inicial"
    assert step.command == "http_probe http://127.0.0.1:1/"
    assert step.status == "ok"
    assert step.guard_verdict == "safe"
    assert step.guard_approved is True
    assert step.exit_code == 0
    assert step.duration_s is not None


def test_load_replay_funciona_sem_audit_jsonl(tmp_path):
    """replay nunca EXIGE audit.jsonl - so enriquece quando presente."""
    orch = _run_simples(tmp_path, run_id="replay-sem-audit")
    (orch.run_dir / "audit.jsonl").unlink()
    result = load_replay(orch.run_dir)
    assert len(result.steps) == 1
    step = result.steps[0]
    assert step.command == "http_probe http://127.0.0.1:1/"
    assert step.guard_verdict == ""  # sem audit.jsonl, sem enriquecimento
    assert step.exit_code is None


def test_load_replay_nao_executa_nada_mesmo_com_comando_caution(tmp_path):
    """Garantia central do replay: SO LEITURA, nunca reexecuta/avalia Guard."""
    playbook = [
        {"role": "supervisor", "response": json.dumps(
            {"action": "task", "phase": "test", "objective": "scan"})},
        {"role": "executor", "response": json.dumps(
            {"tool": "nikto", "command": "nikto -h http://127.0.0.1",
             "rationale": "x", "expected_evidence": "y"})},
        {"role": "supervisor", "response": '{"action":"done"}'},
    ]
    cfg = RunConfig(targets=["127.0.0.1"], scope_entries=["127.0.0.1"],
                    provider="mock", model="mock", mode="dry", max_steps=5,
                    runs_dir=tmp_path, run_id="replay-caution")
    orch = Orchestrator(cfg, llm=MockClient(playbook=playbook))
    orch.run()
    result = load_replay(orch.run_dir)
    assert len(result.steps) == 1
    # load_replay so leu o que ja estava salvo - nenhuma chamada nova ao Guard
    # ou dispatch acontece aqui (nao ha subprocess/rede nesta funcao).
    assert result.steps[0].command == "nikto -h http://127.0.0.1"


def test_to_dict_serializa_para_json(tmp_path):
    orch = _run_simples(tmp_path, run_id="replay-dict")
    result = load_replay(orch.run_dir)
    d = result.to_dict()
    assert json.dumps(d)  # nao lanca - tudo serializavel


# --------------------------------------------------------------------------- #
# comando `pentagent replay`
class _Args:
    def __init__(self, **kw):
        self.__dict__.update(kw)


def test_cmd_replay_run_dir_inexistente_retorna_2(tmp_path, capsys):
    rc = cmd_replay(_Args(run_dir=str(tmp_path / "nao-existe"), json=False, step=0))
    assert rc == 2
    assert "nao encontrado" in capsys.readouterr().out


def test_cmd_replay_json_imprime_estrutura_valida(tmp_path, capsys):
    orch = _run_simples(tmp_path, run_id="replay-cli-json")
    capsys.readouterr()  # descarta a saida do orch.run() em si
    rc = cmd_replay(_Args(run_dir=str(orch.run_dir), json=True, step=0))
    assert rc == 0
    out = capsys.readouterr().out
    parsed = json.loads(out)
    assert parsed["run_id"] == "replay-cli-json"
    assert len(parsed["steps"]) == 1


def test_cmd_replay_console_mostra_passo_e_nao_quebra_com_colchetes_na_fase(
    tmp_path, capsys
):
    """Fase/objetivo sao texto do LLM - colchetes literais nao podem ser
    engolidos pela marcacao de estilo do Rich (bug pego manualmente nesta
    Fase - corrigido escapando com rich.markup.escape antes de interpolar)."""
    orch = _run_simples(tmp_path, run_id="replay-cli-console")
    rc = cmd_replay(_Args(run_dir=str(orch.run_dir), json=False, step=0))
    assert rc == 0
    out = capsys.readouterr().out
    assert "[test]" in out
    assert "probe inicial" in out
    assert "http_probe http://127.0.0.1:1/" in out


def test_cmd_replay_step_filtra_um_unico_passo(tmp_path, capsys):
    orch = _run_simples(tmp_path, run_id="replay-cli-step")
    rc = cmd_replay(_Args(run_dir=str(orch.run_dir), json=False, step=1))
    assert rc == 0
    assert "#1" in capsys.readouterr().out


def test_cmd_replay_step_inexistente_retorna_2(tmp_path, capsys):
    orch = _run_simples(tmp_path, run_id="replay-cli-step-ausente")
    rc = cmd_replay(_Args(run_dir=str(orch.run_dir), json=False, step=99))
    assert rc == 2
    assert "nao encontrado" in capsys.readouterr().out


def test_parser_aceita_subcomando_replay():
    args = build_parser().parse_args(["replay", "--run-dir", "/tmp/x"])
    assert args.cmd == "replay"
    assert args.run_dir == "/tmp/x"
    assert args.json is False
    assert args.step == 0
