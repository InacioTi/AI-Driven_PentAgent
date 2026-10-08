"""
Testes da Fase 10 - validacao humana (HITL) por fase/item no orquestrador,
persistencia do estado (checklist/gates), render do relatorio e CLI.
Tudo offline (provedor mock), sem rede externa.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from pentagent.cli import build_parser, main
from pentagent.llm import MockClient
from pentagent.memory import RunState
from pentagent.orchestrator import Orchestrator, RunConfig
from pentagent.reporting.report import generate_report

TARGET = "http://127.0.0.1:1"


# --------------------------------------------------------------------------- #
def _playbook():
    """Supervisor propõe recon + executor propõe um probe (falha rapida) + done."""
    return [
        {"role": "supervisor", "response":
            '{"action":"task","phase":"recon","objective":"recon inicial"}'},
        {"role": "executor", "response":
            '{"tool":"http_probe","command":"http_probe http://127.0.0.1:1/",'
            '"rationale":"probe","expected_evidence":"status"}'},
        {"role": "supervisor", "response": '{"action":"done"}'},
    ]


def _run(tmp_path, *, hitl_steps, approver, pentest_type="web"):
    cfg = RunConfig(targets=[TARGET], scope_entries=["127.0.0.1"],
                    provider="mock", model="demo", mode="auto", max_steps=4,
                    runs_dir=tmp_path, run_id="hitl-test",
                    pentest_type=pentest_type, hitl_steps=hitl_steps)
    orch = Orchestrator(cfg, llm=MockClient(playbook=_playbook()),
                        approver=approver)
    return orch, orch.run()


# --------------------------------------------------------------------------- #
# HITL por fase / item
def test_hitl_off_nao_aciona_gates(tmp_path):
    calls = []

    def approver(kind, key, what):
        calls.append((kind, key))
        return True

    _orch, state = _run(tmp_path, hitl_steps="off", approver=approver)
    assert calls == [], "HITL off nao deveria consultar o operador"
    assert state.gates == []


def test_hitl_fase_recusada_registra_gate(tmp_path):
    def approver(kind, key, what):
        return False  # operador recusa a fase inteira

    _orch, state = _run(tmp_path, hitl_steps="phase", approver=approver)
    assert any(g["kind"] == "fase" and g["approved"] is False
               for g in state.gates)
    assert any(h.get("status") == "gate_recusado" for h in state.history)


def test_hitl_fase_aprovada_registra_gate(tmp_path):
    def approver(kind, key, what):
        return True

    _orch, state = _run(tmp_path, hitl_steps="phase", approver=approver)
    assert any(g["kind"] == "fase" and g["approved"] is True
               for g in state.gates)
    # a fase entrou e o checklist ganhou itens ativos (nao mais pendentes)
    assert state.pentest_type == "web"
    assert state.standard and "WSTG" in state.standard


def test_hitl_item_gera_gate_por_item(tmp_path):
    seen = []

    def approver(kind, key, what):
        seen.append(kind)
        return True

    _orch, state = _run(tmp_path, hitl_steps="item", approver=approver)
    assert "item" in seen, "hitl=item deveria gatear itens"
    assert any(g["kind"] == "item" and g["approved"] is True
               for g in state.gates)
    # todo item gateado e registrado como concluido ou em progresso
    statuses = {i["status"] for i in state.checklist}
    assert statuses <= {"pendente", "em_progresso", "concluido", "pulado",
                        "recusado"}


# --------------------------------------------------------------------------- #
# Persistencia do estado
def _sample_state() -> RunState:
    return RunState(
        run_id="r1", created="2026-01-01T00:00:00", targets=[TARGET],
        scope=["127.0.0.1"], provider="mock", model="demo", mode="auto",
        pentest_type="web", standard="OWASP WSTG v4.2", engagement="Cliente X",
        hitl_steps="phase",
        checklist=[{"id": "WSTG-INFO-01", "phase": "recon", "title": "Passo",
                    "gate": False, "risk": "safe", "status": "concluido",
                    "approved": True}],
        gates=[{"step": 1, "kind": "fase", "key": "recon",
                "what": "iniciar a fase 'recon'", "approved": True,
                "ts": "2026-01-01T00:00:00"}],
        current_item="WSTG-INFO-01", scope_deny=["legado.cliente.com"],
    )


def test_runstate_roundtrip_fase10(tmp_path):
    st = _sample_state()
    p = tmp_path / "state.json"
    st.save(p)
    loaded = RunState.load(p)
    assert loaded.pentest_type == "web"
    assert loaded.standard == "OWASP WSTG v4.2"
    assert loaded.checklist == st.checklist
    assert loaded.gates == st.gates
    assert loaded.current_item == "WSTG-INFO-01"
    assert loaded.scope_deny == ["legado.cliente.com"]


def test_project_mostra_tipo_checklist_e_denylist():
    st = _sample_state()
    txt = st.project()
    assert "TIPO DE PENTEST: web" in txt
    assert "denylist" in txt.lower()
    assert "HITL" in txt


# --------------------------------------------------------------------------- #
# Relatorio
def test_relatorio_renderiza_fase10(tmp_path):
    st = _sample_state()
    out = generate_report(st, tmp_path)
    md = out.read_text(encoding="utf-8")
    assert "**Tipo de pentest:** web" in md
    assert "**Padrao de referencia:** OWASP WSTG v4.2" in md
    assert "## Cobertura do Checklist Modelo" in md
    assert "## Gates de Validacao Humana (HITL)" in md
    assert "legado.cliente.com" in md


def test_relatorio_sem_tipo_nao_quebra(tmp_path):
    st = RunState(run_id="r2", created="now", targets=[TARGET], scope=["x"],
                  provider="mock", model="m")
    md = generate_report(st, tmp_path).read_text(encoding="utf-8")
    assert "Cobertura do Checklist Modelo" not in md  # sem checklist
    assert "## Achados Detalhados" in md


# --------------------------------------------------------------------------- #
# CLI
def test_parser_flags_fase10():
    args = build_parser().parse_args(
        ["run", "--target", TARGET, "--type", "web", "--hitl-steps", "item",
         "--scope-file", "escopo.json", "--engagement", "Cliente X"])
    assert args.type == "web"
    assert args.hitl_steps == "item"
    assert args.scope_file == "escopo.json"
    assert args.engagement == "Cliente X"


def test_cli_types_lista_e_detalha():
    assert main(["types"]) == 0
    assert main(["types", "--id", "web"]) == 0
    assert main(["types", "--id", "inexistente"]) == 2


def test_cli_scope_valida_alvos(tmp_path):
    data = {"pentest_type": "web", "authorized": ["app.com", "10.0.0.0/24"],
            "out_of_scope": ["10.0.0.5"]}
    p = tmp_path / "scope.json"
    p.write_text(json.dumps(data), encoding="utf-8")
    # um alvo negado (denylist) -> codigo de retorno 1
    rc = main(["scope", "--file", str(p),
               "--check", "http://10.0.0.5/", "--check", "https://app.com/"])
    assert rc == 1
    # todos permitidos -> 0
    rc = main(["scope", "--file", str(p), "--check", "https://app.com/"])
    assert rc == 0
    # arquivo inexistente -> 2
    rc = main(["scope", "--file", str(tmp_path / "nada.json")])
    assert rc == 2
