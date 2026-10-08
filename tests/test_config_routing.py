"""
Testes do roteamento de modelo por papel (Fase 1).

Cobrem a precedencia env > roles.yaml > default CLI, a construcao de um
cliente LLM por papel e a propagacao do provider/model correto na auditoria
do orquestrador.
"""
from __future__ import annotations

import json
from pathlib import Path

from pentagent import config as role_config
from pentagent.llm import MockClient
from pentagent.orchestrator import Orchestrator, RunConfig
from pentagent.safety.audit import AuditLog


def _write_roles(tmp_path: Path, text: str) -> Path:
    p = tmp_path / "roles.yaml"
    p.write_text(text, encoding="utf-8")
    return p


ROLES_YAML = """\
supervisor:
  provider: anthropic
  model: claude-opus-5.5
executor:
  provider: openrouter
  model: deepseek/deepseek-v4.1-flash
synth:
  provider: openrouter
  model: deepseek/deepseek-v4.1-flash
"""


def test_defaults_quando_sem_config(tmp_path, monkeypatch):
    # garante que nenhuma env var de papel interfira
    for role in role_config.ROLES:
        monkeypatch.delenv(f"PENTAGENT_PROVIDER_{role.upper()}", raising=False)
        monkeypatch.delenv(f"PENTAGENT_MODEL_{role.upper()}", raising=False)
    mapping = role_config.resolve_all("ollama", "llama3.2",
                                      roles_path=tmp_path / "nao-existe.yaml")
    assert all(mapping[r] == ("ollama", "llama3.2") for r in role_config.ROLES)


def test_roles_yaml_tem_precedencia_sobre_default(tmp_path, monkeypatch):
    for role in role_config.ROLES:
        monkeypatch.delenv(f"PENTAGENT_PROVIDER_{role.upper()}", raising=False)
        monkeypatch.delenv(f"PENTAGENT_MODEL_{role.upper()}", raising=False)
    path = _write_roles(tmp_path, ROLES_YAML)
    mapping = role_config.resolve_all("ollama", "llama3.2", roles_path=path)
    assert mapping["supervisor"] == ("anthropic", "claude-opus-5.5")
    assert mapping["executor"] == ("openrouter", "deepseek/deepseek-v4.1-flash")
    # verifier nao esta no yaml -> default CLI
    assert mapping["verifier"] == ("ollama", "llama3.2")


def test_env_tem_precedencia_sobre_yaml(tmp_path, monkeypatch):
    path = _write_roles(tmp_path, ROLES_YAML)
    monkeypatch.setenv("PENTAGENT_PROVIDER_SUPERVISOR", "openai")
    monkeypatch.setenv("PENTAGENT_MODEL_SUPERVISOR", "gpt-5.5")
    mapping = role_config.resolve_all("ollama", "llama3.2", roles_path=path)
    assert mapping["supervisor"] == ("openai", "gpt-5.5")
    # demais papeis seguem o yaml
    assert mapping["executor"] == ("openrouter", "deepseek/deepseek-v4.1-flash")


def test_env_parcial_completa_com_yaml(tmp_path, monkeypatch):
    path = _write_roles(tmp_path, ROLES_YAML)
    # so o model vem do env; provider deve vir do yaml
    monkeypatch.setenv("PENTAGENT_MODEL_SUPERVISOR", "claude-opus-5.6")
    monkeypatch.delenv("PENTAGENT_PROVIDER_SUPERVISOR", raising=False)
    mapping = role_config.resolve_all("ollama", "llama3.2", roles_path=path)
    assert mapping["supervisor"] == ("anthropic", "claude-opus-5.6")


def test_build_clients_reutiliza_iguais(tmp_path):
    path = _write_roles(tmp_path, ROLES_YAML)
    clients = role_config.build_clients(
        "ollama", "llama3.2", roles_path=path)
    # executor e synth compartilham o mesmo provider/modelo -> mesmo cliente
    assert clients["executor"] is clients["synth"]
    # supervisor usa outro modelo -> cliente distinto
    assert clients["supervisor"] is not clients["executor"]
    assert clients["supervisor"].provider == "anthropic"
    assert clients["executor"].model == "deepseek/deepseek-v4.1-flash"


# --------------------------------------------------------------------------- #
def test_orchestrator_audita_provider_por_papel(tmp_path):
    """O audit.jsonl deve registrar o provider/model de cada papel."""
    sup = MockClient(playbook=[])
    # clientes distintos por papel, com atributos provider/model
    class _Fake(MockClient):
        def __init__(self, provider, model, playbook=None):
            super().__init__(playbook=playbook)
            self.provider = provider
            self.model = model

    clients = {
        "supervisor": _Fake("anthropic", "claude-opus-5.5"),
        "executor": _Fake("openrouter", "deepseek-v4.1-flash"),
        "synth": _Fake("openrouter", "deepseek-v4.1-flash"),
        "verifier": _Fake("anthropic", "claude-sonnet-5.5"),
    }
    assert sup is not None
    cfg = RunConfig(targets=["http://127.0.0.1:1"], scope_entries=["127.0.0.1"],
                    provider="ollama", model="llama3.2", mode="dry",
                    max_steps=1, runs_dir=tmp_path, run_id="route-test")
    orch = Orchestrator(cfg, clients=clients)
    assert orch.role_meta["supervisor"] == ("anthropic", "claude-opus-5.5")
    assert orch.role_meta["executor"] == ("openrouter", "deepseek-v4.1-flash")
    assert orch.llm is orch.clients["supervisor"]

    # dispara uma decisao do supervisor (dry, sem execucao)
    clients["supervisor"].playbook = [
        {"role": "supervisor", "response": json.dumps(
            {"action": "task", "phase": "recon", "objective": "x"})}
    ]
    orch._step()
    events = AuditLog(orch.run_dir).read_all()
    sup_calls = [e for e in events if e.get("event") == "llm_call"
                 and e.get("role") == "supervisor"]
    assert sup_calls and sup_calls[0]["provider"] == "anthropic"
    assert sup_calls[0]["model"] == "claude-opus-5.5"


def test_orchestrator_llm_unico_aplica_a_todos(tmp_path):
    """Injecao de um unico cliente (mock) mantem comportamento legado."""
    mock = MockClient(playbook=[])
    cfg = RunConfig(targets=["http://127.0.0.1:1"], scope_entries=["127.0.0.1"],
                    provider="mock", model="mock", mode="dry",
                    max_steps=1, runs_dir=tmp_path, run_id="route-single")
    orch = Orchestrator(cfg, llm=mock)
    assert all(c is mock for c in orch.clients.values())
