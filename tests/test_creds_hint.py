"""
Fase 21 - --creds: credenciais CONHECIDAS do operador como DICA para o
executor propor auth_login/browser_login com os valores certos, em vez de
chutar - o problema real: sem isso, a IA nao tem nenhuma fonte de verdade
para as credenciais reais de uma aplicacao do proprio operador, e o fluxo
de HITL so aprova/nega o comando proposto, nunca o edita.

Cobre:
  - parsing (formato valido "usuario:senha", invalido sem ":", vazio);
  - a dica (``self._creds_hint``) aparece no PROMPT do executor quando
    fornecida, e NUNCA quando ausente;
  - a dica NUNCA e auto-aprovada: o comando que a IA propoe com as
    credenciais ainda passa pelo Guard/HITL normalmente (CAUTION);
  - redacao: se a dica (ou o comando devolvido pela IA) for logada em
    qualquer trilha, as credenciais saem redigidas (reaproveitando o
    regex ja existente de ``--user``/``--pass``);
  - CLI: ``--creds`` chega ate ``RunConfig.creds``.

Tudo mockado (sem rede).
"""
from __future__ import annotations

import json

from pentagent.llm import MockClient
from pentagent.orchestrator import Orchestrator, RunConfig
from pentagent.safety.redact import REDACTED, redact


class _CapturingMock(MockClient):
    """MockClient que tambem guarda o texto INTEGRAL do prompt do usuario
    (``MockClient.calls`` trunca em 400 chars, insuficiente para achar a
    dica de credenciais, que e anexada ao FINAL do prompt do executor)."""

    def __init__(self, playbook=None):
        super().__init__(playbook)
        self.full_user_prompts = []

    def chat(self, system: str, user: str, max_tokens: int = 1600) -> str:
        self.full_user_prompts.append(user)
        return super().chat(system, user, max_tokens)


def _playbook_uma_tarefa():
    return [
        {"role": "supervisor", "response":
            json.dumps({"action": "task", "phase": "test",
                        "objective": "testar login"})},
        {"role": "executor", "response":
            json.dumps({"tool": "none", "command": "",
                        "rationale": "so observando o prompt recebido",
                        "expected_evidence": ""})},
        {"role": "supervisor", "response": '{"action":"done"}'},
    ]


# --------------------------------------------------------------------------- #
# Parsing / aviso de formato invalido
def test_creds_valido_monta_a_dica():
    cfg = RunConfig(targets=["127.0.0.1"], scope_entries=["127.0.0.1"],
                    creds="admin:S3nh4Forte!")
    orch = Orchestrator(cfg, llm=MockClient())
    assert "CREDENCIAIS CONHECIDAS" in orch._creds_hint
    assert "--user admin" in orch._creds_hint
    assert "--pass S3nh4Forte!" in orch._creds_hint


def test_creds_ausente_nao_monta_dica():
    cfg = RunConfig(targets=["127.0.0.1"], scope_entries=["127.0.0.1"])
    orch = Orchestrator(cfg, llm=MockClient())
    assert orch._creds_hint == ""


def test_creds_formato_invalido_sem_dois_pontos_e_ignorado(capsys):
    cfg = RunConfig(targets=["127.0.0.1"], scope_entries=["127.0.0.1"],
                    creds="formato-sem-separador")
    orch = Orchestrator(cfg, llm=MockClient())
    assert orch._creds_hint == ""
    out = capsys.readouterr().out
    assert "AVISO" in out and "--creds ignorado" in out


def test_creds_senha_pode_conter_dois_pontos():
    """split(':', 1) - so o PRIMEIRO ':' separa usuario de senha."""
    cfg = RunConfig(targets=["127.0.0.1"], scope_entries=["127.0.0.1"],
                    creds="admin:senha:com:dois:pontos")
    orch = Orchestrator(cfg, llm=MockClient())
    assert "--user admin" in orch._creds_hint
    assert "--pass senha:com:dois:pontos" in orch._creds_hint


# --------------------------------------------------------------------------- #
# A dica chega de fato ao PROMPT do executor (nao so ao atributo interno)
def test_dica_de_creds_aparece_no_prompt_do_executor(tmp_path):
    client = _CapturingMock(playbook=_playbook_uma_tarefa())
    cfg = RunConfig(targets=["127.0.0.1"], scope_entries=["127.0.0.1"],
                    provider="mock", model="mock", mode="auto", max_steps=5,
                    runs_dir=tmp_path, run_id="creds-prompt",
                    creds="admin:hunter2")
    orch = Orchestrator(cfg, llm=client)
    orch.run()
    assert any("CREDENCIAIS CONHECIDAS" in p and "--pass hunter2" in p
              for p in client.full_user_prompts)


def test_sem_creds_prompt_do_executor_nao_menciona_credenciais(tmp_path):
    client = _CapturingMock(playbook=_playbook_uma_tarefa())
    cfg = RunConfig(targets=["127.0.0.1"], scope_entries=["127.0.0.1"],
                    provider="mock", model="mock", mode="auto", max_steps=5,
                    runs_dir=tmp_path, run_id="sem-creds-prompt")
    orch = Orchestrator(cfg, llm=client)
    orch.run()
    assert not any("CREDENCIAIS CONHECIDAS" in p for p in client.full_user_prompts)


# --------------------------------------------------------------------------- #
# A dica NUNCA e auto-aprovada: auth_login continua CAUTION + gate, mesmo
# com --creds fornecido (nao muda nenhuma regra do Guard).
def test_creds_nao_muda_classificacao_de_risco_do_auth_login():
    from pentagent.safety.guard import CAUTION, Guard
    from pentagent.safety.scope import Scope
    g = Guard(Scope(["127.0.0.1"]))
    d = g.evaluate("auth_login http://127.0.0.1/login --user admin --pass hunter2")
    assert d.verdict == CAUTION


# --------------------------------------------------------------------------- #
# Redacao: a dica e o comando devolvido pela IA saem redigidos se logados
def test_redact_cobre_a_dica_de_creds():
    cfg = RunConfig(targets=["127.0.0.1"], scope_entries=["127.0.0.1"],
                    creds="admin:S3nh4Forte!")
    orch = Orchestrator(cfg, llm=MockClient())
    red = redact(orch._creds_hint)
    assert "S3nh4Forte!" not in red
    assert "admin" not in red
    assert red.count(REDACTED) == 2


def test_redact_cobre_comando_auth_login_com_creds_do_operador():
    cmd = "auth_login http://127.0.0.1/login --user admin --pass S3nh4Forte!"
    red = redact(cmd)
    assert "S3nh4Forte!" not in red
    assert "--user " + REDACTED in red
    assert "--pass " + REDACTED in red


# --------------------------------------------------------------------------- #
# CLI: --creds chega ate RunConfig.creds
def test_cli_creds_chega_ate_runconfig():
    from pentagent.cli import build_parser
    args = build_parser().parse_args([
        "run", "--target", "127.0.0.1", "--creds", "admin:hunter2",
        "--mode", "dry",
    ])
    assert args.creds == "admin:hunter2"
