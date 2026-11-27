"""
Fase 26 - orcamento de passos adaptativo, bounded e deterministico.

O teto PRINCIPAL continua sendo --max-steps. A UNICA extensao concedida e
para deixar a barreira de verificacao forcada da Fase 29 (_accept_done)
terminar o que ja comecou: se o teto normal e atingido mas ainda existe
achado nunca verificado, o controller concede ate
`max_steps_verify_extension` passos extras - nunca para exploracao nova,
e sempre com um limite rigido (nunca cresce sem fim). Tudo offline
(MockClient), sem rede externa.
"""
from __future__ import annotations

from pentagent.llm import MockClient
from pentagent.memory import Finding
from pentagent.orchestrator import Orchestrator, RunConfig

TARGET = "http://127.0.0.1:1"


def _cfg(tmp_path, *, max_steps, extension=3, exploit_extension=3,
        run_id="orc-test"):
    return RunConfig(targets=[TARGET], scope_entries=["127.0.0.1"],
                     provider="mock", model="demo", mode="dry",
                     max_steps=max_steps, max_steps_verify_extension=extension,
                     max_steps_exploit_extension=exploit_extension,
                     runs_dir=tmp_path, run_id=run_id, pentest_type="web",
                     hitl_steps="off")


def _candidato(fid="f1"):
    return Finding(id=fid, title="SQLi refletido", severity="High",
                  target=TARGET, phase="exploit",
                  description="parametro id vulneravel",
                  evidence="erro de sintaxe SQL no corpo da resposta")


def _confirmado(fid="f1"):
    f = _candidato(fid)
    f.status = "confirmado"
    return f


def test_sem_achado_pendente_para_exatamente_no_teto_normal(tmp_path):
    playbook = [{"role": "supervisor", "response":
                '{"action":"task","phase":"recon","objective":"recon"}'}] * 2
    orch = Orchestrator(_cfg(tmp_path, max_steps=2), llm=MockClient(playbook=playbook))
    assert orch._budget_exhausted() is False
    orch.state.steps_done = 2
    assert orch._budget_exhausted() is True
    assert orch._verify_extension_used == 0


def test_com_achado_pendente_concede_extensao_bounded(tmp_path):
    orch = Orchestrator(_cfg(tmp_path, max_steps=2, extension=3),
                        llm=MockClient(playbook=[]))
    orch.state.findings.append(_candidato())
    orch.state.steps_done = 2  # bateu o teto normal

    # as 3 primeiras checagens concedem extensao (achado ainda nao verificado)
    assert orch._budget_exhausted() is False
    assert orch._budget_exhausted() is False
    assert orch._budget_exhausted() is False
    assert orch._verify_extension_used == 3
    # a 4a esgota a extensao -> encerra de qualquer forma
    assert orch._budget_exhausted() is True


def test_extensao_para_assim_que_achado_e_verificado(tmp_path):
    orch = Orchestrator(_cfg(tmp_path, max_steps=2, extension=3),
                        llm=MockClient(playbook=[]))
    f = _candidato()
    orch.state.findings.append(f)
    orch.state.steps_done = 2

    assert orch._budget_exhausted() is False  # concede 1a extensao
    orch._verified_ids.add(f.id)  # verificacao "aconteceu" nesse meio tempo
    assert orch._budget_exhausted() is True  # nao ha mais pendente -> para ja
    assert orch._verify_extension_used == 1  # nao gastou as 3 todas


# --------------------------------------------------------------------------- #
# Fase 29: extensao de EXPLORACAO pos-confirmacao (pool separado do de
# verificacao acima) - achado da auditoria 2026-11-27: o agente ACHA e
# CONFIRMA mas nunca FECHA (converte em flag/impacto mais profundo).
def test_achado_ja_confirmado_tambem_ganha_extensao_bounded(tmp_path):
    orch = Orchestrator(_cfg(tmp_path, max_steps=2, exploit_extension=3),
                        llm=MockClient(playbook=[]))
    orch.state.findings.append(_confirmado())
    orch.state.steps_done = 2  # bateu o teto normal, achado ja confirmado

    # sem achado pendente de VERIFICAR (ja confirmado) -> cai na extensao
    # de EXPLORACAO, tambem bounded
    assert orch._budget_exhausted() is False
    assert orch._budget_exhausted() is False
    assert orch._budget_exhausted() is False
    assert orch._verify_extension_used == 0  # pool de verificacao intocado
    assert orch._exploit_extension_used == 3
    # a 4a esgota a extensao de exploracao -> encerra de qualquer forma
    assert orch._budget_exhausted() is True


def test_extensao_de_exploracao_para_assim_que_run_e_declarado_concluido(tmp_path):
    orch = Orchestrator(_cfg(tmp_path, max_steps=2, exploit_extension=3),
                        llm=MockClient(playbook=[]))
    orch.state.findings.append(_confirmado())
    orch.state.steps_done = 2

    assert orch._budget_exhausted() is False  # concede 1a extensao
    orch.state.done = True  # Supervisor declarou o run concluido nesse meio tempo
    assert orch._budget_exhausted() is True  # ja concluido -> nao estende mais
    assert orch._exploit_extension_used == 1  # nao gastou as 3 todas


def test_extensao_de_exploracao_nunca_soma_com_a_de_verificacao(tmp_path):
    """Um achado nao-verificado SEMPRE usa o pool de verificacao primeiro -
    a extensao de exploracao so entra quando NAO ha mais nada pendente de
    verificar (os dois pools nunca sao gastos ao mesmo tempo no mesmo achado)."""
    orch = Orchestrator(_cfg(tmp_path, max_steps=2, extension=2,
                            exploit_extension=2),
                        llm=MockClient(playbook=[]))
    pendente = _candidato("f1")
    confirmado = _confirmado("f2")
    orch.state.findings.extend([pendente, confirmado])
    orch.state.steps_done = 2

    # achado f1 ainda pendente de verificacao -> consome o pool de
    # VERIFICACAO primeiro, mesmo com f2 ja confirmado
    assert orch._budget_exhausted() is False
    assert orch._budget_exhausted() is False
    assert orch._verify_extension_used == 2
    assert orch._exploit_extension_used == 0
    # pool de verificacao esgotado -> encerra (f2 confirmado nao basta pra
    # abrir o pool de exploracao enquanto f1 segue pendente de verificar)
    assert orch._budget_exhausted() is True
    assert orch._exploit_extension_used == 0


def test_run_completo_usa_extensao_para_nao_perder_achado_pendente(tmp_path):
    """Reproduz o cenario real: o teto normal e atingido no MESMO passo em
    que o Supervisor finalmente diz 'done' com achado nao verificado - sem
    a extensao, o loop nem chamaria _step() de novo e o achado ficaria para
    sempre como 'candidato' sem nenhuma tentativa de verificacao."""
    playbook = [
        {"role": "supervisor", "response": '{"action":"done"}'},
        {"role": "verifier", "response":
            '{"baseline_command":"http_probe http://127.0.0.1:1/",'
            '"exploit_command":"http_probe http://127.0.0.1:1/?id=1",'
            '"rationale":"compara respostas","expected_difference":"erro SQL"}'},
    ]
    orch = Orchestrator(_cfg(tmp_path, max_steps=1, extension=3),
                        llm=MockClient(playbook=playbook))
    orch.state.findings.append(_candidato())
    orch.state.steps_done = 1  # ja no teto normal ANTES do loop comecar

    state = orch.run()

    assert state.done is True
    assert "f1" in orch._verified_ids, (
        "o achado deveria ter recebido PELO MENOS uma tentativa de "
        "verificacao, mesmo com o teto normal ja atingido")
