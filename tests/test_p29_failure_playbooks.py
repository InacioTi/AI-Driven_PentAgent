"""
Fase 29 - biblioteca deterministica de RECUPERACAO por categoria de FALHA DE
FERRAMENTA (achado da auditoria de arquitetura, 2026-11-27), e sua integracao
com o retry estruturado (Fase 25).

Complementa a Fase 27 (`pentagent.knowledge.techniques`, variantes por
classe de VULNERABILIDADE): aqui a categoria e sobre a FALHA em si -
"ferramenta de recon rodou e nao achou nada", "autenticacao bloqueada",
"bloqueio ativo (WAF/rate-limit)" - casos que o retry estruturado da Fase
25 nao cobria (o mais comum, "recon sem resultado", nem sequer disparava o
mecanismo, porque a ferramenta retorna status "ok").
"""
from __future__ import annotations

from pentagent.knowledge import failure_playbooks as fp
from pentagent.llm import MockClient
from pentagent.orchestrator import Orchestrator, RunConfig

TARGET = "http://127.0.0.1:1"


def _cfg(tmp_path, run_id="fp-test"):
    return RunConfig(targets=[TARGET], scope_entries=["127.0.0.1"],
                     provider="mock", model="demo", mode="dry", max_steps=10,
                     runs_dir=tmp_path, run_id=run_id, pentest_type="web",
                     hitl_steps="off")


# --------------------------------------------------------------------------- #
# Biblioteca em si
def test_is_zero_result_signal_reconhece_as_3_assinaturas_reais():
    assert fp.is_zero_result_signal(
        "ok", "dirfuzz http://x", "nenhum caminho encontrado (404 para todos)")
    assert fp.is_zero_result_signal(
        "ok", "inject_fuzz --param id", "  nenhum indicio encontrado")
    assert fp.is_zero_result_signal(
        "ok", "form_probe http://x",
        "http://x -> HTTP 200 | nenhum formulario encontrado")


def test_is_zero_result_signal_ignora_ferramenta_fora_de_recon_tools():
    """Saida vazia de uma ferramenta que NAO e de recon nao deve disparar -
    o texto bater por acaso nao basta."""
    assert not fp.is_zero_result_signal(
        "ok", "bin_strings /tmp/a.bin", "nenhum caminho encontrado")


def test_is_zero_result_signal_exige_a_assinatura_exata():
    assert not fp.is_zero_result_signal(
        "ok", "dirfuzz http://x", "3 caminhos encontrados")


def test_resolve_failure_category_recon_sem_resultado():
    assert fp.resolve_failure_category(
        "ok", "dirfuzz http://x", "nenhum caminho encontrado") == \
        fp.RECON_SEM_RESULTADO


def test_resolve_failure_category_autenticacao_bloqueada():
    assert fp.resolve_failure_category(
        "falha", "auth_login --user admin --pass admin", "credenciais invalidas") == \
        fp.AUTENTICACAO_BLOQUEADA


def test_resolve_failure_category_bloqueio_ativo_por_status():
    assert fp.resolve_failure_category("bloqueado", "dirfuzz http://x", "") == \
        fp.BLOQUEIO_ATIVO


def test_resolve_failure_category_bloqueio_ativo_por_codigo_http_no_texto():
    assert fp.resolve_failure_category(
        "ok", "http_request get http://x/admin", "resposta: HTTP 429 Too Many Requests") == \
        fp.BLOQUEIO_ATIVO


def test_resolve_failure_category_nenhuma_categoria_retorna_none():
    assert fp.resolve_failure_category("falha", "nmap -p-", "timeout generico") is None


def test_next_action_pula_o_que_ja_foi_sugerido():
    primeira = fp.next_action(fp.RECON_SEM_RESULTADO, "")
    assert primeira == fp.PLAYBOOKS[fp.RECON_SEM_RESULTADO][0]
    segunda = fp.next_action(fp.RECON_SEM_RESULTADO, primeira)
    assert segunda is not None and segunda != primeira


def test_next_action_none_quando_todas_tentadas():
    tudo = " ".join(fp.PLAYBOOKS[fp.BLOQUEIO_ATIVO])
    assert fp.next_action(fp.BLOQUEIO_ATIVO, tudo) is None


def test_next_action_categoria_desconhecida_retorna_none():
    assert fp.next_action("categoria-que-nao-existe", "") is None


def test_category_label_legivel():
    assert fp.category_label(fp.RECON_SEM_RESULTADO) == "Recon sem resultado"
    assert fp.category_label("outra") == "Outra"


# --------------------------------------------------------------------------- #
# Integracao com o retry estruturado (Fase 25/29)
def test_recon_sem_resultado_dispara_retry_mesmo_com_status_ok(tmp_path):
    """O caso mais importante: ANTES da Fase 29, status 'ok' NUNCA disparava
    nenhuma nota de retry - uma ferramenta de recon que roda sem achar nada
    podia ser repetida indefinidamente sem nenhuma sugestao de mudar de
    abordagem."""
    orch = Orchestrator(_cfg(tmp_path), llm=MockClient(playbook=[]))
    phase, objective = "enumerate", "mapear caminhos do alvo"

    orch.state.add_history(1, phase, objective, "dirfuzz http://127.0.0.1:1",
                           "ok", "nenhum caminho encontrado (404 para todos)")
    note1 = orch._apply_retry_note(2, phase, objective)
    assert "proponha outra estrategia" in note1

    orch.state.add_history(2, phase, objective, "dirfuzz http://127.0.0.1:1",
                           "ok", "nenhum caminho encontrado (404 para todos)")
    note2 = orch._apply_retry_note(3, phase, objective)
    assert "acao de recuperacao (Recon sem resultado)" in note2
    assert any(a in note2 for a in fp.PLAYBOOKS[fp.RECON_SEM_RESULTADO])


def test_autenticacao_bloqueada_sugere_acao_de_recuperacao(tmp_path):
    orch = Orchestrator(_cfg(tmp_path), llm=MockClient(playbook=[]))
    phase, objective = "exploit", "autenticar no painel admin"

    orch.state.add_history(1, phase, objective,
                           "auth_login --user admin --pass admin",
                           "falha", "credenciais invalidas")
    orch._apply_retry_note(2, phase, objective)
    orch.state.add_history(2, phase, objective,
                           "auth_login --user admin --pass admin",
                           "falha", "credenciais invalidas")
    note2 = orch._apply_retry_note(3, phase, objective)
    assert "acao de recuperacao (Autenticacao bloqueada)" in note2
    assert "browser_login" in note2


def test_categoria_de_vulnerabilidade_tem_prioridade_sobre_falha_de_ferramenta(tmp_path):
    """Quando o objetivo MENCIONA uma classe de vulnerabilidade reconhecida,
    a sugestao continua vindo de technique_library (mais especifica) mesmo
    que o comando seja uma ferramenta de recon com saida zero-resultado."""
    orch = Orchestrator(_cfg(tmp_path), llm=MockClient(playbook=[]))
    phase, objective = "exploit", "testar SQLi no parametro id via dirfuzz"

    orch.state.add_history(1, phase, objective, "dirfuzz http://127.0.0.1:1",
                           "ok", "nenhum caminho encontrado (404 para todos)")
    orch._apply_retry_note(2, phase, objective)
    orch.state.add_history(2, phase, objective, "dirfuzz http://127.0.0.1:1",
                           "ok", "nenhum caminho encontrado (404 para todos)")
    note2 = orch._apply_retry_note(3, phase, objective)
    assert "variante de sqli ainda nao usada" in note2
    assert "acao de recuperacao" not in note2
