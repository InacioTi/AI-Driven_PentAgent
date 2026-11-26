"""
Fase 27 - biblioteca deterministica de tecnicas/payloads por classe de
vulnerabilidade, e sua integracao com o retry estruturado (Fase 25).

`pentagent.knowledge.techniques` e offline e deterministico (mesma
filosofia de `pentagent.knowledge.mitre`). A integracao faz a 2a falha
seguida na MESMA tarefa sugerir uma variante CONCRETA ainda nao tentada
em vez de so pedir "tente algo diferente" sem dizer o que.
"""
from __future__ import annotations

from pentagent.knowledge import techniques as t
from pentagent.llm import MockClient
from pentagent.orchestrator import Orchestrator, RunConfig

TARGET = "http://127.0.0.1:1"


def _cfg(tmp_path, run_id="tec-test"):
    return RunConfig(targets=[TARGET], scope_entries=["127.0.0.1"],
                     provider="mock", model="demo", mode="dry", max_steps=10,
                     runs_dir=tmp_path, run_id=run_id, pentest_type="web",
                     hitl_steps="off")


# --------------------------------------------------------------------------- #
# Biblioteca em si
def test_resolve_category_reconhece_classes_comuns():
    assert t.resolve_category("SQLi refletido no parametro busca") == "sqli"
    assert t.resolve_category("Cross-Site Scripting armazenado") == "xss"
    assert t.resolve_category("possivel SSRF no endpoint de preview") == "ssrf"
    assert t.resolve_category("algo completamente generico e vago") is None


def test_next_variant_pula_o_que_ja_foi_tentado():
    primeira = t.next_variant("sqli", "")
    assert primeira == t.TECHNIQUES["sqli"][0]
    segunda = t.next_variant("sqli", f"tentei {primeira} sem sucesso")
    assert segunda is not None
    assert segunda != primeira


def test_next_variant_none_quando_todas_tentadas():
    tudo = " ".join(t.TECHNIQUES["xxe"])
    assert t.next_variant("xxe", tudo) is None


def test_next_variant_categoria_desconhecida_retorna_none():
    assert t.next_variant("categoria-que-nao-existe", "") is None


# --------------------------------------------------------------------------- #
# Integracao com o retry estruturado (Fase 25)
def test_segunda_falha_em_sqli_sugere_variante_concreta(tmp_path):
    orch = Orchestrator(_cfg(tmp_path), llm=MockClient(playbook=[]))
    phase, objective = "exploit", "testar SQLi no parametro id"

    orch.state.add_history(1, phase, objective, "sqlmap --level=1", "falha", "sem sucesso")
    note1 = orch._apply_retry_note(2, phase, objective)
    assert "proponha outra estrategia" in note1

    orch.state.add_history(2, phase, objective, "sqlmap --level=1", "falha", "sem sucesso")
    note2 = orch._apply_retry_note(3, phase, objective)
    assert "variante de sqli ainda nao usada" in note2
    assert any(p in note2 for p in t.TECHNIQUES["sqli"])


def test_segunda_falha_sem_categoria_reconhecida_cai_no_pedido_generico(tmp_path):
    orch = Orchestrator(_cfg(tmp_path), llm=MockClient(playbook=[]))
    phase, objective = "recon", "mapear a superficie do alvo"

    orch.state.add_history(1, phase, objective, "nmap -p-", "falha", "timeout")
    orch._apply_retry_note(2, phase, objective)
    orch.state.add_history(2, phase, objective, "nmap -p-", "falha", "timeout")
    note2 = orch._apply_retry_note(3, phase, objective)
    assert "VARIANTE CONCRETA" in note2
