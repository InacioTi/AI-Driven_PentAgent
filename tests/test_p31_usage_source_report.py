"""
Fase 15 / P3.1 - transparencia de CUSTO no RELATORIO FINAL.

Problema tratado: o rotulo ``usage_source`` existia apenas na trilha de
auditoria interna (``audit.jsonl``). No laudo entregue ao cliente/operador um
``US$ 0`` podia ser lido como "sem custo" quando, na verdade, significava
"custo NAO medido" (provider ``mock`` ou preco desconhecido).

Regra implementada: ``pentagent.reporting.report.usage_section`` deriva dos
eventos ``llm_call`` da trilha uma secao "Consumo e Custo (LLM)" que:

  * soma tokens in/out e custo (deterministico: tokens x tabela de precos);
  * expoe o ``usage_source`` dominante E a quebra por origem;
  * emite aviso explicito quando a origem NAO e um provedor real (mock /
    nao medido), impedindo ler "US$ 0" como "sem custo".

Estes testes sao o GATE de CI do item (nao declara-lo resolvido sem eles).
"""
from __future__ import annotations

from pentagent.memory import RunState
from pentagent.reporting.report import generate_report, usage_section
from pentagent.safety.audit import AuditLog


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _llm_event(provider="openai", model="gpt-4o", ti=0, to=0, cost=0.0,
               src="provider"):
    return {"event": "llm_call", "provider": provider, "model": model,
            "tokens_in": ti, "tokens_out": to, "cost_usd": cost,
            "usage_source": src}


def _state() -> RunState:
    return RunState(run_id="r-p31", created="2026-10-13T00:00:00",
                    targets=["http://127.0.0.1:8080"], scope=["127.0.0.1"],
                    provider="openai", model="gpt-4o", mode="auto")


# --------------------------------------------------------------------------- #
# 1. usage_section - unidade
# --------------------------------------------------------------------------- #
def test_usage_section_vazia():
    md = usage_section([])
    assert "Consumo e Custo (LLM)" in md
    assert "Nenhuma chamada LLM" in md


def test_usage_section_soma_tokens_e_custo():
    evs = [_llm_event(ti=1000, to=200, cost=0.0045, src="provider"),
           _llm_event(ti=500, to=100, cost=0.0020, src="provider")]
    md = usage_section(evs)
    assert "1500" in md and "300" in md          # tokens in / out
    assert "US$ 0.0065" in md                    # soma deterministica
    assert "medido no provedor" in md            # rotulo do usage_source


def test_usage_section_quebra_por_origem():
    evs = [_llm_event(src="provider", ti=10, to=1, cost=0.1),
           _llm_event(src="estimado", ti=20, to=2, cost=0.0),
           _llm_event(src="mock", ti=0, to=0, cost=0.0)]
    md = usage_section(evs)
    assert "`provider`" in md and "`estimado`" in md and "`mock`" in md
    assert "| Origem (`usage_source`) |" in md


def test_usage_section_avisa_quando_nao_medido():
    """Origem mock NAO pode ser lida como 'sem custo'."""
    md = usage_section([_llm_event(src="mock")])
    assert "NAO foi medido" in md
    assert "nao medido" in md
    assert "Atencao" in md


def test_usage_section_sem_source_nao_atribui_provider():
    """Evento legado sem `usage_source` nao deve ser rotulado como provider."""
    md = usage_section([_llm_event(src="", ti=5, to=1, cost=0.0)])
    assert "nao_medido" in md
    assert "Atencao" in md


def test_usage_section_robusta_a_entradas_malformadas():
    evs = [{"event": "llm_call"}, {"event": "llm_call", "tokens_in": None,
                                   "cost_usd": "abc"}]
    md = usage_section(evs)  # nunca lanca
    assert "Chamadas LLM" in md


# --------------------------------------------------------------------------- #
# 2. Integracao no relatorio final (generate_report)
# --------------------------------------------------------------------------- #
def test_relatorio_inclui_secao_de_consumo(tmp_path):
    audit = AuditLog(tmp_path / "audit.jsonl")
    audit.llm_call("executor", "openai", "gpt-4o", 4000,
                   tokens_in=1000, tokens_out=200, cost_usd=0.0045,
                   usage_source="provider")
    md = generate_report(_state(), tmp_path, audit).read_text(encoding="utf-8")
    assert "## Consumo e Custo (LLM)" in md
    assert "US$ 0.0045" in md
    assert "medido no provedor" in md


def test_relatorio_rotula_mock_como_nao_medido(tmp_path):
    """GATE P3.1: rodada mock no laudo nao pode parecer 'sem custo'."""
    audit = AuditLog(tmp_path / "audit.jsonl")
    audit.llm_call("executor", "mock", "demo", 1000,
                   tokens_in=0, tokens_out=0, cost_usd=0.0, usage_source="mock")
    md = generate_report(_state(), tmp_path, audit).read_text(encoding="utf-8")
    assert "## Consumo e Custo (LLM)" in md
    assert "NAO foi medido" in md
    assert "mock" in md


def test_relatorio_sem_auditoria_nao_quebra(tmp_path):
    md = generate_report(_state(), tmp_path).read_text(encoding="utf-8")
    # sem AuditLog nao ha secao de consumo, mas o laudo continua valido
    assert "Relatorio de Teste de Intrusao" in md
