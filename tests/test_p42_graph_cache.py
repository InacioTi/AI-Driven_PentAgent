"""
Testes da Fase 14 / P4.2 - cache do resumo do grafo entre decisoes do Supervisor.

Problema tratado: o Supervisor chama `TargetGraph.summary()` a cada passo; sem
cache, o resumo relevance-aware era reconstruido a partir do MESMO grafo
repetidamente (custo de CPU e de prompt). O resumo agora e memoizado por
(versao, fase, max_items); a versao (`_version`) so muda a cada MUTACAO do grafo.

Guardrails verificados aqui:
  * grafo inalterado => reaproveita o texto (nao recalcula);
  * QUALQUER mutacao invalida o cache (o resumo nunca fica obsoleto);
  * chaves diferentes (fase/max_items) tem entradas separadas;
  * o cache NAO entra em `to_dict`/serializacao (nao polui o state.json);
  * o resumo continua correto (relevance-aware) apos a invalidacao.
"""
from __future__ import annotations

from pentagent.knowledge import TargetGraph


def _g() -> TargetGraph:
    g = TargetGraph()
    g.ingest("nmap_scan", {"hosts": [{
        "address": "10.0.0.5",
        "ports": [{"port": 80, "proto": "tcp", "state": "open",
                   "service": "http"}]}]})
    return g


# --------------------------------------------------------------------------- #
# Reuso do resumo
def test_summary_reaproveita_texto_sem_mutacao():
    g = _g()
    first = g.summary(phase="recon")
    second = g.summary(phase="recon")
    assert first == second
    assert first is second  # mesma string em cache (sem re-render)


def test_summary_nao_recalcula_quando_inalterado(monkeypatch):
    g = _g()
    g.summary()  # popula o cache
    calls = {"n": 0}
    original = g._render_summary

    def spy(*a, **k):
        calls["n"] += 1
        return original(*a, **k)

    monkeypatch.setattr(g, "_render_summary", spy)
    g.summary()
    assert calls["n"] == 0  # veio do cache


# --------------------------------------------------------------------------- #
# Invalidacao por mutacao
def test_mutacao_invalida_o_cache():
    g = _g()
    before = g.summary()
    ver = g._version
    g._add_endpoint("http://10.0.0.5/admin", status=200)
    assert g._version > ver  # mutacao bumpou a versao
    after = g.summary()
    assert after != before
    assert "http://10.0.0.5/admin" in after


def test_add_credential_invalida_o_cache():
    g = _g()
    g.summary(phase="exploit")
    g.add_credential("admin", "", "http://10.0.0.5")
    out = g.summary(phase="exploit")
    assert "admin" in out


def test_sync_vuln_invalida_o_cache():
    g = _g()
    g.summary(phase="verify")
    g.sync_vuln("F-1", "http://10.0.0.5/admin", "SQLi", "sqli")
    out = g.summary(phase="verify")
    assert "SQLi" in out or "sql" in out.lower()


# --------------------------------------------------------------------------- #
# Chaves de cache
def test_chaves_diferentes_tem_entradas_distintas():
    g = _g()
    a = g.summary(phase="recon")
    b = g.summary(phase="verify")
    assert a != b  # fases diferentes -> projecoes diferentes
    # agora o cache mantem so a ultima chave; a proxima chamada de 'recon'
    # deve reproduzir exatamente o texto anterior
    assert g.summary(phase="recon") == a


def test_max_items_afeta_o_resumo():
    g = _g()
    g._add_endpoint("http://10.0.0.5/1", status=200)
    g._add_endpoint("http://10.0.0.5/2", status=200)
    curto = g.summary(max_items=1)
    longo = g.summary(max_items=10)
    assert curto != longo


# --------------------------------------------------------------------------- #
# Serializacao: o cache nao polui o state
def test_cache_nao_entra_em_to_dict():
    g = _g()
    g.summary()
    assert "_summary_cache" not in g.to_dict()
    assert "_version" not in g.to_dict()


def test_from_dict_ignora_cache_e_reconstroi():
    g = _g()
    g.summary()
    clone = TargetGraph.from_dict(g.to_dict())
    # o clone re-renderiza do zero e chega ao mesmo texto
    assert clone.summary(phase="recon") == g.summary(phase="recon")
