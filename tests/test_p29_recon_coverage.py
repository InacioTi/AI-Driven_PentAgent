"""
Testes da metrica de cobertura de reconhecimento (TargetGraph.coverage_report).

Achado da auditoria de arquitetura (2026-11-27): contar achados/endpoints nao
diz se o recon foi RASO (achou um caminho protegido e nunca voltou nele) ou
PROFUNDO (todo lead interessante foi acompanhado ate uma decisao). Este
modulo cobre:
  - contagens basicas (assets/endpoints/probed/unprobed);
  - o sinal central: protected_endpoints / protected_endpoints_followed_up /
    protected_endpoints_unexplored, via casamento por contencao de texto
    entre endpoint.url e achado.target;
  - distinct_http_methods e ports_per_asset;
  - grafo vazio (guarda de divisao por zero).
"""
from __future__ import annotations

from pentagent.knowledge import TargetGraph


def test_grafo_vazio_nao_quebra_e_zera_tudo():
    g = TargetGraph()
    rel = g.coverage_report()
    assert rel["assets"] == 0
    assert rel["endpoints"] == 0
    assert rel["endpoints_probed"] == 0
    assert rel["endpoints_unprobed"] == 0
    assert rel["protected_endpoints"] == 0
    assert rel["protected_endpoints_followed_up"] == 0
    assert rel["protected_endpoints_unexplored"] == 0
    assert rel["distinct_http_methods"] == []
    assert rel["ports_per_asset"] == 0.0


def test_contagens_basicas_probed_vs_unprobed():
    g = TargetGraph()
    g._add_endpoint("http://alvo/", status=200, method="GET")
    g._add_endpoint("http://alvo/admin", status=403, method="GET")
    g._add_endpoint("http://alvo/sem-status", status=None, method="GET")
    rel = g.coverage_report()
    assert rel["endpoints"] == 3
    assert rel["endpoints_probed"] == 2
    assert rel["endpoints_unprobed"] == 1


def test_endpoint_protegido_sem_vuln_vinculado_e_unexplored():
    g = TargetGraph()
    g._add_endpoint("http://alvo/admin", status=403, method="GET")
    rel = g.coverage_report()
    assert rel["protected_endpoints"] == 1
    assert rel["protected_endpoints_followed_up"] == 0
    assert rel["protected_endpoints_unexplored"] == 1


def test_endpoint_protegido_com_vuln_vinculado_e_followed_up():
    g = TargetGraph()
    g._add_endpoint("http://alvo/admin", status=401, method="GET")
    # alvo do achado e texto livre do Synth, mas contem a URL do endpoint
    g.sync_vuln("f1", target="http://alvo/admin (auth bypass)",
               title="Bypass de autenticacao", category="idor")
    rel = g.coverage_report()
    assert rel["protected_endpoints"] == 1
    assert rel["protected_endpoints_followed_up"] == 1
    assert rel["protected_endpoints_unexplored"] == 0


def test_endpoints_200_nao_contam_como_protegidos():
    g = TargetGraph()
    g._add_endpoint("http://alvo/", status=200, method="GET")
    g._add_endpoint("http://alvo/404", status=404, method="GET")
    rel = g.coverage_report()
    assert rel["protected_endpoints"] == 0
    assert rel["protected_endpoints_unexplored"] == 0


def test_mistura_de_protegidos_acompanhados_e_nao_acompanhados():
    g = TargetGraph()
    g._add_endpoint("http://alvo/admin", status=403, method="GET")
    g._add_endpoint("http://alvo/backup", status=401, method="GET")
    g._add_endpoint("http://alvo/api/secret", status=403, method="GET")
    # so o /admin foi acompanhado por um achado
    g.sync_vuln("f1", target="http://alvo/admin", title="Acesso indevido")
    rel = g.coverage_report()
    assert rel["protected_endpoints"] == 3
    assert rel["protected_endpoints_followed_up"] == 1
    assert rel["protected_endpoints_unexplored"] == 2


def test_distinct_http_methods_e_ordenado_e_deduplicado():
    g = TargetGraph()
    g._add_endpoint("http://alvo/a", status=200, method="GET")
    g._add_endpoint("http://alvo/b", status=200, method="POST")
    g._add_endpoint("http://alvo/c", status=200, method="GET")
    rel = g.coverage_report()
    assert rel["distinct_http_methods"] == ["GET", "POST"]


def test_ports_per_asset_calcula_media_correta():
    g = TargetGraph()
    g.assets["10.0.0.5"] = {"host": "10.0.0.5",
                            "ports": [{"port": 80}, {"port": 22}]}
    g.assets["10.0.0.6"] = {"host": "10.0.0.6", "ports": [{"port": 443}]}
    rel = g.coverage_report()
    assert rel["ports_per_asset"] == 1.5


# --------------------------------------------------------------------------- #
# Integracao: secao "## Cobertura de Reconhecimento" no relatorio final
from pathlib import Path

from pentagent.memory import RunState
from pentagent.reporting.report import generate_report


def _estado_basico() -> RunState:
    return RunState(run_id="run-cov", created="2026-11-30T10:00:00",
                    targets=["https://alvo.local"], scope=["alvo.local"],
                    provider="mock", model="mock", mode="auto")


def test_relatorio_inclui_secao_de_cobertura_de_reconhecimento(tmp_path):
    st = _estado_basico()
    st.graph._add_endpoint("https://alvo.local/admin", status=403, method="GET")
    out = generate_report(st, tmp_path)
    text = Path(out).read_text(encoding="utf-8")
    assert "## Cobertura de Reconhecimento" in text
    assert "Endpoints protegidos (401/403): **1**" in text
    # endpoint protegido sem achado associado -> aviso de lead nao fechado
    assert "lead concreto ainda nao fechado" in text


def test_relatorio_nao_exibe_aviso_quando_protegido_foi_acompanhado(tmp_path):
    st = _estado_basico()
    st.graph._add_endpoint("https://alvo.local/admin", status=403, method="GET")
    st.graph.sync_vuln("f1", target="https://alvo.local/admin",
                       title="Bypass de autenticacao")
    out = generate_report(st, tmp_path)
    text = Path(out).read_text(encoding="utf-8")
    assert "Endpoints protegidos (401/403): **1**" in text
    assert "lead concreto ainda nao fechado" not in text


def test_relatorio_com_grafo_vazio_nao_quebra(tmp_path):
    st = _estado_basico()
    out = generate_report(st, tmp_path)
    text = Path(out).read_text(encoding="utf-8")
    assert "## Cobertura de Reconhecimento" in text
    assert "Ativos mapeados: **0**" in text
