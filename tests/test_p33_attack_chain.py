"""
Testes da Fase 14 / P3.3 - narrativa de cadeia de ataque reconstruida do grafo.

Problema tratado: o relatorio listava achados soltos; nao havia uma LEITURA da
sequencia (recon -> enumeracao -> acesso -> exposicao) que o run efetivamente
percorreu, com a evidencia ESTRUTURAL de cada passo. Este modulo
(`pentagent.reporting.attack_chain`) deriva a narrativa dos NOS e ARESTAS do
grafo do alvo - nunca do texto do LLM.

Guardrails verificados aqui:
  * a cadeia e DETERMINISTICA (ordena hosts/urls/ids; dois builds iguais);
  * cada passo cita a evidencia estrutural que o sustenta (nos:..., arestas:...);
  * estagios NAO alcancados sao declarados como FALSO NEGATIVO possivel, nunca
    como "sem vulnerabilidade";
  * grafo vazio -> secao que explicita a ausencia (nao inventa cadeia);
  * ausencia de grafo (None) -> secao vazia.
"""
from __future__ import annotations

from types import SimpleNamespace

from pentagent.knowledge import TargetGraph
from pentagent.reporting import attack_chain as AC


def _graph() -> TargetGraph:
    g = TargetGraph()
    g.ingest("nmap_scan", {"hosts": [{
        "address": "10.0.0.5",
        "ports": [{"port": 80, "proto": "tcp", "state": "open",
                   "service": "http"}]}]})
    g.ingest("http_probe", {"urls": [{"url": "http://10.0.0.5/admin",
                                      "status": 200}]})
    g.add_credential("admin", "", "http://10.0.0.5")
    g.add_session("http://10.0.0.5", cookies={"SID": "x"})
    g.sync_vuln("F-1", "http://10.0.0.5/admin", "SQLi", "sql injection", "id")
    return g


def _state(g):
    return SimpleNamespace(graph=g)


# --------------------------------------------------------------------------- #
# build - passos ordenados
def test_build_produz_passos_numerados_em_ordem():
    steps = AC.build(_graph())
    assert steps
    assert [s.order for s in steps] == list(range(1, len(steps) + 1))


def test_build_cobre_recon_enumeracao_acesso_exposicao():
    covered = AC.stages_covered(AC.build(_graph()))
    assert covered == ["recon", "enumeracao", "acesso", "exposicao"]


def test_build_declara_exploracao_como_lacuna():
    assert AC.gaps(AC.build(_graph())) == ["exploracao"]


def test_build_cada_passo_cita_evidencia_estrutural():
    for s in AC.build(_graph()):
        assert s.evidence  # nos:... | arestas:...


def test_build_e_deterministico():
    a = [s.to_dict() for s in AC.build(_graph())]
    b = [s.to_dict() for s in AC.build(_graph())]
    assert a == b


def test_build_grafo_vazio_nao_inventa_passos():
    assert AC.build(TargetGraph()) == []


def test_summary_tem_contagens_e_cobertura():
    s = AC.summary(_graph())
    assert s["steps"] > 0
    assert s["covered"] == ["recon", "enumeracao", "acesso", "exposicao"]
    assert s["gaps"] == ["exploracao"]


# --------------------------------------------------------------------------- #
# markdown_section
def test_markdown_section_sem_grafo_e_vazia():
    assert AC.markdown_section(SimpleNamespace(graph=None)) == ""


def test_markdown_section_grafo_vazio_explicita_ausencia():
    md = AC.markdown_section(_state(TargetGraph()))
    assert "_Grafo do alvo vazio" in md
    assert "nenhuma cadeia" in md


def test_markdown_section_lista_passos_e_lacunas():
    md = AC.markdown_section(_state(_graph()))
    assert "## Cadeia de Ataque (reconstruida do grafo)" in md
    assert "nao de texto do LLM" in md
    assert "Cobertura de estagios:" in md
    assert "Estagios nao alcancados neste run: exploracao" in md
    assert "falso negativo" in md
    assert "(evidencia: `nos:" in md or "(evidencia: `arestas:" in md


def test_graph_steps_table_sem_arestas():
    assert AC.graph_steps_table(_state(TargetGraph())) == "_Nenhuma aresta no grafo._"


def test_graph_steps_table_lista_arestas():
    md = AC.graph_steps_table(_state(_graph()))
    assert "| Origem | Destino | Tipo |" in md
    assert "`10.0.0.5`" in md
    assert "port" in md
