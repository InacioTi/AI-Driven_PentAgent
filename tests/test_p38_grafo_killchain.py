"""
Fase 38 (task #38) - grafo estilo kill-chain (ataque, nao so ativos).

Ate aqui o viewer tinha DOIS grafos, nenhum mostrando o ATAQUE em si:
`/run/<id>/graph` (Fase 23-B) e um grafo de ATIVOS (host/porta/credencial/
vuln); a secao MITRE (Fase 31) so tinha uma LINHA DE TEXTO com as taticas
cobertas, sem visualizacao. `pentagent/reporting/killchain.py` monta nos
(taticas MITRE observadas, na ordem canonica da kill-chain) e arestas
(progressao sequencial entre taticas consecutivas de fato presentes),
reaproveitando o MESMO mapeamento deterministico ja usado pelo card MITRE -
nenhuma reclassificacao nova.
"""
from __future__ import annotations

from pathlib import Path

from pentagent.memory import Finding, RunState
from pentagent.reporting.killchain import build_kill_chain
from pentagent.reporting.viewer import kill_chain_view, render_kill_chain


def _make_run(runs_dir: Path, run_id: str, findings) -> Path:
    d = runs_dir / run_id
    d.mkdir(parents=True, exist_ok=True)
    st = RunState(run_id=run_id, created="2026-01-01T00:00:00",
                 targets=["https://alvo.local"], scope=["alvo.local"],
                 provider="mock", model="mock", mode="auto")
    st.findings.extend(findings)
    st.save(d / "state.json")
    return d


def _finding(fid, title, category, severity="High"):
    return Finding(id=fid, title=title, severity=severity, target="t",
                  phase="exploit", category=category)


# --------------------------------------------------------------------------- #
def test_build_kill_chain_sem_achados_fica_vazio():
    view = build_kill_chain([])
    assert view["tactics"] == []
    assert view["nodes"] == []
    assert view["edges"] == []


def test_build_kill_chain_agrupa_por_tatica_na_ordem_canonica():
    # sqli -> Initial Access; idor -> Defense Evasion (ordem posterior na
    # kill-chain) - precisa aparecer na ordem Initial Access -> Defense
    # Evasion independente da ordem de insercao dos achados.
    findings = [_finding("F1", "Referencia direta insegura", "idor"),
               _finding("F2", "Injecao via parametro", "sqli")]
    view = build_kill_chain(findings)
    assert view["tactics"] == ["Initial Access", "Defense Evasion"]
    labels = [n["label"] for n in view["nodes"]]
    assert labels == ["Initial Access", "Defense Evasion"]


def test_build_kill_chain_conta_tecnicas_e_achados_por_tatica():
    findings = [_finding("F1", "SQLi 1", "sqli"), _finding("F2", "SQLi 2", "sqli"),
               _finding("F3", "XSS", "xss")]
    view = build_kill_chain(findings)
    initial_access = next(n for n in view["nodes"] if n["id"] == "Initial Access")
    assert initial_access["finding_count"] == 2
    assert initial_access["technique_count"] == 1
    assert sorted(initial_access["techniques"][0]["finding_ids"]) == ["F1", "F2"]


def test_build_kill_chain_arestas_so_entre_taticas_consecutivas_presentes():
    findings = [_finding("F1", "SQLi", "sqli"), _finding("F2", "IDOR", "idor")]
    view = build_kill_chain(findings)
    assert view["edges"] == [{"src": "Initial Access", "dst": "Defense Evasion"}]


# --------------------------------------------------------------------------- #
def test_kill_chain_view_run_inexistente_retorna_none(tmp_path):
    assert kill_chain_view("nao-existe", tmp_path) is None


def test_kill_chain_view_agrega_do_state_json(tmp_path):
    _make_run(tmp_path, "r1", [_finding("F1", "SQLi", "sqli")])
    view = kill_chain_view("r1", tmp_path)
    assert view is not None
    assert view["run_id"] == "r1"
    assert view["tactics"] == ["Initial Access"]


def test_render_kill_chain_run_nao_encontrado():
    html = render_kill_chain(None)
    assert "nao encontrado" in html.lower()


def test_render_kill_chain_sem_taticas_nao_quebra(tmp_path):
    _make_run(tmp_path, "r2", [])
    view = kill_chain_view("r2", tmp_path)
    html = render_kill_chain(view)
    assert "Nenhuma tatica" in html


def test_render_kill_chain_mostra_svg_e_tabela_de_tecnicas(tmp_path):
    _make_run(tmp_path, "r3", [_finding("F1", "SQLi", "sqli"),
                               _finding("F2", "IDOR", "idor")])
    view = kill_chain_view("r3", tmp_path)
    html = render_kill_chain(view)
    assert "<svg" in html
    assert "Initial Access" in html and "Defense Evasion" in html
    assert "F1" in html and "F2" in html
    assert "/run/r3" in html
