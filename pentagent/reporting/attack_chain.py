"""
pentagent.reporting.attack_chain - Narrativa de cadeia de ataque a partir do grafo
(Fase 14 / P3.3).

Problema tratado: o relatorio listava achados soltos (por severidade), mas nao
contava a HISTORIA de como o agente caminhou do reconhecimento ate a exposicao -
isto e, a cadeia que liga ativos -> portas -> endpoints -> autenticacao ->
vulnerabilidades. Essa narrativa e reconstruida DETERMINISTICAMENTE a partir das
arestas do grafo do alvo (``TargetGraph.edges``), nao de texto livre do LLM.
Assim a cadeia e reproduzivel: os mesmos nos/arestas produzem sempre a mesma
narrativa, e cada passo cita a evidencia estrutural que o sustenta.

Saida:
  - ``build(graph)`` devolve a lista ordenada de passos (dataclasses Step);
  - ``markdown_section(state)`` devolve a secao Markdown pronta para o relatorio,
    com a narrativa numerada, cobertura de estagios (kill-chain) e lacunas.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List

# Estagios (kill-chain simplificada) usados para medir cobertura da cadeia.
STAGES = ["recon", "enumeracao", "acesso", "exploracao", "exposicao"]

_KIND_STAGE = {
    "port": "enumeracao",
    "auth": "acesso",
    "exposes": "exposicao",
}


@dataclass
class Step:
    order: int
    stage: str
    title: str
    detail: str
    evidence: str = ""

    def to_dict(self) -> dict:
        return self.__dict__.copy()


def _sorted_urls(graph) -> List[str]:
    return sorted(graph.endpoints.keys())


def build(graph) -> List[Step]:
    """Constroi a narrativa de cadeia (deterministica) a partir do grafo."""
    steps: List[Step] = []
    n = 0

    def add(stage: str, title: str, detail: str, evidence: str = ""):
        nonlocal n
        n += 1
        steps.append(Step(n, stage, title, detail, evidence))

    # 1) Reconhecimento: ativos e portas (nos + arestas tipo 'port').
    if graph.assets:
        for host in sorted(graph.assets.keys()):
            node = graph.assets[host]
            ports = node.get("ports", [])
            svc = ", ".join(
                f"{p.get('port')}/{p.get('proto')}"
                + (f" ({p.get('service')})" if p.get("service") else "")
                for p in ports[:8]) or "sem portas mapeadas"
            add("recon", f"Ativo {host} descoberto",
                f"Servicos observados: {svc}.",
                evidence=f"nos:assets[{host}]")

    # 2) Enumeracao: endpoints web (+ arestas 'port' ligando host->servico).
    urls = _sorted_urls(graph)
    if urls:
        st = ", ".join(
            f"{u} [{graph.endpoints[u].get('status') or '?'}]" for u in urls[:10])
        add("enumeracao", f"Superficie web mapeada ({len(urls)} endpoint(s))",
            f"Endpoints observados: {st}.", evidence="nos:endpoints")
    if any(e.get("kind") == "port" for e in graph.edges):
        links = [f"{e['src']} -> {e['dst']}" for e in graph.edges
                 if e.get("kind") == "port"][:8]
        add("enumeracao", "Ligacao ativo -> servico", "; ".join(links),
            evidence="arestas:port")

    # 3) Acesso: credenciais e sessoes (+ arestas 'auth').
    if graph.credentials:
        creds = ", ".join(
            f"{c.get('username')}@{c.get('target', '') or '-'}"
            for c in graph.credentials[:8])
        add("acesso", f"Credenciais obtidas ({len(graph.credentials)})", creds,
            evidence="nos:credentials")
    auth_edges = [f"{e['src']} -> {e['dst']}" for e in graph.edges
                  if e.get("kind") == "auth"]
    if auth_edges:
        add("acesso", "Acesso autenticado estabelecido", "; ".join(auth_edges[:8]),
            evidence="arestas:auth")
    if graph.sessions:
        add("acesso", f"Sessoes ativas ({len(graph.sessions)})",
            ", ".join(sorted(graph.sessions.keys())[:8]), evidence="nos:sessions")

    # 4) Exposicao: vulnerabilidades ligadas ao alvo (arestas 'exposes').
    if graph.vulns:
        for v in graph.vulns:
            add("exposicao",
                f"Vulnerabilidade {v.get('id')} exposta",
                f"[{v.get('category') or '-'}] {v.get('title')} @ {v.get('target')}",
                evidence=f"arestas:exposes[{v.get('id')}]")

    return steps


def stages_covered(steps: List[Step]) -> List[str]:
    seen = {s.stage for s in steps}
    return [s for s in STAGES if s in seen]


def gaps(steps: List[Step]) -> List[str]:
    seen = {s.stage for s in steps}
    return [s for s in STAGES if s not in seen]


def summary(graph) -> Dict[str, object]:
    steps = build(graph)
    return {"steps": len(steps), "covered": stages_covered(steps),
            "gaps": gaps(steps)}


def markdown_section(state) -> str:
    """Secao Markdown 'Cadeia de Ataque' (vazia se o grafo nao tem o que contar)."""
    graph = getattr(state, "graph", None)
    if graph is None:
        return ""
    steps = build(graph)
    if not steps:
        return ("## Cadeia de Ataque\n\n_Grafo do alvo vazio: nenhuma cadeia "
                "reconstruivel neste run._\n")
    lines = ["## Cadeia de Ataque (reconstruida do grafo)", ""]
    lines.append("Sequencia deterministica de passos derivada dos nos e arestas do "
                 "alvo (nao de texto do LLM). Cada passo cita a evidencia "
                 "estrutural que o sustenta.")
    lines.append("")
    _stage_pt = {"recon": "Reconhecimento", "enumeracao": "Enumeracao",
                 "acesso": "Acesso", "exploracao": "Exploracao",
                 "exposicao": "Exposicao"}
    for s in steps:
        lines.append(f"{s.order}. **[{_stage_pt.get(s.stage, s.stage)}] {s.title}** "
                     f"- {s.detail}  ")
        if s.evidence:
            lines.append(f"   _(evidencia: `{s.evidence}`)_")
    lines.append("")
    cov = stages_covered(steps)
    gap = gaps(steps)
    lines.append("Cobertura de estagios: " + " -> ".join(cov))
    if gap:
        lines.append("")
        lines.append("Estagios nao alcancados neste run: " + ", ".join(gap)
                     + ". _Ausencia de passo nao e ausencia de vulnerabilidade "
                     "(falso negativo) - ver secao de Limitacoes._")
    lines.append("")
    return "\n".join(lines)


def graph_steps_table(state) -> str:
    graph = getattr(state, "graph", None)
    if graph is None or not graph.edges:
        return "_Nenhuma aresta no grafo._"
    lines = ["| Origem | Destino | Tipo |", "|--------|---------|------|"]
    for e in graph.edges:
        lines.append(f"| `{e.get('src')}` | `{e.get('dst')}` | {e.get('kind')} |")
    return "\n".join(lines)
