"""
pentagent.reporting.killchain - Grafo estilo kill-chain (Fase 38 - task).

O viewer ja tinha DOIS grafos, nenhum dos dois mostrando o ATAQUE em si:
`/run/<id>/graph` (Fase 23-B) e um grafo de ATIVOS (host -> porta ->
credencial -> vulnerabilidade exposta); a secao MITRE ATT&CK (Fase 31)
mostra so uma LINHA DE TEXTO com as taticas cobertas ("kill-chain coberta:
X -> Y -> Z"), sem visualizacao. Este modulo monta a visao que faltava:
um grafo VISUAL da progressao do ataque, tatica por tatica, na ordem
canonica da kill-chain Enterprise ATT&CK (`pentagent/knowledge/mitre.py`,
`TACTIC_ORDER`) - cada no e uma tatica OBSERVADA neste run (nunca uma
tatica inventada/assumida), com as tecnicas e achados que a sustentam.

100% deterministico e offline: reaproveita o mapeamento ja existente
(`mitre.coverage()`) sem reclassificar nada; a ordem dos nos vem da mesma
`TACTIC_ORDER` fixa usada no relatorio e na linha de texto ja existente -
este grafo e so uma visualizacao NOVA do que ja era calculado, nunca uma
segunda fonte de verdade.
"""
from __future__ import annotations

from typing import Dict, List


def build_kill_chain(findings) -> dict:
    """Monta nos (taticas presentes) e arestas (progressao sequencial na
    ordem canonica da kill-chain) a partir dos achados de um run.

    Cada no agrupa as tecnicas MITRE mapeadas para aquela tatica (ja
    calculadas por `mitre.coverage()` - nenhuma reclassificacao aqui) com
    a contagem de achados que cada uma sustenta. Arestas ligam so taticas
    CONSECUTIVAS que estao de fato presentes - nunca uma tatica sem achado
    algum, e nunca um salto que o run nao evidenciou.
    """
    from pentagent.knowledge import mitre as _mitre

    cov = _mitre.coverage(findings or [])
    tactics_present: List[str] = list(cov.get("tactics") or [])
    by_tactic: Dict[str, List[dict]] = {}
    for entry in cov.get("by_technique") or []:
        by_tactic.setdefault(entry["tactic"], []).append(entry)

    nodes: List[dict] = []
    for tactic in tactics_present:
        techs = by_tactic.get(tactic, [])
        nodes.append({
            "id": tactic,
            "label": tactic,
            "technique_count": len(techs),
            "finding_count": sum(e.get("count", 0) for e in techs),
            "techniques": [
                {"technique_id": e["technique_id"], "technique": e["technique"],
                 "count": e.get("count", 0), "finding_ids": list(e.get("ids") or [])}
                for e in techs
            ],
        })

    edges = [{"src": tactics_present[i], "dst": tactics_present[i + 1]}
             for i in range(len(tactics_present) - 1)]

    return {"tactics": tactics_present, "nodes": nodes, "edges": edges}
