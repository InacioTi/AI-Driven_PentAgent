"""
pentagent.knowledge.snapshot - Snapshot versionado + diff de TargetGraph
(Fase 70 - modo continuo/CTEM, parte 1: so o MECANISMO de diff agora, sem
agendamento real ainda - decisao explicita do operador).

Um unico run ja mostra o grafo de UMA execucao. O que falta e comparar o
MESMO alvo ao longo de VARIAS execucoes (hoje, semana que vem, depois de
uma remediacao) - a pergunta de CTEM real e "o que mudou desde a ultima
vez", nao so "o que existe agora". Este modulo cobre:

  - ``GraphSnapshot``: um TargetGraph + metadados (run_id/target/created),
    serializavel em JSON (``to_dict``/``from_dict``, ``save``/``load``);
  - ``diff_graphs(old, new)``: comparacao DETERMINISTICA entre dois
    TargetGraph - sem chamada de LLM, mesmo espirito de
    ``TargetGraph.coverage_report()``. Cobre as 3 perguntas que importam:
      1. o que e NOVO (asset/endpoint/vuln que nao existia antes);
      2. o que SUMIU (pode ser mudanca de infra OU remediacao - o sinal
         sozinho nao decide qual, so aponta);
      3. o que MUDOU DE ESTADO (o caso mais acionavel: um endpoint que
         era 403 e virou 200 pode ser uma regressao de controle de acesso
         OU uma remediacao que abriu acesso de proposito - de novo, o
         diff so aponta, nao julga).
"""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from pentagent.knowledge import TargetGraph


def _slug(text: str) -> str:
    """Mesma regra de slug usada em pentagent/tools/burp_mcp.py::_slug -
    nome de arquivo seguro a partir de um target arbitrario."""
    return re.sub(r"[^a-zA-Z0-9]+", "-", str(text or "").strip().lower()).strip("-")


@dataclass
class GraphSnapshot:
    """TargetGraph + metadados de QUANDO/DE ONDE ele veio."""
    target: str
    run_id: str
    graph: TargetGraph
    created: str = field(default_factory=lambda: time.strftime("%Y-%m-%dT%H:%M:%S"))

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "run_id": self.run_id,
            "created": self.created,
            "graph": self.graph.to_dict(),
        }

    @staticmethod
    def from_dict(d: dict) -> "GraphSnapshot":
        return GraphSnapshot(
            target=str(d.get("target", "")),
            run_id=str(d.get("run_id", "")),
            created=str(d.get("created", "")),
            graph=TargetGraph.from_dict(d.get("graph")),
        )

    def save(self, path) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.to_dict(), ensure_ascii=False, indent=2),
                        encoding="utf-8")

    @staticmethod
    def load(path) -> "GraphSnapshot":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return GraphSnapshot.from_dict(data)


# --------------------------------------------------------------------------- #
def _endpoint_state(e: dict) -> tuple:
    """Chave de ESTADO de um endpoint (o que conta como 'mudou') - status e
    metodo. Ignora `sources` (que so registra QUEM descobriu, nao e um
    sinal de mudanca de superficie)."""
    return (e.get("status"), e.get("method"))


def _vuln_key(v: dict) -> tuple:
    """Mesma chave de deduplicacao usada pelo resto do projeto (ver
    burp_mcp.ingest_issues): (titulo, alvo, categoria)."""
    return (v.get("title"), v.get("target"), v.get("category"))


def diff_graphs(old: TargetGraph, new: TargetGraph) -> Dict[str, object]:
    """Diff deterministico entre dois TargetGraph. Nunca chama LLM, nunca
    julga se uma mudanca e boa ou ruim - so aponta o que mudou, pra quem
    (ou o que) decide depois ter o sinal.
    """
    old_assets, new_assets = set(old.assets), set(new.assets)
    old_endpoints, new_endpoints = set(old.endpoints), set(new.endpoints)
    old_vulns_by_key = {_vuln_key(v): v for v in old.vulns}
    new_vulns_by_key = {_vuln_key(v): v for v in new.vulns}

    endpoints_changed: List[dict] = []
    for url in old_endpoints & new_endpoints:
        oe, ne = old.endpoints[url], new.endpoints[url]
        if _endpoint_state(oe) != _endpoint_state(ne):
            endpoints_changed.append({
                "url": url,
                "old_status": oe.get("status"),
                "new_status": ne.get("status"),
                "old_method": oe.get("method"),
                "new_method": ne.get("method"),
            })
    endpoints_changed.sort(key=lambda r: r["url"])

    return {
        "assets": {
            "new": sorted(new_assets - old_assets),
            "removed": sorted(old_assets - new_assets),
        },
        "endpoints": {
            "new": sorted(new_endpoints - old_endpoints),
            "removed": sorted(old_endpoints - new_endpoints),
            "changed": endpoints_changed,
        },
        "vulns": {
            "new": [new_vulns_by_key[k] for k in
                   sorted(set(new_vulns_by_key) - set(old_vulns_by_key),
                         key=lambda k: (k[0] or "", k[1] or "", k[2] or ""))],
            "removed": [old_vulns_by_key[k] for k in
                       sorted(set(old_vulns_by_key) - set(new_vulns_by_key),
                             key=lambda k: (k[0] or "", k[1] or "", k[2] or ""))],
        },
    }


def diff_snapshots(old: GraphSnapshot, new: GraphSnapshot) -> Dict[str, object]:
    """Mesmo diff, mas a partir de dois GraphSnapshot (carrega metadados de
    QUAIS execucoes foram comparadas junto do resultado)."""
    out = diff_graphs(old.graph, new.graph)
    out["from_run_id"] = old.run_id
    out["to_run_id"] = new.run_id
    out["from_created"] = old.created
    out["to_created"] = new.created
    return out


# --------------------------------------------------------------------------- #
# Persistencia por ALVO ao longo de multiplas execucoes (Fase 70). Layout:
# <snapshots_dir>/<slug-do-alvo>/<run_id>.json - um arquivo por execucao,
# nunca sobrescrito (cada run_id e unico), pra permitir comparar quaisquer
# duas execucoes passadas, nao so a ultima.
def snapshots_dir_for(target: str, snapshots_dir) -> Path:
    return Path(snapshots_dir) / _slug(target)


def save_snapshot(target: str, run_id: str, graph: TargetGraph,
                  snapshots_dir, *, created: Optional[str] = None) -> Path:
    """Salva o snapshot de UMA execucao pro alvo dado. Devolve o path
    gravado (para o chamador poder reportar/testar)."""
    snap = GraphSnapshot(target=target, run_id=run_id, graph=graph,
                         created=created or time.strftime("%Y-%m-%dT%H:%M:%S"))
    out_dir = snapshots_dir_for(target, snapshots_dir)
    path = out_dir / f"{run_id}.json"
    snap.save(path)
    return path


def list_snapshots(target: str, snapshots_dir) -> List[str]:
    """Lista os run_id com snapshot salvo para um alvo, em ordem
    cronologica de CRIACAO do arquivo (nao alfabetica - run_id pode nao
    ordenar cronologicamente)."""
    out_dir = snapshots_dir_for(target, snapshots_dir)
    if not out_dir.is_dir():
        return []
    files = sorted(out_dir.glob("*.json"), key=lambda p: p.stat().st_mtime)
    return [p.stem for p in files]


def load_snapshot(target: str, run_id: str, snapshots_dir) -> GraphSnapshot:
    path = snapshots_dir_for(target, snapshots_dir) / f"{run_id}.json"
    return GraphSnapshot.load(path)
