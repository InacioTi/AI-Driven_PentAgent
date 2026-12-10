"""
pentagent.reporting.ingest_bridge - Fila de ingestao externa ao vivo
(Fase 69 - fundacao de proxy/extensao).

MESMO padrao arquitetural do steering_bridge.py (Fase 66) e do
hitl_bridge.py (Fase 23-B): arquivo append-only (JSON Lines) + polling
curto no loop do Orchestrator, sem websocket novo. A diferenca de
proposito: steering_bridge carrega TEXTO para o prompt do Supervisor (nunca
muta o grafo sozinho); este modulo carrega CAPTURAS HTTP estruturadas
(url/metodo/status) que o Orchestrator tenta promover para dentro do
TargetGraph via `pentagent.knowledge.external_ingest.ingest_external_http` -
que valida Scope/denylist ANTES de aceitar (ver aquele modulo). Uma captura
fora de escopo e registrada no AuditLog do mesmo jeito que uma diretiva de
steering fora de escopo: nunca escondida, nunca aceita.

Fluxo:
  1. o operador (ou, numa fase futura, uma extensao de browser/proxy) manda
     uma captura pelo viewer -> POST /api/run/<id>/ingest (so ativo com
     --ingest-ui, mesmo espirito opt-in do --hitl-ui/--steering-ui) ->
     ``append_capture`` grava uma linha em external_ingest_queue.jsonl;
  2. a cada passo, o Orchestrator chama ``ExternalIngestQueue.poll()``
     (injetado como ``self._external_ingest``, mesmo padrao de
     ``self._steering``), que le as capturas ainda nao consumidas NESTE
     processo;
  3. cada captura passa por ``ingest_external_http`` (Scope PRIMEIRO) e o
     resultado (aceita ou rejeitada, e por que) e gravado no AuditLog -
     ``external_ingest_accepted`` ou ``external_ingest_rejected``.
"""
from __future__ import annotations

import json
import time
import uuid
from pathlib import Path
from typing import List, Optional

QUEUE_FILENAME = "external_ingest_queue.jsonl"


def append_capture(run_dir, url: str, *, method: str = "GET",
                   status: Optional[int] = None,
                   author: str = "captura-externa") -> dict:
    """Grava UMA captura HTTP na fila (chamado pelo viewer, nunca pelo
    agente). Levanta ValueError para URL vazia."""
    url = (url or "").strip()
    if not url:
        raise ValueError("URL vazia")
    run_dir = Path(run_dir)
    run_dir.mkdir(parents=True, exist_ok=True)
    entry = {"id": uuid.uuid4().hex[:12], "ts": time.time(),
            "author": str(author or "captura-externa"), "url": url,
            "method": str(method or "GET").upper(), "status": status}
    with open(run_dir / QUEUE_FILENAME, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return entry


def read_all(run_dir) -> List[dict]:
    """Le TODAS as capturas ja gravadas (usado pelo viewer para exibir o
    historico) - nunca consome/avanca nenhum offset."""
    p = Path(run_dir) / QUEUE_FILENAME
    if not p.exists():
        return []
    out: List[dict] = []
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            d = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(d, dict):
            out.append(d)
    return out


class ExternalIngestQueue:
    """Consumidor de capturas injetavel no Orchestrator
    (``self._external_ingest``) - mesmo offset-em-memoria do SteeringQueue."""

    def __init__(self, run_dir):
        self.run_dir = Path(run_dir)
        self._consumed = 0

    def poll(self) -> List[dict]:
        """Devolve as capturas novas desde a ultima chamada (pode ser [])."""
        entries = read_all(self.run_dir)
        new = entries[self._consumed:]
        self._consumed = len(entries)
        return new
