"""
pentagent.reporting.steering_bridge - Canal de steering ao vivo (Fase 66).

Decisao de produto (comparacao competitiva, 2026-12-09): oferecer ao
operador a mesma capacidade que concorrentes anunciam como "chat pra
direcionar o teste" (CyberStrikeAI: "Agentic Execution... translates
natural language into governed security actions") - SEM abrir um canal de
controle generico, e sem introduzir websockets, que o proprio viewer
rejeita deliberadamente desde a Fase 14/P2.3 (ver topo de viewer.py: "sem
websockets - apenas HTML/SVG/CSS embutidos"). O mecanismo e o MESMO padrao
ja usado pelo HITL bridge (Fase 23-B, hitl_bridge.py): arquivo + polling
curto no loop do Orchestrator - sentido pelo operador como "ao vivo"
(latencia de 1 passo do loop, tipicamente segundos), sem rede/websocket
nova e sem dependencia nova.

Garantia de arquitetura (NAO NEGOCIAVEL - "a IA nunca e a autoridade" vale
tambem para o humano no chat): uma diretiva de steering e SO TEXTO somado
ao prompt do Supervisor, igual a qualquer outra nota de contexto (ver
Orchestrator._apply_retry_note, _skills_summary). Ela PODE mudar qual
tarefa o Supervisor escolhe em seguida, mas o comando que a tarefa virar
ainda passa pelo MESMO Guard/Scope/HITL de sempre - uma diretiva pedindo
algo fora de escopo e registrada normalmente (nunca escondida/descartada em
silencio), mas nao tem NENHUM caminho de codigo ate a execucao: este modulo
nunca grava hitl_decision.json, nunca chama um approver, nunca toca
RunConfig.scope_entries/scope_deny.

Fluxo:
  1. o operador manda uma mensagem pelo viewer -> POST
     /api/run/<id>/steer (so ativo com --steering-ui, mesmo espirito
     opt-in do --hitl-ui) -> ``append_directive`` grava uma linha em
     steering_queue.jsonl (append-only, JSON Lines - formato escolhido
     para permitir leitura incremental sem reescrever o arquivo inteiro);
  2. a cada passo, o Orchestrator chama ``SteeringQueue.poll()`` (injetado
     como ``self._steering``, mesmo padrao de ``self._approver`` - ver
     Orchestrator.__init__), que le as linhas ainda nao consumidas NESTE
     processo e devolve o texto formatado;
  3. o texto entra no prompt do Supervisor como um bloco delimitado
     ("DIRETIVA DO OPERADOR"); CADA diretiva aplicada e registrada no
     AuditLog (evento ``steering_directive_applied``) com o texto, mesmo
     quando o Supervisor acaba nao agindo sobre ela.
"""
from __future__ import annotations

import json
import time
import uuid
from pathlib import Path
from typing import List

QUEUE_FILENAME = "steering_queue.jsonl"


def append_directive(run_dir, text: str, author: str = "operador") -> dict:
    """Grava uma nova diretiva na fila (chamado pelo viewer, nunca pelo
    agente). Levanta ValueError para texto vazio - nunca grava diretiva
    sem conteudo util."""
    text = (text or "").strip()
    if not text:
        raise ValueError("diretiva vazia")
    run_dir = Path(run_dir)
    run_dir.mkdir(parents=True, exist_ok=True)
    entry = {"id": uuid.uuid4().hex[:12], "ts": time.time(),
            "author": str(author or "operador"), "text": text}
    with open(run_dir / QUEUE_FILENAME, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return entry


def read_all(run_dir) -> List[dict]:
    """Le TODAS as diretivas ja gravadas (usado pelo viewer para exibir o
    historico do chat) - nunca consome/avanca nenhum offset."""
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


class SteeringQueue:
    """Consumidor de diretivas injetavel no Orchestrator (``self._steering``).

    Mantem o offset de leitura EM MEMORIA (nao em disco, ao contrario do
    FileApprover que precisa sobreviver a um unico portao bloqueante): cada
    processo do Orchestrator consome a fila do inicio ao fim uma unica vez
    durante o run. Nao ha estado sensivel aqui - so texto que sera somado
    ao prompt e redigido pelo MESMO Guard/HITL de qualquer outra entrada do
    loop, entao reler uma diretiva antiga (ex.: apos reiniciar o processo)
    e no pior caso redundante, nunca inseguro.
    """

    def __init__(self, run_dir):
        self.run_dir = Path(run_dir)
        self._consumed = 0

    def poll(self) -> List[dict]:
        """Devolve as diretivas novas desde a ultima chamada (pode ser [])."""
        entries = read_all(self.run_dir)
        new = entries[self._consumed:]
        self._consumed = len(entries)
        return new
