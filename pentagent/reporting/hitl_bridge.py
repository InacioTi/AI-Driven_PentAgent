"""
pentagent.reporting.hitl_bridge - Aprovacao HITL via o viewer web (Fase 23-B).

Problema: o Orchestrator ja aceita um `approver(kind, key, what) -> bool`
injetavel (Fase 10, pensado para testes/pipeline - ver
``Orchestrator.__init__``), mas o unico approver "de producao" que a CLI liga
e o `input()` no stdin (``_stdin_gate``) - inutil quando o operador acompanha
o run pelo viewer web, ou quando o processo roda desacoplado de um terminal
interativo.

``FileApprover`` fecha essa lacuna SEM abrir um canal de controle generico: o
viewer so pode responder a UM portao ESPECIFICO que o PROPRIO Orchestrator
abriu (kind/key/what vem de dentro do loop HITL ja existente,
``_maybe_gate``) - nunca executar um comando arbitrario nem pular Guard. O
mecanismo e so arquivo, sem rede/websocket:

  1. o Orchestrator chama ``approver(kind, key, what)`` e bloqueia;
  2. ``FileApprover.decide`` grava ``hitl_pending.json`` no run_dir (o que
     esta pendente) e fica lendo ``hitl_decision.json`` em loop (``poll_s``);
  3. o viewer MOSTRA o pendente (lido do mesmo ``hitl_pending.json``, ja
     redigido pelo caminho normal de ``run_summary``) e expoe
     ``POST /api/run/<id>/approve`` - token-gated, e so ativo quando o
     viewer sobe com ``--hitl-ui`` - que grava ``hitl_decision.json``;
  4. ``FileApprover.decide`` le a decisao, remove os dois arquivos e devolve
     o bool ao Orchestrator - exatamente como se tivesse vindo do stdin.

Fail-closed: erro de I/O ao ler a decisao, ou timeout (quando configurado),
nunca aprovam por omissao - o portao e NEGADO.
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Optional

PENDING_FILENAME = "hitl_pending.json"
DECISION_FILENAME = "hitl_decision.json"


def read_pending(run_dir) -> Optional[dict]:
    """Le o portao pendente (se houver) - usado pelo viewer para exibir."""
    p = Path(run_dir) / PENDING_FILENAME
    if not p.exists():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def write_decision(run_dir, kind: str, key: str, approved: bool) -> None:
    """Grava a decisao do operador (chamado pelo viewer, nunca pelo agente).

    Escrita atomica (arquivo temporario + rename) para o ``FileApprover``
    nunca ler um JSON parcial em caso de corrida entre escrita e leitura.
    """
    run_dir = Path(run_dir)
    run_dir.mkdir(parents=True, exist_ok=True)
    tmp = run_dir / f".{DECISION_FILENAME}.tmp"
    tmp.write_text(
        json.dumps({"kind": str(kind), "key": str(key),
                   "approved": bool(approved)}),
        encoding="utf-8",
    )
    tmp.replace(run_dir / DECISION_FILENAME)


class FileApprover:
    """Aprovador HITL por arquivo - compativel com ``Orchestrator._approver``.

    Uso: ``orch._approver = FileApprover(orch.run_dir).decide`` (o
    Orchestrator ja trata ``_approver`` como um hook injetavel - ver o
    comentario em ``Orchestrator.__init__``).
    """

    def __init__(self, run_dir, poll_s: float = 1.0, timeout_s: float = 0.0):
        self.run_dir = Path(run_dir)
        self.poll_s = max(0.05, float(poll_s))
        self.timeout_s = max(0.0, float(timeout_s))

    def _pending_path(self) -> Path:
        return self.run_dir / PENDING_FILENAME

    def _decision_path(self) -> Path:
        return self.run_dir / DECISION_FILENAME

    def decide(self, kind: str, key: str, what: str) -> bool:
        """Bloqueia ate o viewer gravar uma decisao para ESTE ``kind``/``key``.

        Decisoes gravadas para um portao DIFERENTE (corrida entre o operador
        clicando tarde num portao anterior e um novo portao ja aberto) sao
        ignoradas - nunca aplicadas ao portao errado.
        """
        self.run_dir.mkdir(parents=True, exist_ok=True)
        pending = {"kind": str(kind), "key": str(key), "what": str(what),
                  "ts": time.time()}
        self._pending_path().write_text(json.dumps(pending), encoding="utf-8")
        t0 = time.time()
        try:
            while True:
                dp = self._decision_path()
                if dp.exists():
                    decision = None
                    try:
                        decision = json.loads(dp.read_text(encoding="utf-8"))
                    except (OSError, json.JSONDecodeError):
                        decision = None
                    if (isinstance(decision, dict)
                            and str(decision.get("kind")) == str(kind)
                            and str(decision.get("key")) == str(key)):
                        approved = bool(decision.get("approved"))
                        self._cleanup()
                        return approved
                if self.timeout_s and (time.time() - t0) > self.timeout_s:
                    self._cleanup()
                    return False  # fail-closed: nunca aprova por omissao
                time.sleep(self.poll_s)
        except KeyboardInterrupt:
            self._cleanup()
            raise

    def _cleanup(self) -> None:
        for p in (self._pending_path(), self._decision_path()):
            try:
                p.unlink()
            except OSError:
                pass
