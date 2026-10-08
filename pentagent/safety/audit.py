"""
pentagent.safety.audit - Trilha de auditoria JSONL (Aula 24 do curso).

Toda acao relevante do agente (chamada LLM, comando gerado, aprovacao,
execucao, bloqueio, achado) e registrada em runs/<run_id>/audit.jsonl,
formando a evidencia de "quem fez o que e quando" para o relatorio final.
"""
from __future__ import annotations

import datetime
import json
import threading
from pathlib import Path

from pentagent.safety.redact import redact, redact_obj


class AuditLog:
    def __init__(self, run_dir: Path):
        self.path = Path(run_dir) / "audit.jsonl"
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def log(self, event: str, **data) -> None:
        # Guardrail (Fase 14 / P1.1): credenciais em texto claro NUNCA persistem
        # na trilha de auditoria. A redacao e aplicada a TODOS os valores antes
        # da serializacao. Os NOMES de campo permanecem para a auditoria.
        record = redact_obj({
            "ts": datetime.datetime.now().isoformat(timespec="milliseconds"),
            "event": event,
            **data,
        })
        line = json.dumps(record, ensure_ascii=False, default=str)
        with self._lock:
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")

    def read_all(self) -> list:
        if not self.path.exists():
            return []
        out = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return out

    # eventos tipados (conveniencia) ------------------------------------- #
    def llm_call(self, role: str, provider: str, model: str, prompt_chars: int) -> None:
        self.log("llm_call", role=role, provider=provider, model=model,
                 prompt_chars=prompt_chars)

    def command_generated(self, step: int, tool: str, command: str,
                          objective: str) -> None:
        self.log("command_generated", step=step, tool=tool, command=command,
                 objective=objective)

    def guard(self, step: int, command: str, verdict: str, reason: str,
              approved: bool) -> None:
        self.log("guard", step=step, command=command, verdict=verdict,
                 reason=reason, approved=approved)

    def executed(self, step: int, command: str, exit_code: int,
                 duration_s: float, output_chars: int) -> None:
        self.log("executed", step=step, command=command, exit_code=exit_code,
                 duration_s=duration_s, output_chars=output_chars)

    def finding(self, finding_id: str, title: str, severity: str,
                technique: str = "") -> None:
        self.log("finding", finding_id=finding_id, title=title,
                 severity=severity, technique=technique)

    def lifecycle(self, msg: str, **kw) -> None:
        self.log("lifecycle", msg=msg, **kw)


def write_transcript(run_dir: Path, step: int, header: str, body: str) -> None:
    """Transcricao legivel de cada passo para revisao humana."""
    p = Path(run_dir) / "transcript.log"
    p.parent.mkdir(parents=True, exist_ok=True)
    # Guardrail (Fase 14 / P1.1): a transcricao tambem passa pela redacao, pois
    # ecoa comandos/headers que podem conter segredos em texto claro.
    with p.open("a", encoding="utf-8") as fh:
        fh.write(f"\n=== [passo {step}] {redact(header)} ===\n{redact(body)}\n")