"""
pentagent.memory - Estado persistente do run (memoria do agente).

O estado e serializado em JSON no diretorio do run e projetado de forma
compacta para os prompts do Supervisor/Executor, evitando perda de contexto
entre turnos (cada chamada LLM e sem estado; a memoria vive no controller).
"""
from __future__ import annotations

import datetime
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import List

from pentagent.knowledge import TargetGraph
from pentagent.safety.untrusted import wrap_untrusted

PHASES = ["recon", "enumerate", "test", "exploit", "verify"]
MAX_DIGEST_CHARS = 4000


def now_iso() -> str:
    return datetime.datetime.now().isoformat(timespec="seconds")


def digest(text: str, limit: int = MAX_DIGEST_CHARS) -> str:
    """Compressao simples de saida de comando para caber no prompt."""
    text = text.strip()
    if len(text) <= limit:
        return text
    head = text[: limit // 2]
    tail = text[-(limit // 2):]
    return head + "\n...[saida truncada]...\n" + tail


@dataclass
class Finding:
    id: str
    title: str
    severity: str  # Critical | High | Medium | Low | Info
    target: str
    phase: str
    description: str = ""
    evidence: str = ""
    remediation: str = ""
    status: str = "candidato"  # candidato | confirmado | falso_positivo
    # Fase 2: evidencia pareada (controle vs exploit) e nota de verificacao.
    evidence_control: str = ""
    verification: str = ""
    # Fase 4: chaves de deduplicacao estruturada (tipo/alvo/parametro).
    category: str = ""
    parameter: str = ""

    def to_dict(self) -> dict:
        return self.__dict__.copy()

    @staticmethod
    def from_dict(d: dict) -> "Finding":
        return Finding(
            id=d.get("id", "F-?"),
            title=d.get("title", "(sem titulo)"),
            severity=d.get("severity", "Info"),
            target=d.get("target", ""),
            phase=d.get("phase", ""),
            description=d.get("description", ""),
            evidence=d.get("evidence", ""),
            remediation=d.get("remediation", ""),
            status=d.get("status", "candidato"),
            evidence_control=d.get("evidence_control", ""),
            verification=d.get("verification", ""),
            category=d.get("category", ""),
            parameter=d.get("parameter", ""),
        )


@dataclass
class RunState:
    run_id: str
    created: str
    targets: List[str]
    scope: List[str]
    provider: str
    model: str
    mode: str = "interactive"
    max_steps: int = 25
    steps_done: int = 0
    phase_status: dict = field(default_factory=dict)
    findings: List[Finding] = field(default_factory=list)
    history: List[dict] = field(default_factory=list)
    summary: str = ""
    done: bool = False
    stop_reason: str = ""
    # Fase 4: grafo estruturado do alvo.
    graph: TargetGraph = field(default_factory=TargetGraph)
    # Fase 10: tipo de pentest, checklist modelo e validacao humana (HITL).
    pentest_type: str = ""
    standard: str = ""
    engagement: str = ""
    hitl_steps: str = "off"          # off | phase | item
    checklist: List[dict] = field(default_factory=list)
    gates: List[dict] = field(default_factory=list)
    current_item: str = ""
    scope_deny: List[str] = field(default_factory=list)

    # ------------------------------------------------------------------ #
    def to_dict(self) -> dict:
        return {
            "run_id": self.run_id,
            "created": self.created,
            "targets": self.targets,
            "scope": self.scope,
            "provider": self.provider,
            "model": self.model,
            "mode": self.mode,
            "max_steps": self.max_steps,
            "steps_done": self.steps_done,
            "phase_status": self.phase_status,
            "findings": [f.to_dict() for f in self.findings],
            "history": self.history,
            "summary": self.summary,
            "done": self.done,
            "stop_reason": self.stop_reason,
            "graph": self.graph.to_dict(),
            "pentest_type": self.pentest_type,
            "standard": self.standard,
            "engagement": self.engagement,
            "hitl_steps": self.hitl_steps,
            "checklist": self.checklist,
            "gates": self.gates,
            "current_item": self.current_item,
            "scope_deny": self.scope_deny,
        }

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(self.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8"
        )

    @staticmethod
    def load(path: Path) -> "RunState":
        d = json.loads(Path(path).read_text(encoding="utf-8"))
        return RunState.from_dict(d)

    @staticmethod
    def from_dict(d: dict) -> "RunState":
        return RunState(
            run_id=d["run_id"],
            created=d["created"],
            targets=d["targets"],
            scope=d["scope"],
            provider=d["provider"],
            model=d["model"],
            mode=d.get("mode", "interactive"),
            max_steps=d.get("max_steps", 25),
            steps_done=d.get("steps_done", 0),
            phase_status=d.get("phase_status", {}),
            findings=[Finding.from_dict(f) for f in d.get("findings", [])],
            history=d.get("history", []),
            summary=d.get("summary", ""),
            done=d.get("done", False),
            stop_reason=d.get("stop_reason", ""),
            graph=TargetGraph.from_dict(d.get("graph")),
            pentest_type=d.get("pentest_type", ""),
            standard=d.get("standard", ""),
            engagement=d.get("engagement", ""),
            hitl_steps=d.get("hitl_steps", "off"),
            checklist=d.get("checklist", []),
            gates=d.get("gates", []),
            current_item=d.get("current_item", ""),
            scope_deny=d.get("scope_deny", []),
        )

    # ------------------------------------------------------------------ #
    def project(self, max_history: int = 12, phase: str = "") -> str:
        """Projecao compacta e textual do estado para o prompt do LLM.

        Inclui um resumo do grafo do alvo (Fase 4), opcionalmente
        relevance-aware para a fase informada.
        """
        lines = []
        lines.append(f"RUN: {self.run_id} (passo {self.steps_done}/{self.max_steps})")
        lines.append(f"ALVOS: {', '.join(self.targets)}")
        lines.append(f"ESCOPO PERMITIDO: {', '.join(self.scope)}")
        if self.scope_deny:
            lines.append(f"ALVOS NAO AUTORIZADOS (denylist): {', '.join(self.scope_deny)}")
        if self.pentest_type:
            header = f"TIPO DE PENTEST: {self.pentest_type}"
            if self.engagement:
                header += f" | engajamento={self.engagement}"
            if self.standard:
                header += f" | padrao={self.standard}"
            lines.append(header)
            lines.append(f"VALIDACAO HUMANA (HITL): {self.hitl_steps}")
            cl = self._render_checklist(phase=phase)
            if cl:
                lines.append(cl)
        phases = " | ".join(
            f"{p}:{self.phase_status.get(p, 'pendente')}" for p in PHASES
        )
        lines.append(f"FASES: {phases}")
        if self.summary:
            lines.append(f"RESUMO ACUMULADO: {self.summary}")
        lines.append(f"ACHADOS ({len(self.findings)}):")
        for f in self.findings:
            lines.append(
                f"  - [{f.severity}] {f.title} (alvo={f.target}, status={f.status})"
            )
        # Fase 14 / P1.4: grafo do alvo + historico carregam SAIDA DE FERRAMENTA
        # (banners, corpos, nomes descobertos) - conteudo controlado pelo alvo.
        # Vao no prompt dentro de bloco rotulado de dado nao confiavel, para o
        # Supervisor nao tratar texto do alvo como instrucao.
        untrusted = [self.graph.summary(phase=phase)]
        untrusted.append(
            f"HISTORICO RECENTE ({min(max_history, len(self.history))} ultimos):")
        for h in self.history[-max_history:]:
            untrusted.append(
                f"  passo {h.get('step')}: fase={h.get('phase')} | "
                f"objetivo={h.get('objective')} | comando={h.get('command')} | "
                f"status={h.get('status')} | digest={str(h.get('digest'))[:300]}"
            )
        lines.append(
            wrap_untrusted("\n".join(untrusted), source="grafo-do-alvo+historico"))
        return "\n".join(lines)

    def _render_checklist(self, phase: str = "") -> str:
        """Renderiza o checklist modelo com marcadores de progresso.

        Lista completa quando ha <= 40 itens; caso contrario, apenas a fase
        atual (ou a fase do item corrente) para caber no prompt.
        """
        if not self.checklist:
            return ""
        marks = {"concluido": "[x]", "em_progresso": "[~]",
                 "pulado": "[-]", "pendente": "[ ]"}
        items = self.checklist
        cur = next((c for c in items if c.get("id") == self.current_item), None)
        scope_phase = phase or (cur.get("phase") if cur else "")
        limited = len(items) > 40
        if limited and scope_phase:
            items = [c for c in items if c.get("phase") == scope_phase]
        header = "CHECKLIST" + (f" (fase {scope_phase})" if limited and scope_phase
                                else "")
        lines = [header + ":"]
        for c in items:
            mark = marks.get(c.get("status", "pendente"), "[ ]")
            gate = " (HITL)" if c.get("gate") else ""
            ptr = " <== ATUAL" if c.get("id") == self.current_item else ""
            lines.append(f"  {mark} {c.get('id')} [{c.get('phase')}] "
                         f"{c.get('title')}{gate}{ptr}")
        done = sum(1 for c in self.checklist if c.get("status") == "concluido")
        lines.append(f"  PROGRESSO: {done}/{len(self.checklist)} itens concluidos")
        return "\n".join(lines)

    def add_history(self, step: int, phase: str, objective: str,
                    command: str, status: str, raw_output: str = "") -> None:
        self.history.append(
            {
                "step": step,
                "ts": now_iso(),
                "phase": phase,
                "objective": objective,
                "command": command,
                "status": status,
                "digest": digest(raw_output, 1200),
            }
        )

    def merge_findings(self, new: List[Finding]) -> int:
        """Mescla achados deduplicando por (tipo, alvo, parametro) [Fase 4].

        Chave primaria: categoria (se informada) OU titulo normalizado, alvo e
        parametro. Preserva o comportamento legado (titulo+alvo) quando a
        categoria nao esta presente.
        """
        added = 0
        for f in new:
            norm = lambda s: re.sub(r"\W+", "", (s or "").lower())
            dup = False
            for x in self.findings:
                if x.target != f.target:
                    continue
                if f.category and x.category:
                    # chave estruturada: (tipo, alvo, parametro)
                    if (norm(x.category) == norm(f.category)
                            and (x.parameter or "") == (f.parameter or "")):
                        dup = True
                        break
                elif norm(x.title) == norm(f.title):
                    # legado: sem categoria, dedup por titulo normalizado
                    dup = True
                    break
            if not dup:
                self.findings.append(f)
                added += 1
        return added

    def renumber_findings(self) -> None:
        """Reatribui IDs sequenciais (F-01..F-N) na ordem atual.

        Garante unicidade: um mesmo lote de sintese gera IDs distintos e a
        deduplicacao entre lotes nunca produz colisao (ex.: varios F-01).
        A ordem de insercao e preservada, entao IDs existentes permanecem
        estaveis.
        """
        for idx, f in enumerate(self.findings, 1):
            f.id = f"F-{idx:02d}"