"""
pentagent.reporting.replay - Replay de um run SALVO, passo a passo (Fase 21).

Resolve o item "Itens menores" do README ("replay de run (state.json)").
Reconstroi a timeline de um run inteiramente a partir dos artefatos ja
persistidos (state.json + audit.jsonl) - NUNCA executa nenhum comando,
nao usa o Guard, nao toca a rede. Serve para revisar/depurar o que
aconteceu num run antigo sem reexecutar nada contra o alvo (diferente de
``pentagent retest``, que re-executa os achados contra o alvo real para
confirmar se persistem).

O diretorio do run pode ter sido copiado para outra maquina: tudo que
este modulo precisa e o ``state.json`` (``audit.jsonl`` e opcional - quando
presente, enriquece cada passo com o veredito do Guard e o exit_code/
duracao da execucao real).
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from pentagent.memory import RunState
from pentagent.safety.audit import AuditLog


@dataclass
class ReplayStep:
    step: int
    ts: str
    phase: str
    objective: str
    command: str
    status: str
    digest: str
    guard_verdict: str = ""
    guard_reason: str = ""
    guard_approved: Optional[bool] = None
    exit_code: Optional[int] = None
    duration_s: Optional[float] = None


@dataclass
class ReplayResult:
    run_id: str
    targets: List[str]
    provider: str
    model: str
    mode: str
    steps_done: int
    done: bool
    stop_reason: str
    findings_count: int
    steps: List[ReplayStep] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def load_replay(run_dir: Path) -> ReplayResult:
    """Monta a timeline de um run SALVO, sem executar nada.

    Le ``state.json`` (obrigatorio - levanta ``FileNotFoundError`` se
    ausente) e ``audit.jsonl`` (opcional). Os eventos de auditoria sao
    casados por NUMERO DE PASSO (nao por texto do comando - o mesmo
    comando pode se repetir em passos diferentes do run).
    """
    run_dir = Path(run_dir)
    st_path = run_dir / "state.json"
    if not st_path.exists():
        raise FileNotFoundError(f"state.json nao encontrado em {run_dir}")
    state = RunState.load(st_path)

    guard_by_step: Dict[int, dict] = {}
    exec_by_step: Dict[int, dict] = {}
    audit_path = run_dir / "audit.jsonl"
    if audit_path.exists():
        for e in AuditLog(run_dir).read_all():
            step = e.get("step")
            if step is None:
                continue
            if e.get("event") == "guard":
                guard_by_step[step] = e
            elif e.get("event") == "executed":
                exec_by_step[step] = e

    steps: List[ReplayStep] = []
    for h in state.history:
        step_no = h.get("step", 0)
        g = guard_by_step.get(step_no, {})
        ex = exec_by_step.get(step_no, {})
        steps.append(ReplayStep(
            step=step_no, ts=h.get("ts", ""), phase=h.get("phase", ""),
            objective=h.get("objective", ""), command=h.get("command", ""),
            status=h.get("status", ""), digest=h.get("digest", ""),
            guard_verdict=g.get("verdict", ""), guard_reason=g.get("reason", ""),
            guard_approved=g.get("approved"),
            exit_code=ex.get("exit_code"), duration_s=ex.get("duration_s"),
        ))

    return ReplayResult(
        run_id=state.run_id, targets=state.targets, provider=state.provider,
        model=state.model, mode=state.mode, steps_done=state.steps_done,
        done=state.done, stop_reason=state.stop_reason,
        findings_count=len(state.findings), steps=steps,
    )
