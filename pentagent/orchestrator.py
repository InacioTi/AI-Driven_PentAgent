"""
pentagent.orchestrator - Controller deterministico do loop agente.

Arquitetura (inspirada em PentestGPT V2 / CAI, alinhada ao curso AI-Driven
Pentest):

    Estado persistente (memory.RunState)
        |
    SUPERVISOR (LLM) ---- decisao validada pelo controller
        |
    EXECUTOR (LLM) ------ comando proposto
        |
    GUARD (deterministico) -> scope + risk + aprovacao humana (HITL)
        |
    TOOLS (dispatch) ---- saida capturada, digest na memoria
        |
    AUDIT (JSONL) ------- cada evento registrado

O controller nunca confia cegamente no LLM: valida JSON, escopo, risco,
repeticoes e stop conditions a cada passo.
"""
from __future__ import annotations

import datetime
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

from rich.console import Console

from pentagent import config as role_config
from pentagent.memory import PHASES, Finding, RunState, now_iso
from pentagent.safety.audit import AuditLog, write_transcript
from pentagent.safety.guard import BLOCKED, CAUTION, SAFE, Guard
from pentagent.safety.scope import Scope
from pentagent.safety.untrusted import wrap_untrusted
from pentagent.supervisor import SUPERVISOR_SYSTEM, parse_decision
from pentagent.verifier import VERIFIER_SYSTEM, evidence_differs, parse_verification
from pentagent.executor import (
    EXECUTOR_SYSTEM, SYNTH_SYSTEM, parse_call, parse_findings,
)
from pentagent.tools import catalog_text, dispatch
from pentagent.tools.base import TYPED_TOOLS, parse_output
from pentagent.tools.spec import (
    ToolValidationError,
    build_command,
    get_spec,
    noise_of,
)
from pentagent.tools.session import SESSION
from pentagent.knowledge import mitre
from pentagent.engagements.profiles import Engagement, load_type

console = Console()

RISK_POLICY_DEFAULT = {"safe": "auto", "caution": "ask", "blocked": "never"}


def _role_meta(clients: dict) -> dict:
    """(provider, model) observado por papel, para auditoria e banner.

    Tolera clientes injetados sem atributos (ex.: MockClient nos testes).
    """
    meta = {}
    for role, c in clients.items():
        prov = getattr(c, "provider", "") or c.__class__.__name__
        model = getattr(c, "model", "") or "-"
        meta[role] = (str(prov), str(model))
    return meta


@dataclass
class RunConfig:
    targets: List[str]
    scope_entries: List[str]
    provider: str = "ollama"
    model: str = "llama3.2"
    base_url: Optional[str] = None
    api_key: Optional[str] = None
    temperature: float = 0.2
    mode: str = "interactive"          # interactive | auto | dry
    max_steps: int = 25
    run_id: str = ""
    runs_dir: Path = field(default_factory=lambda: Path("runs"))
    auto_yes: bool = False             # aprova caution automaticamente
    timeout_cmd: float = 90
    focus_phase: str = ""
    # Fase 10: tipo de pentest, escopo estruturado e validacao humana (HITL).
    pentest_type: str = ""             # web | api | mobile | ai | infra
    engagement: str = ""               # nome do engajamento
    standard: str = ""                 # padrao publico (preenchido pelo tipo)
    scope_deny: List[str] = field(default_factory=list)   # alvos NAO autorizados
    hitl_steps: str = "phase"          # off | phase | item


class Orchestrator:
    def __init__(self, cfg: RunConfig, llm=None, clients=None, approver=None):
        self.cfg = cfg
        # Fase 10: callback de aprovacao HITL injectable (testes/pipeline).
        # Assinatura: approver(kind, key, what) -> bool. None = stdin padrao.
        self._approver = approver
        run_id = cfg.run_id or (
            "run-" + datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
            + "-" + uuid.uuid4().hex[:6]
        )
        cfg.run_id = run_id
        self.run_dir = Path(cfg.runs_dir) / run_id
        self.run_dir.mkdir(parents=True, exist_ok=True)

        # Fase 10: resolve o TIPO de pentest (levanta ValueError se desconhecido)
        # e carrega o checklist modelo. Sem tipo, o run e generico (legado).
        self.engagement: Optional[Engagement] = None
        if cfg.pentest_type:
            self.engagement = load_type(cfg.pentest_type)
            cfg.pentest_type = self.engagement.id
            if not cfg.standard:
                cfg.standard = self.engagement.standard

        self.scope = Scope(cfg.scope_entries, cfg.scope_deny)
        self.guard = Guard(self.scope)
        self.audit = AuditLog(self.run_dir)

        self.risk_policy = dict(RISK_POLICY_DEFAULT)
        if cfg.mode == "dry":
            self.risk_policy = {"safe": "never", "caution": "never", "blocked": "never"}
        elif cfg.auto_yes:
            self.risk_policy["caution"] = "auto"

        # Roteamento por papel (Fase 1): um cliente LLM por papel.
        # Precedencia: clients explicitos > llm unico injetado (testes/mock) >
        # config/roles.yaml + env > --provider/--model do CLI.
        if clients is not None:
            self.clients = dict(clients)
            for role in role_config.ROLES:
                self.clients.setdefault(role, self.clients["supervisor"])
        elif llm is not None:
            self.clients = {role: llm for role in role_config.ROLES}
        else:
            self.clients = role_config.build_clients(
                default_provider=cfg.provider, default_model=cfg.model,
                base_url=cfg.base_url, api_key=cfg.api_key,
                temperature=cfg.temperature,
            )
        # self.llm mantido como apelido do supervisor (compatibilidade).
        self.llm = self.clients["supervisor"]
        self.role_meta = _role_meta(self.clients)
        self.approve_all_caution = False
        self._noop_streak = 0  # decisoes seguidas do supervisor sem progresso
        self._verified_ids = set()  # achados ja submetidos a verificacao pareada
        # Fase 10: controle dos portoes de validacao humana (HITL).
        self._entered_phases = set()   # fases ja liberadas pelo operador
        self._approved_phases = set()
        self._denied_phases = set()    # fases recusadas (nao re-pergunta)
        self._gated_items = set()      # itens ja avaliados no portao

        checklist = self.engagement.initial_checklist() if self.engagement else []
        state = RunState(
            run_id=run_id, created=now_iso(), targets=cfg.targets,
            scope=cfg.scope_entries, provider=cfg.provider, model=cfg.model,
            mode=cfg.mode, max_steps=cfg.max_steps,
            phase_status={p: "pendente" for p in PHASES},
            pentest_type=cfg.pentest_type, standard=cfg.standard,
            engagement=cfg.engagement, hitl_steps=cfg.hitl_steps,
            checklist=checklist, scope_deny=list(cfg.scope_deny or []),
        )
        self.state = state
        state.save(self._state_path())
        self.audit.lifecycle("run criado", targets=cfg.targets, scope=cfg.scope_entries,
                             provider=cfg.provider, model=cfg.model, mode=cfg.mode,
                             pentest_type=cfg.pentest_type or "(generico)",
                             engagement=cfg.engagement or "",
                             standard=cfg.standard or "",
                             scope_deny=list(cfg.scope_deny or []),
                             hitl_steps=cfg.hitl_steps)

    # ------------------------------------------------------------------ #
    def _state_path(self) -> Path:
        return self.run_dir / "state.json"

    # ------------------------------------------------------------------ #
    def run(self) -> RunState:
        console.print(f"[bold]run[/bold] {self.cfg.run_id} | alvo={self.cfg.targets}"
                      f" | modo={self.cfg.mode}")
        if len({(p, m) for p, m in self.role_meta.values()}) > 1:
            console.print(f"  [dim]papeis: {role_config.describe(self.role_meta)}[/dim]")
        else:
            console.print(f"  [dim]modelo: {self.cfg.provider}/{self.cfg.model}[/dim]")
        mode_hint = {
            "interactive": "voce aprovara comandos intrusivos quando solicitado",
            "auto": "comandos SAFE executam automaticamente; intrusivos exigem aprovacao" if not self.cfg.auto_yes
                    else "todos os comandos nao-bloqueados executam automaticamente (--yes)",
            "dry": "nenhum comando sera executado (somente plano)",
        }[self.cfg.mode]
        console.print(f"  {mode_hint} | Ctrl+C encerra com graca e gera relatorio")

        # Fase 6: rehidrata sessoes persistidas (state.json) no store de execucao
        # para que http_request/dir_fuzz reusem cookies sem novo login.
        n_sessions = SESSION.hydrate(self.state.graph.sessions)
        if n_sessions:
            console.print(f"  [dim]sessoes reidratadas do grafo: {n_sessions}[/dim]")

        try:
            while self.state.steps_done < self.cfg.max_steps and not self.state.done:
                if Guard.check_kill_switch(self.run_dir):
                    self.state.stop_reason = "kill switch acionado (arquivo kill.flag)"
                    self.audit.lifecycle("kill switch")
                    console.print("[red]KILL SWITCH acionado - encerrando[/red]")
                    break
                self._step()
        except KeyboardInterrupt:
            console.print("\n[yellow]interrompido pelo operador (Ctrl+C)[/yellow]")
            self.state.stop_reason = "interrompido pelo operador (Ctrl+C)"
            self.audit.lifecycle("interrompido pelo operador")

        if not self.state.done and not self.state.stop_reason:
            self.state.stop_reason = f"limite de passos ({self.cfg.max_steps}) atingido"

        # sintese de achados ao final (se ainda nao houve update_findings tardio)
        self._synthesize(force=False)
        self.state.done = True
        self.state.save(self._state_path())
        self.audit.lifecycle("run finalizado", stop_reason=self.state.stop_reason,
                             findings=len(self.state.findings))
        return self.state

    # ---------------- Fase 10: validacao humana (HITL) ---------------- #
    def _hitl_active(self) -> bool:
        return bool(self.state.pentest_type) and self.cfg.hitl_steps != "off"

    def _current_item(self, phase: str):
        """Primeiro item do checklist nao finalizado da fase (ou None)."""
        for c in self.state.checklist:
            if c.get("phase") == phase and c.get("status") in (
                    "pendente", "em_progresso"):
                return c
        return None

    def _set_item_status(self, item_id: str, status: str,
                         approved: Optional[bool] = None):
        for c in self.state.checklist:
            if c.get("id") == item_id:
                c["status"] = status
                if approved is not None:
                    c["approved"] = bool(approved)
                return c
        return None

    def _activate_phase_items(self, phase: str) -> None:
        for c in self.state.checklist:
            if c.get("phase") == phase and c.get("status") == "pendente":
                c["status"] = "em_progresso"

    def _advance_item(self, phase: str) -> None:
        """Marca o item corrente da fase como concluido (1 passo = 1 item)."""
        if not self.engagement:
            return
        cur = self._current_item(phase)
        if not cur:
            return
        self._set_item_status(cur["id"], "concluido", approved=True)
        self.state.current_item = ""

    def _stdin_gate(self, kind: str, key: str, what: str) -> bool:
        """Portao interativo HITL pelo stdin (nao-interativo -> auto-aprova)."""
        try:
            print()
            print(f"  [VALIDACAO HUMANA] {what}")
            ans = input("  aprovar e seguir? [s/N] ").strip().lower()
        except (EOFError, OSError):
            self.audit.log("hitl_gate", kind=kind, key=key, approved=True,
                           auto_no_stdin=True)
            return True
        return ans in ("s", "sim", "y", "yes")

    def _ask_gate(self, kind: str, key: str, what: str) -> bool:
        if self._approver is not None:
            try:
                return bool(self._approver(kind, key, what))
            except Exception as e:
                self.audit.log("hitl_gate_error", kind=kind, key=key,
                               error=str(e))
                return False
        return self._stdin_gate(kind, key, what)

    def _maybe_gate(self, step_no: int, phase: str, objective: str) -> bool:
        """Portao de validacao humana antes de cada etapa importante.

        Modos:
          - `phase` (default): portao ao iniciar cada fase E antes de itens
            marcados como `gate` (ex.: exploracao, credenciais, injecao).
          - `item`: portao antes de TODO item do checklist.
          - `off`: sem portoes.
        Retorna True se o passo pode prosseguir; False se recusado (passo pulado).
        """
        if not self._hitl_active():
            return True

        # fase recusada anteriormente: nao repete a pergunta nem executa
        if phase in self._denied_phases:
            self.audit.log("hitl_gate_skip", step=step_no, kind="fase", key=phase,
                           reason="fase recusada anteriormente")
            self.state.add_history(step_no, phase, objective, "(gate HITL)",
                                   "gate_recusado",
                                   f"fase '{phase}' recusada pelo operador")
            self._noop_streak += 1
            return False

        gates = []
        if phase not in self._entered_phases:
            gates.append(("fase", phase, f"iniciar a fase '{phase}'"))
        item = self._current_item(phase)
        if item is not None:
            need = self.cfg.hitl_steps == "item" or bool(item.get("gate"))
            if need and item.get("id") not in self._gated_items:
                gates.append(("item", item["id"],
                              f"executar item {item['id']}: {item.get('title')}"))
        if not gates:
            return True

        self.state.current_item = item["id"] if item else ""
        for kind, key, what in gates:
            approved = self._ask_gate(kind, key, what)
            self.state.gates.append({
                "step": step_no, "kind": kind, "key": key, "what": what,
                "approved": approved, "ts": now_iso(),
            })
            self.audit.log("hitl_gate", step=step_no, kind=kind, key=key,
                           what=what, approved=approved)
            if approved:
                continue
            console.print(f"  [yellow]HITL[/yellow] recusado: {what}")
            if kind == "fase":
                self._denied_phases.add(key)
            else:
                self._gated_items.add(key)
                self._set_item_status(key, "pulado", approved=False)
            self.state.add_history(step_no, phase, objective, "(gate HITL)",
                                   "gate_recusado", f"{kind}:{key} recusado")
            self._noop_streak += 1
            self.state.save(self._state_path())
            return False

        # todas as aprovacoes concedidas -> libera fase e itens
        if phase not in self._entered_phases:
            for p in list(self._entered_phases):
                if p == phase:
                    continue
                for c in self.state.checklist:
                    if c.get("phase") == p and c.get("status") == "em_progresso":
                        c["status"] = "concluido"
            self._entered_phases.add(phase)
            self._approved_phases.add(phase)
            self._activate_phase_items(phase)
        for kind, key, _what in gates:
            if kind == "item":
                self._gated_items.add(key)
                self._set_item_status(key, "em_progresso", approved=True)
        self.state.save(self._state_path())
        return True

    # ------------------------------------------------------------------ #
    def _step(self) -> None:
        step_no = self.state.steps_done + 1
        projection = self.state.project()

        # stall guard: supervisor sem progresso repetido -> controller assume
        if self._noop_streak >= 3:
            self._controller_fallback(step_no)
            return

        # ---------------- SUPERVISOR ---------------- #
        sup_prompt = projection + "\n\n" + catalog_text()
        if self._noop_streak:
            sup_prompt += (
                "\n\nNOTA DO CONTROLLER: " + str(self._noop_streak)
                + " decisao(oes) update_findings sem novos achados. NAO repita "
                "update_findings. Escolha UMA tarefa concreta (action=task) "
                "executavel com uma ferramenta do catalogo, ou done se nao ha "
                "mais o que fazer."
            )
        sup_prov, sup_model = self.role_meta["supervisor"]
        self.audit.llm_call("supervisor", sup_prov, sup_model, len(sup_prompt))
        try:
            sup_raw = self.clients["supervisor"].chat(SUPERVISOR_SYSTEM, sup_prompt)
        except Exception as e:
            console.print(f"[red]falha no supervisor: {e}[/red]")
            self.state.stop_reason = f"erro no provedor LLM: {e}"
            self.state.done = True
            return
        decision = parse_decision(sup_raw)
        write_transcript(self.run_dir, f"{step_no}-supervisor",
                         f"SUPERVISOR decidiu: {decision.action}", sup_raw)
        self.audit.log("supervisor_decision", step=step_no, action=decision.action,
                       phase=decision.phase, objective=decision.objective)

        if decision.action == "done":
            console.print("[bold cyan]supervisor: run concluido[/bold cyan]")
            self.state.done = True
            self.state.stop_reason = "supervisor declarou conclusao"
            return
        if decision.action == "update_findings":
            before = (len(self.state.findings), len(self.state.history))
            self._synthesize(force=True)
            after = (len(self.state.findings), len(self.state.history))
            if after == before:
                self._noop_streak += 1
                console.print(
                    f"  [yellow]aviso:[/yellow] update_findings sem novos dados "
                    f"(streak {self._noop_streak})")
            else:
                self._noop_streak = 0
            self.state.steps_done = step_no
            self.state.save(self._state_path())
            return
        self._noop_streak = 0

        phase, objective = decision.phase, decision.objective
        if phase not in PHASES:
            phase = "recon"
        if not objective:
            objective = f"continuar fase {phase}"
        if self.cfg.focus_phase and phase != self.cfg.focus_phase:
            console.print(f"  [dim]tarefa fora do foco ({phase}) ignorada[/dim]")
            self.state.steps_done = step_no
            return

        # repeticao de tarefa que acabou de falhar -> nota para mudar abordagem
        last = self.state.history[-1] if self.state.history else None
        if last and last.get("status") in ("falha", "timeout", "bloqueado", "recusado") \
                and last.get("objective", "").startswith(objective[:40]):
            objective += " (NOTA: abordagem anterior falhou; proponha outra estrategia ou done)"

        # ---------------- VALIDACAO HUMANA (HITL, Fase 10) -------- #
        if not self._maybe_gate(step_no, phase, objective):
            self.state.steps_done = step_no
            self.state.save(self._state_path())
            return

        # ---------------- VERIFICACAO (Fase 2) ---------------- #
        if phase == "verify" and self.state.findings:
            self._verify_findings(step_no)
            return

        # ---------------- EXECUTOR ---------------- #
        exec_prompt = (
            f"ESTADO DO RUN:\n{self.state.project(phase=phase)}\n\n"
            f"TAREFA ATUAL:\n  fase: {phase}\n  objetivo: {objective}\n\n"
            f"{catalog_text()}\n\nProponha o comando para esta tarefa."
        )
        exec_prov, exec_model = self.role_meta["executor"]
        self.audit.llm_call("executor", exec_prov, exec_model, len(exec_prompt))
        try:
            exec_raw = self.clients["executor"].chat(EXECUTOR_SYSTEM, exec_prompt)
        except Exception as e:
            console.print(f"[red]falha no executor: {e}[/red]")
            self.state.add_history(step_no, phase, objective, "(sem comando)",
                                   "falha", str(e))
            self.state.steps_done = step_no
            self.state.save(self._state_path())
            return
        call = parse_call(exec_raw)

        # ---------------- FERRAMENTA TIPADA (Fase 3) ---------------- #
        # Se o executor propos uma chamada estruturada {tool, params}, os
        # argumentos sao validados contra o schema ANTES de montar o comando.
        if call.tool in TYPED_TOOLS and call.params:
            try:
                call.command = build_command(call.tool, call.params)
                # Fase 14 / P1.3: monta tambem o ARGV para execucao SEM shell.
                # A string canonica acima continua sendo a fonte de verdade
                # para Guard/auditoria/politica de ruido; o argv e apenas o
                # transporte de execucao (shell=False).
                try:
                    spec = get_spec(call.tool)
                    call.argv = spec.argv(call.params) or [] if spec else []
                except ToolValidationError as e:
                    console.print(f"  [yellow]argv invalido:[/yellow] {e}")
                    self.audit.log("tool_invalid", step=step_no, tool=call.tool,
                                   error=str(e))
                    self.state.add_history(step_no, phase, objective,
                                           "(tool invalida)", "falha",
                                           f"schema: {e}")
                    self.state.steps_done = step_no
                    self.state.save(self._state_path())
                    return
            except ToolValidationError as e:
                console.print(f"  [yellow]tool invalida:[/yellow] {e}")
                self.audit.log("tool_invalid", step=step_no, tool=call.tool,
                               error=str(e))
                self.state.add_history(step_no, phase, objective,
                                       "(tool invalida)", "falha", f"schema: {e}")
                self.state.steps_done = step_no
                self.state.save(self._state_path())
                return

        write_transcript(self.run_dir, f"{step_no}-executor",
                         f"EXECUTOR: {call.tool}", exec_raw)
        self.audit.command_generated(step_no, call.tool, call.command, objective)

        if call.tool == "none" or not call.command:
            console.print(f"  [dim]executor nao propoe comando: {call.rationale}[/dim]")
            self.state.add_history(step_no, phase, objective, "(sem comando)",
                                   "sem_proposta", call.rationale)
            self.state.steps_done = step_no
            self.state.save(self._state_path())
            return

        # ---------------- GUARD ---------------- #
        g = self.guard.evaluate(call.command)
        approved = False
        if g.verdict == BLOCKED:
            approved = False
        elif self.cfg.mode == "dry":
            # em dry nada executa: apenas registra o plano proposto
            g.verdict = "DRY"
            g.reason = g.reason + " | modo dry: execucao suprimida"
        else:
            approved = Guard.request_approval(
                call.command, g,
                {"safe": "auto",
                 "caution": "auto" if self.approve_all_caution
                 else self.risk_policy["caution"],
                 "blocked": "never"},
                noise=noise_of(call.command),
            )

        self.audit.guard(step_no, call.command, g.verdict, g.reason, approved)

        if self.cfg.mode == "dry" and g.verdict not in (BLOCKED,):
            console.print(f"  [cyan]dry[/cyan] | {call.command}")
            self.state.add_history(step_no, phase, objective, call.command,
                                   "dry_run", g.reason)
            self.state.steps_done = step_no
            self.state.save(self._state_path())
            return

        if not approved:
            label = {"blocked": "[red]BLOQUEADO[/red]", "caution": "[yellow]recusado[/yellow]"}.get(
                g.verdict, "[yellow]recusado[/yellow]")
            console.print(f"  {label} pelo guard: {g.reason}")
            self.state.add_history(step_no, phase, objective, call.command,
                                   "bloqueado", f"guard: {g.reason}")
            self.state.steps_done = step_no
            self.state.save(self._state_path())
            return

        # ---------------- EXECUCAO ---------------- #
        if g.verdict == CAUTION:
            console.print(f"  [yellow]executando (aprovado)[/yellow] {call.command}")
        else:
            console.print(f"  [dim]executando[/dim] {call.command}")

        result = dispatch(call.command, run_dir=self.run_dir,
                          timeout=self.cfg.timeout_cmd,
                          argv=(call.argv or None))
        self.audit.executed(step_no, call.command, result.exit_code,
                            round(result.duration_s, 2), len(result.output))
        write_transcript(self.run_dir, f"{step_no}-saida",
                         f"SAIDA: {call.command}", result.output[:8000])

        status = "ok"
        if getattr(result, "killed", False):
            # Fase 14 / P1.2: o kill switch matou um comando em voo.
            status = "morto (kill switch)"
            self.audit.lifecycle("kill switch em comando em voo",
                                 step=step_no, command=call.command)
        elif result.timed_out:
            status = "timeout"
        elif result.exit_code not in (0, None):
            status = "falha"
        console.print(
            f"  [green]ok[/green] ({result.duration_s:.1f}s, {len(result.output)}B)"
            if status == "ok" else f"  [yellow]{status}[/yellow] ({result.duration_s:.1f}s)"
        )

        self.state.add_history(step_no, phase, objective, call.command, status,
                               result.output)
        self._ingest_graph(step_no, call.tool, call.command, result.output)
        if phase in self.state.phase_status:
            self.state.phase_status[phase] = "em_progresso"
        if status == "ok":
            self._advance_item(phase)
        self.state.steps_done = step_no
        self.state.save(self._state_path())

    # ------------------------------------------------------------------ #
    def _ingest_graph(self, step_no: int, tool: str, command: str,
                      output: str) -> dict:
        """Alimenta o grafo do alvo (Fase 4) com o resultado parseado.

        Nunca levanta excecao: falha de parse vira evento de auditoria e o
        run continua (memoria e best-effort).
        """
        try:
            parsed = parse_output(tool, output)
            added = self.state.graph.ingest(tool, parsed, command)
            if added:
                self.audit.log("graph_update", step=step_no, tool=tool,
                               command=command, **added)
            return added
        except Exception as e:
            self.audit.log("graph_error", step=step_no, tool=tool, error=str(e))
            return {}

    # ------------------------------------------------------------------ #
    def _controller_fallback(self, step_no: int) -> None:
        """Stall guard deterministico: o controller assume a tarefa.

        Disparado apos >= 3 decisoes consecutivas do supervisor sem progresso
        (p.ex. modelos pequenos que repetem update_findings). Executa uma
        tarefa padrao SAFE diretamente, sem chamada a LLM, garantindo que o
        run sempre produza observacao util.
        """
        self._noop_streak = 0
        target = self.state.targets[0] if self.state.targets else ""
        probed = any("http_probe" in str(h.get("command", ""))
                     for h in self.state.history)
        if not probed:
            phase = "recon"
            command = f"http_probe {target}".strip()
            objective = "tarefa padrao do controller: sondar o alvo (stall guard)"
        else:
            phase = "enumerate"
            command = f"dirfuzz {target}".strip()
            objective = "tarefa padrao do controller: mapear diretorios (stall guard)"
        console.print(f"  [yellow]stall guard[/yellow] controller assume: {command}")
        self.audit.log("controller_fallback", step=step_no, command=command,
                       reason="supervisor sem progresso (update_findings repetido)")

        g = self.guard.evaluate(command)
        self.audit.guard(step_no, command, g.verdict, g.reason, g.verdict == SAFE)
        if g.verdict != SAFE:
            console.print(f"  [red]stall guard bloqueado:[/red] {g.reason}")
            self.state.add_history(step_no, phase, objective, command,
                                   "bloqueado", f"guard: {g.reason}")
        elif self.cfg.mode == "dry":
            self.state.add_history(step_no, phase, objective, command,
                                   "dry_run",
                                   "modo dry: execucao suprimida (stall guard)")
            console.print(f"  [cyan]dry[/cyan] | {command}")
        else:
            result = dispatch(command, run_dir=self.run_dir,
                              timeout=self.cfg.timeout_cmd)
            self.audit.executed(step_no, command, result.exit_code,
                                round(result.duration_s, 2), len(result.output))
            write_transcript(self.run_dir, f"{step_no}-saida",
                             f"SAIDA: {command}", result.output[:8000])
            status = "ok"
            if result.timed_out:
                status = "timeout"
            elif result.exit_code not in (0, None):
                status = "falha"
            console.print(
                f"  [green]ok[/green] ({result.duration_s:.1f}s, "
                f"{len(result.output)}B)"
                if status == "ok"
                else f"  [yellow]{status}[/yellow] ({result.duration_s:.1f}s)"
            )
            self.state.add_history(step_no, phase, objective, command, status,
                                   result.output)
            self._ingest_graph(step_no, command.split()[0], command,
                               result.output)
            if phase in self.state.phase_status:
                self.state.phase_status[phase] = "em_progresso"
        self.state.steps_done = step_no
        self.state.save(self._state_path())

    # ------------------------------------------------------------------ #
    def _guarded_execute(self, step_no: int, command: str) -> dict:
        """Executa UM comando pelo mesmo caminho seguro do loop principal.

        Retorna {"status", "output", "ran", "reason"}. Respeita o modo dry e a
        politica de risco/aprovacao. Usado pela verificacao pareada (Fase 2).
        """
        g = self.guard.evaluate(command)
        if g.verdict == BLOCKED:
            self.audit.guard(step_no, command, g.verdict, g.reason, False)
            return {"status": "bloqueado", "output": f"guard: {g.reason}",
                    "ran": False, "reason": g.reason}
        if self.cfg.mode == "dry":
            self.audit.guard(step_no, command, "DRY",
                             g.reason + " | modo dry: execucao suprimida", False)
            return {"status": "dry_run", "output": g.reason, "ran": False,
                    "reason": g.reason}
        approved = Guard.request_approval(
            command, g,
            {"safe": "auto",
             "caution": "auto" if self.approve_all_caution
             else self.risk_policy["caution"],
             "blocked": "never"},
            noise=noise_of(command),
        )
        self.audit.guard(step_no, command, g.verdict, g.reason, approved)
        if not approved:
            return {"status": "bloqueado", "output": f"guard: {g.reason}",
                    "ran": False, "reason": g.reason}
        result = dispatch(command, run_dir=self.run_dir, timeout=self.cfg.timeout_cmd)
        self.audit.executed(step_no, command, result.exit_code,
                            round(result.duration_s, 2), len(result.output))
        write_transcript(self.run_dir, f"{step_no}-verify",
                         f"VERIFICACAO: {command}", result.output[:8000])
        status = "ok"
        if result.timed_out:
            status = "timeout"
        elif result.exit_code not in (0, None):
            status = "falha"
        return {"status": status, "output": result.output, "ran": True,
                "reason": ""}

    # ------------------------------------------------------------------ #
    def _verify_findings(self, step_no: int, max_findings: int = 3) -> None:
        """Fase 2: valida achados candidatos por evidencia pareada.

        Para cada achado candidato ainda nao submetido, o VERIFICADOR propoe um
        par controle x exploit; o controller executa os dois pelo Guard e,
        deterministicamente, promove o achado a 'confirmado' somente quando o
        exploit respondeu com sucesso E a saida difere do controle.
        """
        candidates = [f for f in self.state.findings
                      if f.status != "confirmado"
                      and f.id not in self._verified_ids][:max_findings]
        if not candidates:
            console.print("  [dim]verify: nenhum achado candidato pendente[/dim]")
            self.state.add_history(step_no, "verify", "validar achados",
                                   "(verificacao)", "ok",
                                   "nenhum achado pendente de validacao")
            self._advance_item("verify")
            self.state.steps_done = step_no
            self.state.save(self._state_path())
            return

        ver_prov, ver_model = self.role_meta["verifier"]
        for f in candidates:
            self._verified_ids.add(f.id)
            prompt = (
                f"ESCOPO PERMITIDO: {', '.join(self.state.scope)}\n"
                f"ALVOS: {', '.join(self.state.targets)}\n\n"
                f"ACHADO CANDIDATO:\n"
                f"  id: {f.id}\n  titulo: {f.title}\n  severidade: {f.severity}\n"
                f"  alvo: {f.target}\n  fase: {f.phase}\n"
                f"  descricao: {f.description}\n"
                f"  evidencia atual (DADO NAO CONFIAVEL):\n"
                f"{wrap_untrusted(f.evidence or '(sem evidencia)', source='achado:' + f.id, max_chars=1500)}\n\n"
                f"{catalog_text()}\n\nProponha o par controle x exploit."
            )
            self.audit.llm_call("verifier", ver_prov, ver_model, len(prompt))
            try:
                raw = self.clients["verifier"].chat(VERIFIER_SYSTEM, prompt)
            except Exception as e:
                console.print(f"  [yellow]verifier falhou: {e}[/yellow]")
                f.verification = f"verificacao indisponivel: {e}"
                continue
            plan = parse_verification(raw)
            write_transcript(self.run_dir, f"{step_no}-verifier",
                             f"VERIFICADOR: {f.id}", raw[:6000])
            if not plan.ok():
                f.verification = "plano de verificacao invalido (sem comandos)"
                continue
            console.print(f"  [cyan]verify[/cyan] {f.id}: controle vs exploit")
            ctrl = self._guarded_execute(step_no, plan.baseline_command)
            exp = self._guarded_execute(step_no, plan.exploit_command)
            f.evidence_control = (ctrl.get("output") or "")[:2000]
            self.audit.log("verify", step=step_no, finding=f.id,
                           baseline=plan.baseline_command,
                           exploit=plan.exploit_command,
                           control_status=ctrl.get("status"),
                           exploit_status=exp.get("status"))
            if self.cfg.mode == "dry" or not (ctrl["ran"] and exp["ran"]):
                f.verification = (
                    "nao confirmado: execucao suprimida/bloqueada "
                    f"(controle={ctrl.get('status')}, exploit={exp.get('status')})"
                )
            else:
                differs, motivo = evidence_differs(ctrl, exp)
                if differs:
                    f.status = "confirmado"
                    f.verification = ("CONFIRMADO por contraste controle/exploit: "
                                      + motivo)
                else:
                    f.status = "candidato"
                    f.verification = "mantido como candidato: " + motivo
            console.print(f"    -> {f.id} status={f.status} "
                          f"({f.verification[:80]})")
            self.state.add_history(
                step_no, "verify", f"validar {f.id}: {f.title}",
                plan.exploit_command, "ok",
                f"controle: {plan.baseline_command}\n"
                f"exploit: {plan.exploit_command}\n"
                f"resultado: {f.verification}")

        if "verify" in self.state.phase_status:
            self.state.phase_status["verify"] = "em_progresso"
        self._advance_item("verify")
        self.state.steps_done = step_no
        self.state.save(self._state_path())

    # ------------------------------------------------------------------ #
    def _synthesize(self, force: bool = False) -> None:
        """Extrai achados do historico via LLM (SINTETIZADOR)."""
        if not self.state.history:
            if force:
                console.print("  [dim]sintese: sem historico ainda; nada a extrair[/dim]")
            return
        hist_txt = "\n".join(
            f"passo {h['step']} [{h['phase']}] comando: {h['command']}\n"
            f"status: {h['status']}\nsaida:\n{h['digest']}\n"
            for h in self.state.history
        )
        if not force and not self.state.history:
            return
        # Fase 14 / P1.4: o historico carrega saida de ferramenta (conteudo do
        # alvo) -> entra delimitado como dado nao confiavel no prompt do Synth,
        # para o alvo nao conseguir "plantar" achados/instrucoes no prompt.
        prompt = (f"ALVOS: {', '.join(self.state.targets)}\n"
                  f"ESCOPO: {', '.join(self.state.scope)}\n\n"
                  f"HISTORICO (DADO NAO CONFIAVEL):\n"
                  f"{wrap_untrusted(hist_txt, source='historico-de-execucao', max_chars=12000)}")
        syn_prov, syn_model = self.role_meta["synth"]
        self.audit.llm_call("sintetizador", syn_prov, syn_model, len(prompt))
        try:
            raw = self.clients["synth"].chat(SYNTH_SYSTEM, prompt)
        except Exception as e:
            console.print(f"[yellow]sintese falhou: {e}[/yellow]")
            return
        items = parse_findings(raw)
        new = []
        for i, it in enumerate(items):
            if not isinstance(it, dict):
                continue
            new.append(Finding(
                id="",  # atribuido apos a mesclagem (ver renumber_findings)
                title=str(it.get("title", "")).strip() or "(sem titulo)",
                severity=str(it.get("severity", "Info")).title().strip() or "Info",
                target=str(it.get("target", "")).strip(),
                phase=str(it.get("phase", "")).strip(),
                description=str(it.get("description", "")).strip(),
                evidence=str(it.get("evidence", "")).strip()[:4000],
                remediation=str(it.get("remediation", "")).strip(),
                status=str(it.get("status", "candidato")).strip().lower() or "candidato",
                category=str(it.get("category", "")).strip(),
                parameter=str(it.get("parameter", "")).strip(),
            ))
        added = self.state.merge_findings(new)
        self.state.renumber_findings()
        for f in self.state.findings:
            tech = mitre.map_finding(f)
            self.state.graph.sync_vuln(f.id, f.target, f.title,
                                       f.category, f.parameter,
                                       tech["technique"])
            self.audit.finding(f.id, f.title, f.severity,
                               technique=tech["technique_id"])
        write_transcript(self.run_dir, "sintese", "SINTETIZADOR", raw[:8000])
        console.print(f"  [bold]sintese:[/bold] {added} novo(s) achado(s) "
                      f"(total {len(self.state.findings)})")
        self.state.save(self._state_path())