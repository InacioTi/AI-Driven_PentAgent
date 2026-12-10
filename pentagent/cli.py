"""
pentagent.cli - Interface de linha de comando.

Comandos:
  run     - executa um pentest agente contra alvos autorizados
  report  - (re)gera o relatorio de um run existente
  lab     - sobe o aplicativo vulneravel de laboratorio (localhost)
  demo    - demonstracao E2E deterministica (provedor mock) contra o lab
  types   - lista tipos de pentest e seus checklists modelo
  scope   - valida um arquivo de escopo estruturado (authorized/out_of_scope)
  engagement - banco persistente por engajamento (findings/hosts/creds/handoff)
  detect  - gera regras de deteccao (Sigma/SPL/KQL) a partir dos achados
  viewer  - viewer local read-only dos runs (Fase 14 / P2.3)
  ci      - escopo de CI/CD derivado do diff (Fase 14 / P2.4)
  retest  - reexecuta achados de um laudo anterior (Fase 14 / P5)
  replay  - revisita um run salvo passo a passo, so leitura (Fase 21)
  mcp-servers - lista os servidores MCP configurados (Fase 14 / P2.1)
  skills  - catalogo de skills consultivas (list/show/verify/select/context/scan/import)
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import List

import httpx
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from pentagent import __version__
from pentagent.llm import MockClient
from pentagent.orchestrator import Orchestrator, RunConfig
from pentagent.reporting.report import generate_report
from pentagent.safety.audit import AuditLog
from pentagent.memory import RunState, Finding
from pentagent.engagements.profiles import (
    DEFAULT_TYPES_DIR,
    PHASE_ORDER,
    add_item_to_type,
    list_all_types,
    load_type,
    normalize_type,
    read_type_file,
    remove_item_from_type,
    scaffold_type,
    validate_type_data,
)
from pentagent.engagements.scope_file import load_scope_file
from pentagent.safety.scope import Scope

console = Console()
PROJECT_ROOT = Path(__file__).resolve().parent.parent


# --------------------------------------------------------------------------- #
# Fase 14 / P3.5 + P3.6: entregaveis de maquina e assinatura do laudo.
def _finalize_deliverables(state, run_dir, audit=None, export=True,
                           approver: str = "", sign_key: str = "") -> dict:
    """Exporta formatos de plataforma e assina o pacote do relatorio.

    Ordem importa: (1) exporta SARIF/DefectDojo/Faraday; (2) assina o pacote
    atual; (3) REGERA o `report.md` para que a secao de assinatura reflita o
    manifesto; (4) reassina com o MESMO timestamp - o laudo final fica
    consistente e a verificacao passa. Devolve um resumo para o console.
    """
    import datetime as _dt

    from pentagent.reporting import sarif as sarif_mod
    from pentagent.reporting import signature as sign_mod

    out: dict = {"exports": {}, "signature": None}
    if export:
        out["exports"] = sarif_mod.write_all(state, run_dir)
        # Fase 21: HTML/PDF sao exportados SEMPRE que `export` esta ativo
        # (mesma flag --no-export que controla SARIF/DefectDojo/Faraday) -
        # sao visualizacoes do MESMO report.md, nao um formato de ingestao
        # de plataforma, entao nao ganham sua propria flag de liga/desliga.
        try:
            from pentagent.reporting.export_html import write_html
            out["exports"]["html"] = write_html(run_dir)
        except Exception as e:  # nunca derruba o run por um exportador best-effort
            out["exports"]["html_erro"] = str(e)
        try:
            from pentagent.reporting.export_pdf import write_pdf
            out["exports"]["pdf"] = write_pdf(run_dir)
        except Exception as e:
            out["exports"]["pdf_erro"] = str(e)
    # Assinatura: explicita (--approver/--sign-key) ou via env PENTAGENT_SIGN_KEY.
    want_sign = bool(approver) or bool(sign_key) or bool(
        os.getenv("PENTAGENT_SIGN_KEY", ""))
    if not want_sign:
        return out
    signed_at = _dt.datetime.now().isoformat(timespec="seconds")
    sign_mod.sign_report(run_dir, approver=approver, key=sign_key or None,
                         signed_at=signed_at)
    generate_report(state, run_dir, audit)          # inclui a secao P3.6
    if export:
        sarif_mod.write_all(state, run_dir)         # reexporta sobre o laudo final
        sign_mod.sign_report(run_dir, approver=approver, key=sign_key or None,
                             signed_at=signed_at)
        generate_report(state, run_dir, audit)
        sarif_mod.write_all(state, run_dir)
        try:
            from pentagent.reporting.export_html import write_html
            out["exports"]["html"] = write_html(run_dir)
        except Exception as e:
            out["exports"]["html_erro"] = str(e)
        try:
            from pentagent.reporting.export_pdf import write_pdf
            out["exports"]["pdf"] = write_pdf(run_dir)
        except Exception as e:
            out["exports"]["pdf_erro"] = str(e)
    sign_mod.sign_report(run_dir, approver=approver, key=sign_key or None,
                         signed_at=signed_at)
    out["signature"] = sign_mod.verify_signature(run_dir, key=sign_key or None)
    return out


def _load_env(path: Path = None) -> None:
    """Carrega .env simples (KEY=VALUE) da raiz do projeto, se existir."""
    p = path or (PROJECT_ROOT / ".env")
    if not p.exists():
        return
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, _, v = line.partition("=")
        os.environ.setdefault(k.strip(), v.strip().strip("'\""))


def _print_banner() -> None:
    console.print(Panel.fit(
        f"[bold]AI-Driven PentAgent[/bold] v{__version__}\n"
        "agente de pentest com controle deterministico, guardrails e auditoria",
        border_style="cyan",
    ))


# --------------------------------------------------------------------------- #
def cmd_profiles(args) -> int:
    from pentagent.cli_profiles import (PROFILES_DIR, describe_profile,
                                        list_profiles, resolve_profile_path)
    name = (getattr(args, "name", "") or "").strip()
    if name:
        try:
            p = resolve_profile_path(name)
        except FileNotFoundError as e:
            console.print(f"[red]{e}[/red]")
            return 2
        console.print(p.read_text(encoding="utf-8"))
        return 0
    profiles = list_profiles()
    if not profiles:
        console.print(f"[dim]nenhum perfil em {PROFILES_DIR} ainda[/dim]")
        return 0
    table = Table(title="Perfis de CLI disponiveis (profiles/*.yaml)")
    table.add_column("nome")
    table.add_column("descricao")
    for pname, ppath in profiles.items():
        label = describe_profile(ppath)
        desc = label.split(": ", 1)[1] if ": " in label else ""
        table.add_column
        table.add_row(pname, desc)
    console.print(table)
    console.print("[dim]uso: pentagent run --profile <nome> --target ...[/dim]")
    return 0


def cmd_snapshot(args) -> int:
    """Fase 70: snapshot versionado + diff de TargetGraph entre execucoes
    (modo continuo/CTEM, parte 1 - so o mecanismo, sem agendamento real
    ainda - decisao explicita do operador). Tres acoes:
      - save: le o grafo de um run ja existente (runs-dir/<run-id>/state.json)
        e grava um snapshot persistente pro alvo informado;
      - list: lista os run_id com snapshot salvo pra um alvo;
      - diff: compara dois snapshots ja salvos (--from-run/--to-run) e
        imprime o que e novo/sumiu/mudou.
    """
    from pentagent.knowledge.snapshot import (diff_snapshots, list_snapshots,
                                              load_snapshot, save_snapshot)
    snapshots_dir = Path(args.snapshots_dir or (PROJECT_ROOT / "snapshots"))

    if args.action == "save":
        if not args.run_id or not args.target:
            console.print("[red]snapshot save exige --run-id e --target[/red]")
            return 2
        runs_dir = Path(args.runs_dir or (PROJECT_ROOT / "runs"))
        state_path = runs_dir / args.run_id / "state.json"
        if not state_path.exists():
            console.print(f"[red]run nao encontrado:[/red] {state_path}")
            return 2
        state = RunState.load(state_path)
        path = save_snapshot(args.target, args.run_id, state.graph, snapshots_dir)
        console.print(f"[green]snapshot salvo:[/green] {path}")
        return 0

    if args.action == "list":
        if not args.target:
            console.print("[red]snapshot list exige --target[/red]")
            return 2
        run_ids = list_snapshots(args.target, snapshots_dir)
        if not run_ids:
            console.print(f"[dim]nenhum snapshot salvo ainda para "
                          f"'{args.target}'[/dim]")
            return 0
        for rid in run_ids:
            console.print(f"  {rid}")
        return 0

    if args.action == "diff":
        if not args.target or not args.from_run or not args.to_run:
            console.print("[red]snapshot diff exige --target, --from-run "
                          "e --to-run[/red]")
            return 2
        try:
            old_snap = load_snapshot(args.target, args.from_run, snapshots_dir)
            new_snap = load_snapshot(args.target, args.to_run, snapshots_dir)
        except (OSError, ValueError) as e:
            console.print(f"[red]snapshot nao encontrado:[/red] {e}")
            return 2
        d = diff_snapshots(old_snap, new_snap)
        if args.json:
            console.print(json.dumps(d, ensure_ascii=False, indent=2))
            return 0
        console.print(f"[bold]diff {args.from_run} -> {args.to_run}[/bold] "
                      f"(alvo={args.target})")
        console.print(f"  assets: +{len(d['assets']['new'])} "
                      f"-{len(d['assets']['removed'])}")
        for a in d["assets"]["new"]:
            console.print(f"    [green]+ {a}[/green]")
        for a in d["assets"]["removed"]:
            console.print(f"    [red]- {a}[/red]")
        console.print(f"  endpoints: +{len(d['endpoints']['new'])} "
                      f"-{len(d['endpoints']['removed'])} "
                      f"~{len(d['endpoints']['changed'])}")
        for e in d["endpoints"]["new"]:
            console.print(f"    [green]+ {e}[/green]")
        for e in d["endpoints"]["removed"]:
            console.print(f"    [red]- {e}[/red]")
        for c in d["endpoints"]["changed"]:
            console.print(f"    [yellow]~ {c['url']}: "
                          f"{c['old_status']} -> {c['new_status']}[/yellow]")
        console.print(f"  vulns: +{len(d['vulns']['new'])} "
                      f"-{len(d['vulns']['removed'])}")
        for v in d["vulns"]["new"]:
            console.print(f"    [green]+ {v.get('title')} @ {v.get('target')}[/green]")
        for v in d["vulns"]["removed"]:
            console.print(f"    [red]- {v.get('title')} @ {v.get('target')}[/red]")
        return 0

    console.print(f"[red]acao desconhecida:[/red] {args.action}")
    return 2


def _confirm_estimate_or_abort(args, pentest_type: str) -> bool:
    """Mostra a estimativa de custo/tempo historica (Fase 68) e, SO quando
    interativo (stdin e um TTY de verdade) e sem --yes, pergunta antes de
    comecar. Devolve False so quando o operador responder negativamente -
    nunca bloqueia/trava um run nao-interativo ou automatizado (sem TTY)
    so por falta de --yes, porque nao ha ninguem ali pra responder."""
    from pentagent.estimate import format_estimate, historical_stats
    stats = historical_stats(args.provider, args.model,
                             pentest_type=pentest_type or None)
    console.print(f"  [cyan]estimativa:[/cyan] "
                  f"{format_estimate(stats, max_steps=args.max_steps)}")
    if args.yes or not sys.stdin.isatty():
        return True
    try:
        resp = input("  prosseguir com o run? [S/n] ").strip().lower()
    except EOFError:
        resp = "s"
    return resp not in ("n", "nao", "no")


def cmd_run(args) -> int:
    _load_env()
    _print_banner()
    targets = [t.strip() for t in args.target if t.strip()]
    if not targets:
        console.print("[red]informe ao menos um --target[/red]")
        return 2
    scope = ([s.strip() for s in args.scope.split(",") if s.strip()]
             if args.scope else list(targets))
    scope_deny = []
    pentest_type = (args.type or "").strip()
    engagement = (args.engagement or "").strip()
    # Fase 14 / P2.5: modo de teste DECLARADO (black|gray|white). Precedencia:
    # flag explicita > campo `box_mode` do arquivo de escopo > nao informado.
    box_mode = (getattr(args, "box_mode", "") or "").strip().lower()

    # Fase 10: escopo estruturado opcional (authorized / out_of_scope / tipo)
    if args.scope_file:
        try:
            sf = load_scope_file(args.scope_file)
        except (FileNotFoundError, ValueError) as e:
            console.print(f"[red]escopo invalido:[/red] {e}")
            return 2
        console.print(f"  [dim]escopo: {sf.summary()}[/dim]")
        if sf.authorization:
            console.print(f"  [dim]autorizacao: {sf.authorization}[/dim]")
        scope = list(dict.fromkeys(scope + sf.authorized))
        scope_deny = list(dict.fromkeys(scope_deny + sf.out_of_scope))
        pentest_type = pentest_type or sf.pentest_type
        engagement = engagement or sf.engagement
        # P2.5: o arquivo de escopo pode DECLARAR o modo de teste. A flag de CLI
        # continua vencendo; sem declaracao, isso segue vazio (nao inferido).
        if not box_mode and sf.box_mode:
            box_mode = sf.box_mode
            console.print(f"  [dim]modo de teste declarado: {box_mode}[/dim]")

    # normaliza escopo: se target veio como host:port, registra o host
    hosts = []
    for t in targets:
        h = t
        if "://" in h:
            from urllib.parse import urlparse
            h = urlparse(h).hostname or h
        elif ":" in h and not h.startswith("["):
            h = h.rsplit(":", 1)[0]
        if h not in hosts:
            hosts.append(h)
    scope = list(dict.fromkeys(scope + hosts))

    # Fase 10: resolve o tipo de pentest (checklist modelo) com validacao
    standard = ""
    if pentest_type:
        try:
            eng = load_type(pentest_type)
        except ValueError as e:
            console.print(f"[red]tipo de pentest invalido:[/red] {e}")
            return 2
        pentest_type = eng.id
        standard = eng.standard
        console.print(f"  [cyan]tipo de pentest:[/cyan] {eng.summary()}")
        console.print(f"  [dim]validacao humana (HITL): {args.hitl_steps}[/dim]")

    # Fase 68: estimativa de custo/tempo baseada no historico real do
    # harness de benchmark (eval/results/*.json) para o MESMO provider+model
    # - nunca inventa numero, so agrega o que ja foi medido antes. Sem
    # historico, avisa e segue (nao bloqueia o run por falta de dado).
    if not _confirm_estimate_or_abort(args, pentest_type):
        console.print("[yellow]run cancelado pelo operador antes de "
                      "comecar.[/yellow]")
        return 0

    cfg = RunConfig(
        targets=targets, scope_entries=scope, provider=args.provider,
        model=args.model, base_url=args.base_url, api_key=args.api_key,
        temperature=args.temperature, mode=args.mode, max_steps=args.max_steps,
        max_steps_verify_extension=args.max_steps_verify_extension,
        runs_dir=PROJECT_ROOT / "runs", auto_yes=args.yes,
        auto_yes_tools=frozenset(
            t.strip().lower() for t in getattr(args, 'yes_tools', '').split(',')
            if t.strip()
        ),
        timeout_cmd=args.timeout, focus_phase=args.focus_phase,
        run_id=args.run_id or "", pentest_type=pentest_type,
        engagement=engagement, standard=standard, scope_deny=scope_deny,
        hitl_steps=args.hitl_steps,
        task_approval_max_reuse=getattr(args, 'task_approval_cap', 15),
        creds=getattr(args, "creds", "") or "",
        session_cookies=getattr(args, "session_cookies", "") or "",
        noise_profile=getattr(args, "noise_profile", "off") or "off",
        workers=int(getattr(args, "workers", 1) or 1),
        # Fase 14 / P2.1: o arquivo de escopo passa a ser vigiado durante o run
        # (edicao em tempo real vira evento auditavel e reaplica o escopo).
        scope_file=(args.scope_file or ""),
        # Fase 14 / P2.5: modo declarado (nao confundir com a heuristica).
        box_mode=box_mode,
        # Skills: metodologia consultiva externa (default off = legado).
        skills_mode=getattr(args, "skills", "off") or "off",
        skills_dir=getattr(args, "skills_dir", "") or "",
        skills_disabled=list(getattr(args, "disable_skill", []) or []),
        skills_max=int(getattr(args, "max_skills", 0) or 0),
    )
    orch = Orchestrator(cfg)
    if getattr(args, "hitl_ui", False):
        from pentagent.reporting.hitl_bridge import FileApprover
        orch._approver = FileApprover(orch.run_dir, poll_s=1.0).decide
        console.print(
            f"  [dim]HITL via viewer habilitado - suba o viewer com "
            f"--hitl-ui (mesma runs-dir) e abra /run/{orch.cfg.run_id} para "
            f"aprovar/negar os portoes[/dim]")
    if getattr(args, "steering_ui", False):
        from pentagent.reporting.steering_bridge import SteeringQueue
        orch._steering = SteeringQueue(orch.run_dir)
        console.print(
            f"  [dim]steering via viewer habilitado - suba o viewer com "
            f"--steering-ui (mesma runs-dir) e abra /run/{orch.cfg.run_id} "
            f"para mandar diretivas (nunca aprova/executa nada sozinha)[/dim]")
    if getattr(args, "ingest_ui", False):
        from pentagent.reporting.ingest_bridge import ExternalIngestQueue
        orch._external_ingest = ExternalIngestQueue(orch.run_dir)
        console.print(
            f"  [dim]ingestao externa via viewer habilitada - suba o "
            f"viewer com --ingest-ui (mesma runs-dir) e abra "
            f"/run/{orch.cfg.run_id} para mandar capturas HTTP (cada uma "
            f"passa pelo MESMO Scope antes de entrar no grafo)[/dim]")
    state = orch.run()
    out = generate_report(state, orch.run_dir, orch.audit,
                          reporter_client=orch.clients.get("reporter"))
    console.print(f"\n[bold green]relatorio gerado:[/bold green] {out}")
    # Fase 14 / P3.5 + P3.6: entregaveis de maquina e assinatura do laudo.
    _deliv = _finalize_deliverables(
        state, orch.run_dir, orch.audit,
        export=not getattr(args, "no_export", False),
        approver=getattr(args, "approver", "") or "",
        sign_key=getattr(args, "sign_key", "") or "")
    for _fmt, _path in (_deliv.get("exports") or {}).items():
        console.print(f"[dim]export {_fmt}: {_path}[/dim]")
    if _deliv.get("signature"):
        _sig = _deliv["signature"]
        console.print(f"[dim]assinatura: {'OK' if _sig.get('valid') else 'FALHOU'} "
                      f"- {_sig.get('reason')}[/dim]")
    console.print(f"estado do run: {orch.run_dir / 'state.json'}")
    console.print(f"auditoria:     {orch.run_dir / 'audit.jsonl'}")

    # Fase 11: auto-sync no banco persistente do engajamento (best-effort).
    try:
        with _open_store("") as store:
            counts = store.sync_state(state, engagement or None)
        console.print(
            f"[dim]engajamento sincronizado: "
            f"{counts['findings_new']} achado(s) novo(s), "
            f"{counts['findings_seen']} recorrente(s), "
            f"{counts['hosts']} host(s)[/dim]")
    except Exception as e:  # persistencia nunca quebra o run
        console.print(f"[dim]sync do engajamento ignorado: {e}[/dim]")
    return 0


# --------------------------------------------------------------------------- #
def cmd_report(args) -> int:
    run_dir = Path(args.run_dir)
    # Fase 14 / P3.6: verificacao de integridade do laudo assinado (nao regera).
    if getattr(args, "verify", False):
        from pentagent.reporting import signature as sign_mod
        v = sign_mod.verify_signature(run_dir, key=getattr(args, "sign_key", "") or None)
        style = "green" if v.get("valid") else "red"
        console.print(f"[{style}]assinatura: {'VALIDA' if v.get('valid') else 'INVALIDA'}"
                      f"[/{style}] - {v.get('reason')}")
        if v.get("approver"):
            console.print(f"[dim]aprovador: {v.get('approver')} em "
                          f"{v.get('signedAt')}[/dim]")
        return 0 if v.get("valid") else 1
    st_path = run_dir / "state.json"
    if not st_path.exists():
        console.print(f"[red]state.json nao encontrado em {run_dir}[/red]")
        return 2
    state = RunState.load(st_path)
    # Fase 14 / P3.5: so (re)exportar os formatos de plataforma, sem regerar.
    if getattr(args, "export_only", False):
        from pentagent.reporting import sarif as sarif_mod
        for _fmt, _path in sarif_mod.write_all(state, run_dir).items():
            console.print(f"[green]export {_fmt}:[/green] {_path}")
        return 0
    out = generate_report(state, run_dir, AuditLog(run_dir))
    console.print(f"[bold green]relatorio gerado:[/bold green] {out}")
    # Fase 14 / P3.5 + P3.6
    _deliv = _finalize_deliverables(
        state, run_dir, AuditLog(run_dir),
        export=not getattr(args, "no_export", False),
        approver=getattr(args, "approver", "") or "",
        sign_key=getattr(args, "sign_key", "") or "")
    for _fmt, _path in (_deliv.get("exports") or {}).items():
        console.print(f"[dim]export {_fmt}: {_path}[/dim]")
    if _deliv.get("signature"):
        _sig = _deliv["signature"]
        console.print(f"[dim]assinatura: {'OK' if _sig.get('valid') else 'FALHOU'} "
                      f"- {_sig.get('reason')}[/dim]")
    return 0


def cmd_replay(args) -> int:
    """Fase 21: revisita um run salvo passo a passo - SO LEITURA.

    Nunca executa nenhum comando, nunca usa o Guard, nunca toca a rede -
    reconstroi a timeline inteiramente de state.json (+ audit.jsonl,
    quando presente). Diferente de `retest`, que RE-EXECUTA achados
    contra o alvo real para confirmar se persistem.
    """
    from rich.markup import escape as _esc

    from pentagent.reporting.replay import load_replay

    run_dir = Path(args.run_dir)
    try:
        result = load_replay(run_dir)
    except FileNotFoundError as e:
        console.print(f"[red]{e}[/red]")
        return 2

    if getattr(args, "json", False):
        # print() puro (nao console.print) - o Rich faz soft-wrap de linhas
        # longas no terminal, o que quebraria o JSON inserindo newlines no
        # meio de strings (scripting/pipe para jq precisa do JSON intacto).
        print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
        return 0

    console.print(f"[bold]replay do run {result.run_id}[/bold] "
                  f"({result.provider}/{result.model} | modo={result.mode})")
    console.print(f"alvos: {', '.join(result.targets)}")
    console.print(f"passos executados: {result.steps_done} | "
                  f"concluido: {result.done} | "
                  f"encerramento: {result.stop_reason or 'N/A'} | "
                  f"achados: {result.findings_count}")
    console.print()

    only_step = getattr(args, "step", 0) or 0
    status_color = {"ok": "green", "falha": "red", "bloqueado": "yellow",
                    "timeout": "red", "sem_proposta": "dim", "dry_run": "cyan"}
    shown = 0
    for s_ in result.steps:
        if only_step and s_.step != only_step:
            continue
        shown += 1
        # Fase 21: phase/objetivo/comando/digest vem do LLM e podem conter
        # colchetes literais - escapar antes de interpolar numa string que
        # o Rich tambem usa para MARCACAO de estilo (ex.: [bold]), senao o
        # Rich interpreta "[algo]" do dado como tag de estilo e o some.
        # os colchetes de "[fase]" sao literais (nao e marcacao de estilo do
        # Rich) - escapados com \[ \] para nao colidir com a sintaxe de
        # estilo (ex.: [bold]) nem desaparecer se o Rich nao reconhecer a
        # fase como uma tag valida.
        console.print(f"[bold]#{s_.step}[/bold] \[{_esc(s_.phase)}] "
                      f"{_esc(s_.objective)} [dim]({s_.ts})[/dim]")
        console.print(f"  comando: {_esc(s_.command) or '(nenhum)'}")
        if s_.guard_verdict:
            console.print(f"  guard: {s_.guard_verdict} - {_esc(s_.guard_reason)} "
                          f"(aprovado={s_.guard_approved})")
        cor = status_color.get(s_.status, "white")
        extra = ""
        if s_.exit_code is not None:
            extra += f" | exit_code={s_.exit_code}"
        if s_.duration_s is not None:
            extra += f" | {s_.duration_s:.2f}s"
        console.print(f"  status: [{cor}]{s_.status}[/{cor}]{extra}")
        if s_.digest:
            console.print(f"  saida: {_esc(s_.digest[:300])}")
        console.print()
    if only_step and not shown:
        console.print(f"[yellow]passo #{only_step} nao encontrado neste run "
                      f"(0..{result.steps_done})[/yellow]")
        return 2
    return 0


# --------------------------------------------------------------------------- #
def _lab_url_alive(url: str) -> bool:
    try:
        r = httpx.get(url, timeout=2.0, verify=False)
        return r.status_code < 500
    except httpx.HTTPError:
        return False


def _start_lab(port: int):
    """Sobe o lab em subprocesso; retorna (proc, base_url) ou (None, base_url)."""
    base = f"http://127.0.0.1:{port}"
    if _lab_url_alive(base + "/"):
        console.print(f"[cyan]lab ja ativo em {base}[/cyan]")
        return None, base
    app = PROJECT_ROOT / "lab" / "app.py"
    proc = subprocess.Popen(
        [sys.executable, str(app), "--port", str(port)],
        cwd=str(PROJECT_ROOT),
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    for _ in range(40):
        if _lab_url_alive(base + "/"):
            console.print(f"[green]lab iniciado[/green] em {base} (pid {proc.pid})")
            return proc, base
        time.sleep(0.25)
    proc.terminate()
    console.print("[red]falha ao iniciar o lab[/red]")
    return None, base


# --------------------------------------------------------------------------- #
def cmd_lab(args) -> int:
    _print_banner()
    proc, base = _start_lab(args.port)
    console.print(Panel.fit(
        "LAB VULNERAVEL (apenas localhost)\n"
        f"  {base}/            pagina inicial (comentario HTML com versao)\n"
        f"  {base}/robots.txt  disallow de /admin e /backup.zip\n"
        f"  {base}/admin       login (credenciais-padrao)\n"
        f"  {base}/search?q=   injecao de SQL (sqlite)\n"
        f"  {base}/download?file=  path traversal\n"
        f"  {base}/backup.zip  backup exposto\n"
        f"  {base}/debug       vazamento de informacao\n\n"
        "[yellow]Ctrl+C encerra o lab[/yellow]",
        border_style="yellow",
    ))
    try:
        if proc is None:  # ja estava ativo
            time.sleep(3600)
        else:
            proc.wait()
    except KeyboardInterrupt:
        pass
    finally:
        if proc is not None:
            proc.terminate()
            console.print("[cyan]lab encerrado[/cyan]")
    return 0


# --------------------------------------------------------------------------- #
# Fase 23-E/F: empacotamento (SBOM + assinatura de release) - pos-ARTEX.
# --------------------------------------------------------------------------- #
def cmd_release(args) -> int:
    """SBOM (CycloneDX) e assinatura/verificacao de um diretorio de release."""
    from pentagent.packaging import release as _rel
    from pentagent.packaging.sbom import write_sbom

    action = args.release_action
    if action == "sbom":
        out = Path(args.out or "dist/sbom.json")
        sbom = write_sbom(out, project_version=args.release_version or "")
        console.print(f"[green]SBOM gerado:[/green] {out} "
                      f"({len(sbom['components'])} componente(s))")
        return 0

    if action == "sign":
        root = Path(args.dir)
        files = args.file or []
        if not files:
            console.print("[red]release sign:[/red] informe ao menos um "
                          "--file (repetivel)")
            return 2
        try:
            manifest = _rel.sign_release(
                root, files, key=args.key or None, approver=args.approver or "",
                release_version=args.release_version or "")
        except FileNotFoundError as e:
            console.print(f"[red]release sign:[/red] {e}")
            return 2
        out = _rel.write_manifest(root, manifest,
                                  out_name=Path(args.out).name if args.out
                                  else _rel.MANIFEST_FILE)
        console.print(f"[green]release assinado:[/green] {out} "
                      f"({len(manifest['files'])} arquivo(s), "
                      f"hmac={'sim' if manifest['hmac'] else 'nao (sem chave)'})")
        return 0

    if action == "verify":
        v = _rel.verify_release(args.dir, manifest_path=args.manifest or None,
                                key=args.key or None)
        if v["valid"]:
            console.print(f"[green]release valido[/green] "
                          f"({v['files']} arquivo(s), assinado em "
                          f"{v.get('signedAt', '-')})")
            return 0
        console.print(f"[red]release INVALIDO:[/red] {v['reason']}")
        return 1

    console.print(f"[red]release: acao desconhecida:[/red] {action}")
    return 2


def cmd_mcp(args) -> int:
    """Sobe o servidor MCP (stdio ou HTTP) que expoe o agente a clientes MCP."""
    from pentagent import mcp_server as _mcp

    if args.transport == "http":
        token = args.token or os.environ.get("PENTAGENT_MCP_TOKEN")
        server = _mcp.McpServer(runs_dir=args.runs_dir)
        try:
            return _mcp.serve_http(server, args.host, args.port, token,
                                   no_auth=bool(getattr(args, "no_auth", False)))
        except _mcp.McpServerError as e:
            console.print(f"[red]mcp: erro de configuracao:[/red] {e}")
            return 2

    # stdio: nao imprime banner para nao corromper o stream JSON-RPC
    server = _mcp.McpServer(runs_dir=args.runs_dir)
    return _mcp.serve_stdio(server)


# --------------------------------------------------------------------------- #
DEMO_PLAYBOOK = [
    # supervisor
    {"role": "supervisor", "response":
        '{"action":"task","phase":"recon","objective":"Identificar servico web e '
        'conteudo inicial em http://127.0.0.1:8008"}'},
    # executor
    {"role": "executor", "response":
        '{"tool":"http_probe","command":"http_probe http://127.0.0.1:8008 '
        'http://127.0.0.1:8008/robots.txt","rationale":"banner e diretrizes robots",'
        '"expected_evidence":"status code, server e paths restritos"}'},
    {"role": "supervisor", "response":
        '{"action":"task","phase":"enumerate","objective":"Descobrir diretorios e '
        'arquivos nao listados em http://127.0.0.1:8008"}'},
    {"role": "executor", "response":
        '{"tool":"dirfuzz","command":"dirfuzz http://127.0.0.1:8008",'
        '"rationale":"wordlist embutida de caminhos comuns",'
        '"expected_evidence":"caminhos 200/403"}'},
    {"role": "supervisor", "response":
        '{"action":"task","phase":"test","objective":"Verificar paginas sensíveis '
        'detectadas: /admin, /backup.zip, /debug e /download?file="}'},
    {"role": "executor", "response":
        '{"tool":"http_probe","command":"http_probe http://127.0.0.1:8008/admin '
        'http://127.0.0.1:8008/backup.zip http://127.0.0.1:8008/debug '
        'http://127.0.0.1:8008/download?file=segredo.txt",'
        '"rationale":"acesso direto a recursos sensiveis",'
        '"expected_evidence":"cada recurso responde e expoe dados"}'},
    {"role": "supervisor", "response": '{"action":"update_findings"}'},
    {"role": "executor", "response":
        '['
        '{"title":"Arquivo robots.txt expoe caminhos sensíveis","severity":"Low",'
        '"target":"http://127.0.0.1:8008/robots.txt","phase":"recon",'
        '"description":"robots.txt referencia /admin e /backup.zip, ajudando recon.",'
        '"evidence":"Disallow: /admin | Disallow: /backup.zip",'
        '"remediation":"Remover referencias a recursos sensiveis de robots.txt.",'
        '"status":"confirmado"},'
        '{"title":"Backup.zip exposto com conteudo sensivel","severity":"High",'
        '"target":"http://127.0.0.1:8008/backup.zip","phase":"enumerate",'
        '"description":"Arquivo de backup acessivel sem autenticacao.",'
        '"evidence":"HTTP 200 com segredo.txt dentro do zip",'
        '"remediation":"Remover backups do servidor web e restringir listagem.",'
        '"status":"confirmado"},'
        '{"title":"Acesso nao autenticado ao painel /admin (login de credenciais-padrao)",'
        '"severity":"High","target":"http://127.0.0.1:8008/admin","phase":"test",'
        '"description":"Painel administrativo acessivel; login admin/admin.",'
        '"evidence":"POST /admin com admin:admin -> cookie de sessao",'
        '"remediation":"Forcar senha forte, MFA e bloqueio de tentativas.",'
        '"status":"confirmado"},'
        '{"title":"Vazamento de informacao em /debug","severity":"Medium",'
        '"target":"http://127.0.0.1:8008/debug","phase":"test",'
        '"description":"Endpoint de debug expoe versao, caminhos e flag interna.",'
        '"evidence":"JSON com version e db_path",'
        '"remediation":"Desabilitar endpoint de debug em producao.",'
        '"status":"confirmado"}'
        ']'},
    {"role": "supervisor", "response": '{"action":"done"}'},
    # entrada final para a sintese automatica do fim do run (sem novos achados)
    {"role": "executor", "response": "[]"},
]


def cmd_demo(args) -> int:
    _print_banner()
    console.print("[bold]demo deterministica[/bold] (provedor mock, sem chamadas "
                  "a modelos externos) - alvo: lab local")
    proc, base = _start_lab(args.port)
    if not _lab_url_alive(base + "/"):
        console.print("[red]lab nao esta acessivel; abortando demo[/red]")
        if proc:
            proc.terminate()
        return 2
    try:
        mock = MockClient(playbook=[dict(e) for e in DEMO_PLAYBOOK])
        cfg = RunConfig(
            targets=[base], scope_entries=[base], provider="mock", model="demo",
            mode="auto", max_steps=12, runs_dir=PROJECT_ROOT / "runs",
            run_id="demo-mock", pentest_type=(args.type or "").strip(),
            hitl_steps="off",
        )
        orch = Orchestrator(cfg, llm=mock)
        state = orch.run()
        out = generate_report(state, orch.run_dir, orch.audit,
                              reporter_client=orch.clients.get("reporter"))
        console.print(f"\n[bold green]relatorio da demo:[/bold green] {out}")
        console.print(f"auditoria: {orch.run_dir / 'audit.jsonl'}")
        return 0
    finally:
        if proc is not None:
            proc.terminate()


# --------------------------------------------------------------------------- #
def cmd_types(args) -> int:
    """Gerencia tipos de pentest e checklists (Fase 12).

    Subcomandos: list, show, new, validate, add-item, rm-item.
    Sem subcomando mantem o comportamento legado: lista todos os tipos, ou
    mostra o checklist quando `--id` e informado.
    """
    sub = getattr(args, "types_cmd", None)
    if sub is None:
        if getattr(args, "id", ""):
            return _types_show(args.id, getattr(args, "types_dir", None), False)
        return _types_list(getattr(args, "types_dir", None), False)
    if sub == "list":
        return _types_list(getattr(args, "types_dir", None),
                           getattr(args, "json", False))
    if sub == "show":
        return _types_show(args.id, getattr(args, "types_dir", None),
                           getattr(args, "json", False))
    if sub == "new":
        return _types_new(args)
    if sub == "validate":
        return _types_validate(args.file)
    if sub == "add-item":
        return _types_add_item(args)
    if sub == "rm-item":
        return _types_rm_item(args)
    console.print(f"[red]subcomando types desconhecido:[/red] {sub}")
    return 2


def _types_list(types_dir, as_json: bool = False) -> int:
    """Lista todos os tipos resolvidos (embutidos + customizados)."""
    directory = Path(types_dir) if types_dir else None
    try:
        types = list_all_types(types_dir=directory)
    except ValueError as e:
        console.print(f"[red]erro ao carregar tipos:[/red] {e}")
        return 2
    if as_json:
        # print() cru: rich reformataria (quebra de linha) e invalidaria o JSON
        print(json.dumps(
            [{"id": t.id, "name": t.name, "standard": t.standard,
              "items": len(t.items), "source": t.source} for t in types],
            indent=2, ensure_ascii=False))
        return 0
    table = Table(title="tipos de pentest")
    table.add_column("id", style="cyan", no_wrap=True)
    table.add_column("nome")
    table.add_column("padrao")
    table.add_column("itens", justify="right")
    table.add_column("fonte")
    for eng in types:
        src = "custom" if eng.source == "custom" else "embutido"
        table.add_row(eng.id, eng.name, eng.standard, str(len(eng.items)), src)
    console.print(table)
    console.print("[dim]crie um tipo com `types new`; adicione itens com "
                  "`types add-item`; veja um checklist com `types show --id <tipo>` "
                  "(customizados em config/pentest-types/ .yaml/.json)[/dim]")
    return 0


def _types_show(type_id: str, types_dir, as_json: bool = False) -> int:
    """Mostra o checklist de um tipo (embutido ou customizado)."""
    directory = Path(types_dir) if types_dir else None
    try:
        eng = load_type(type_id, types_dir=directory)
    except ValueError as e:
        console.print(f"[red]tipo de pentest invalido:[/red] {e}")
        return 2
    if as_json:
        from pentagent.engagements.profiles import engagement_to_type_dict
        print(json.dumps(engagement_to_type_dict(eng), indent=2,
                         ensure_ascii=False))
        return 0
    console.print(Panel.fit(
        f"[bold]{eng.name}[/bold] [{eng.id}]\n"
        f"padrao: {eng.standard}\n"
        f"fonte:  {eng.source}\n"
        f"{eng.description}",
        border_style="cyan",
    ))
    for phase in eng.phases():
        console.print(f"\n[bold yellow]{phase.upper()}[/bold yellow] "
                      f"({len(eng.by_phase(phase))} itens)")
        for item in eng.by_phase(phase):
            tag = " [magenta](HITL)[/magenta]" if item.gate else ""
            tools = (f" [dim]tools={','.join(item.tools)}[/dim]"
                     if item.tools else "")
            console.print(f"  - [bold]{item.id}[/bold] {item.title}{tag}{tools}")
    return 0


def _types_new(args) -> int:
    """Cria um novo tipo customizado (opcionalmente clonando um existente)."""
    types_dir = Path(args.types_dir) if getattr(args, "types_dir", None) else None
    fmt = getattr(args, "format", "json") or "json"
    base = types_dir or DEFAULT_TYPES_DIR
    tid = normalize_type(args.id)
    if not tid:
        console.print("[red]--id obrigatorio[/red]")
        return 2
    existing = [base / f"{tid}{ext}" for ext in (".json", ".yaml", ".yml")]
    if any(p.exists() for p in existing) and not getattr(args, "force", False):
        console.print(f"[red]ja existe um tipo '{tid}' em {base}[/red] "
                      "(use --force para sobrescrever)")
        return 2
    if getattr(args, "from_id", ""):
        try:
            load_type(args.from_id, types_dir=types_dir)
        except ValueError as e:
            console.print(f"[red]tipo base invalido:[/red] {e}")
            return 2
    try:
        path = scaffold_type(
            args.id, name=getattr(args, "name", ""),
            standard=getattr(args, "standard", ""),
            description=getattr(args, "description", ""),
            base_id=getattr(args, "from_id", ""),
            types_dir=types_dir, fmt=fmt,
        )
    except ValueError as e:
        console.print(f"[red]erro ao criar tipo:[/red] {e}")
        return 2
    console.print(f"[green]tipo criado:[/green] {path}")
    console.print(f"[dim]edite o arquivo ou use `types add-item --id {tid} ...`[/dim]")
    return 0


def _types_validate(file_path: str) -> int:
    """Valida um arquivo de tipo customizado sem executar nada."""
    p = Path(file_path)
    if not p.exists():
        console.print(f"[red]arquivo nao encontrado:[/red] {p}")
        return 2
    try:
        data = read_type_file(p)
    except ValueError as e:
        console.print(f"[red]arquivo invalido:[/red] {e}")
        return 2
    ok, erros = validate_type_data(data)
    if ok:
        n = len(data.get("items") or [])
        console.print(f"[green]OK[/green] tipo '{data.get('id')}' valido "
                      f"({n} item(ns) em {p})")
        return 0
    console.print(f"[red]tipo invalido ({len(erros)} erro(s)):[/red]")
    for e in erros:
        console.print(f"  - {e}")
    return 2


def _types_add_item(args) -> int:
    """Adiciona/substitui um item de checklist em um tipo."""
    phase = (getattr(args, "phase", "") or "").strip().lower()
    if phase not in PHASE_ORDER:
        console.print(f"[red]--phase deve ser um de {PHASE_ORDER}[/red]")
        return 2
    risk = (getattr(args, "risk", "safe") or "safe").strip().lower()
    tools = [t.strip() for t in (getattr(args, "tools", "") or "").split(",")
             if t.strip()]
    item = {
        "id": args.item_id.strip(),
        "phase": phase,
        "title": args.title.strip(),
        "description": getattr(args, "description", "") or "",
        "category": getattr(args, "category", "") or "",
        "tools": tools,
        "risk": risk,
        "gate": bool(getattr(args, "gate", False)),
    }
    if not item["id"] or not item["title"]:
        console.print("[red]--item-id e --title sao obrigatorios[/red]")
        return 2
    types_dir = Path(args.types_dir) if getattr(args, "types_dir", None) else None
    try:
        path = add_item_to_type(args.id, item, types_dir=types_dir)
    except ValueError as e:
        console.print(f"[red]erro ao adicionar item:[/red] {e}")
        return 2
    console.print(f"[green]item '{item['id']}' salvo em[/green] {path}")
    return 0


def _types_rm_item(args) -> int:
    """Remove um item de checklist de um tipo."""
    types_dir = Path(args.types_dir) if getattr(args, "types_dir", None) else None
    try:
        path = remove_item_from_type(args.id, args.item_id, types_dir=types_dir)
    except ValueError as e:
        console.print(f"[red]erro ao remover item:[/red] {e}")
        return 2
    console.print(f"[green]item '{args.item_id}' removido de[/green] {path}")
    return 0


def cmd_scope(args) -> int:
    """Valida um arquivo de escopo estruturado e testa hosts contra allow/deny."""
    try:
        sf = load_scope_file(args.file)
    except (FileNotFoundError, ValueError) as e:
        console.print(f"[red]escopo invalido:[/red] {e}")
        return 2

    console.print(Panel.fit(
        f"[bold]escopo carregado[/bold]\n{sf.summary()}\n"
        f"autorizacao: {sf.authorization or '(nao informada)'}\n"
        f"janela:      {sf.window_start or '*' } -> {sf.window_end or '*'}",
        border_style="cyan",
    ))
    if sf.authorized:
        console.print("[green]alvos autorizados:[/green] " + ", ".join(sf.authorized))
    if sf.out_of_scope:
        console.print("[red]fora de escopo (denylist):[/red] "
                      + ", ".join(sf.out_of_scope))
    if sf.notes:
        console.print(f"[dim]notas: {sf.notes}[/dim]")

    if not args.check:
        return 0

    sc = Scope(sf.authorized, sf.out_of_scope)
    rc = 0
    console.print("\n[bold]verificacao de alvos[/bold]")
    for target in args.check:
        t = target.strip()
        if not t:
            continue
        host = t
        if "://" in host:
            from urllib.parse import urlparse
            host = urlparse(host).hostname or host
        if sc.is_denied(host):
            console.print(f"  [red]NEGADO[/red]    {t} (denylist/fora de escopo)")
            rc = 1
        elif sc.contains_host(host):
            console.print(f"  [green]PERMITIDO[/green] {t}")
        else:
            console.print(f"  [red]NEGADO[/red]    {t} (fora da allowlist)")
            rc = 1
    return rc


# --------------------------------------------------------------------------- #
def _open_store(db: str = ""):
    """Abre o EngagementStore (import tardio para manter o CLI leve)."""
    from pentagent.engagements.store import EngagementStore
    return EngagementStore(Path(db) if db else None)


def cmd_engagement(args) -> int:
    """Gerencia o banco persistente do engajamento (Findings DB por engajamento)."""
    sub = getattr(args, "engcmd", "") or "list"
    db = getattr(args, "db", "") or ""
    name = (getattr(args, "name", "") or "").strip()

    with _open_store(db) as store:
        if sub == "init":
            scope = [s.strip() for s in (getattr(args, "scope", "") or "").split(",")
                     if s.strip()]
            deny = [s.strip() for s in
                    (getattr(args, "out_of_scope", "") or "").split(",") if s.strip()]
            store.upsert_engagement(
                name or "default", pentest_type=getattr(args, "type", "") or "",
                standard=getattr(args, "standard", "") or "",
                scope=scope, scope_deny=deny,
                notes=getattr(args, "notes", "") or "")
            eng = store.get_engagement(name or "default")
            console.print(f"[green]engajamento[[/green]{eng['name']}[green]] pronto[/green]")
            console.print(f"  tipo:    {eng['pentest_type'] or '(nao definido)'}")
            console.print(f"  padrao:  {eng['standard'] or '(nao definido)'}")
            if eng["scope"]:
                console.print(f"  escopo:  {', '.join(eng['scope'])}")
            if eng["scope_deny"]:
                console.print(f"[red]  negado:  {', '.join(eng['scope_deny'])}[/red]")
            console.print(f"  banco:   {store.db_path}")
            return 0

        if sub == "list":
            rows = store.list_engagements()
            if not rows:
                console.print("[dim]nenhum engajamento registrado[/dim]")
                return 0
            t = Table(title=f"Engajamentos ({store.db_path.name})")
            for col in ("Nome", "Tipo", "Padrao", "Achados", "Hosts", "Atualizado"):
                t.add_column(col)
            for e in rows:
                st = store.stats(e["name"])
                t.add_row(e["name"], e["pentest_type"] or "-",
                          e["standard"] or "-", str(st["findings"]),
                          str(st["hosts"]), (e["updated"] or "")[:19])
            console.print(t)
            return 0

        if sub == "stats":
            st = store.stats(name or "default")
            if not store.get_engagement(st["engagement"]):
                console.print(f"[red]engajamento '{st['engagement']}' nao existe[/red]")
                return 2
            t = Table(title=f"Estatisticas: {st['engagement']}")
            t.add_column("Metrica")
            t.add_column("Valor")
            t.add_row("Achados unicos", str(st["findings"]))
            t.add_row("Ocorrencias acumuladas", str(st["occurrences"]))
            for sev in ("Critical", "High", "Medium", "Low", "Info"):
                if st["severity"].get(sev):
                    t.add_row(f"  {sev}", str(st["severity"][sev]))
            t.add_row("Hosts", str(st["hosts"]))
            t.add_row("Servicos", str(st["services"]))
            t.add_row("Credenciais (hash)", str(st["credentials"]))
            t.add_row("Runs", str(st["runs"]))
            console.print(t)
            return 0

        if sub == "show":
            if getattr(args, "json", False):
                import json as _json
                data = {
                    "engagement": store.get_engagement(name or "default"),
                    "stats": store.stats(name or "default"),
                    "findings": store.findings(name or "default"),
                    "hosts": store.hosts(name or "default"),
                    "credentials": store.credentials(name or "default"),
                    "runs": store.list_runs(name or "default"),
                }
                console.print_json(_json.dumps(data, ensure_ascii=False))
                return 0
            findings = store.findings(name or "default")
            if not findings:
                console.print(f"[dim]engajamento '{name or 'default'}' sem achados "
                              "persistidos[/dim]")
                return 0
            t = Table(title=f"Achados: {name or 'default'}")
            for col in ("ID", "Sev", "Titulo", "Alvo", "ATT&CK", "Status", "Ocor."):
                t.add_column(col)
            for f in findings:
                t.add_row(f.get("fid") or "-", f.get("severity") or "-",
                          (f.get("title") or "")[:48], f.get("target") or "-",
                          f.get("technique_id") or "-", f.get("status") or "-",
                          str(f.get("occurrences")))
            console.print(t)
            return 0

        if sub == "export":
            out = Path(args.out) if getattr(args, "out", "") else None
            path = store.export(name or "default", out)
            console.print(f"[green]exportado:[/green] {path}")
            return 0

        if sub == "handoff":
            out = Path(args.out) if getattr(args, "out", "") else None
            path = store.write_handoff(name or "default", out)
            console.print(f"[green]handoff gerado:[/green] {path}")
            return 0

    console.print(f"[red]subcomando desconhecido: {sub}[/red]")
    return 2


def cmd_detect(args) -> int:
    """Gera um pacote de deteccao (Sigma/SPL/KQL) a partir de um run ou engajamento."""
    import json as _json
    from pentagent.reporting import detections

    findings = []
    if getattr(args, "run_dir", ""):
        run_dir = Path(args.run_dir)
        st_path = run_dir / "state.json"
        if not st_path.exists():
            console.print(f"[red]state.json nao encontrado em {run_dir}[/red]")
            return 2
        findings = RunState.load(st_path).findings
        origin = str(run_dir)
    else:
        name = (getattr(args, "engagement", "") or "default").strip()
        with _open_store(getattr(args, "db", "") or "") as store:
            rows = store.findings(name)
        findings = [Finding.from_dict({**r, "id": r.get("fid") or "F-?"})
                    for r in rows]
        origin = f"engagement:{name}"

    pack = detections.build_pack(findings)
    out_dir = Path(args.out) if getattr(args, "out", "") else (
        PROJECT_ROOT / "runs" / "detections")
    out_dir.mkdir(parents=True, exist_ok=True)
    slug = "detections.json"
    if getattr(args, "run_dir", ""):
        slug = f"{Path(args.run_dir).name}.detections.json"
    elif getattr(args, "engagement", ""):
        slug = f"{args.engagement}.detections.json"
    json_path = out_dir / slug
    json_path.write_text(_json.dumps(pack, indent=2, ensure_ascii=False),
                         encoding="utf-8")
    md_path = out_dir / slug.replace(".json", ".md")
    md_path.write_text(detections.markdown_section(findings), encoding="utf-8")

    console.print(f"[bold green]pacote de deteccao:[/bold green] {pack['count']} regra(s)")
    console.print(f"  origem: {origin}")
    console.print(f"  JSON:   {json_path}")
    console.print(f"  MD:     {md_path}")
    return 0


# --------------------------------------------------------------------------- #
# Fase 14 / P2.3: viewer local (read-only) dos runs.
# --------------------------------------------------------------------------- #
def cmd_viewer(args) -> int:
    """Lista/consulta runs ou sobe o viewer HTTP local (read-only)."""
    from pentagent.reporting.viewer import (ViewerError, known_runs,
                                            run_summary, serve)
    runs_dir = args.runs_dir or None

    if args.list:
        try:
            runs = known_runs(runs_dir)
        except ViewerError as e:
            console.print(f"[red]viewer invalido:[/red] {e}")
            return 2
        if args.json:
            print(json.dumps(runs, ensure_ascii=False, indent=2))
            return 0
        if not runs:
            console.print("[yellow]nenhum run encontrado em runs/[/yellow]")
            return 0
        t = Table(title="runs disponiveis (mais recente primeiro)")
        t.add_column("run-id", style="cyan")
        for rid in runs:
            t.add_row(rid)
        console.print(t)
        return 0

    if args.run_id:
        try:
            summary = run_summary(args.run_id, runs_dir)
        except ViewerError as e:
            console.print(f"[red]viewer invalido:[/red] {e}")
            return 2
        if summary is None:
            console.print(f"[red]run nao encontrado:[/red] {args.run_id}")
            return 2
        if args.json:
            print(json.dumps(summary, ensure_ascii=False, indent=2, default=str))
            return 0
        console.print(
            f"[bold]run[/bold] {summary.get('run_id', args.run_id)} | "
            f"modo={summary.get('mode') or '-'} | "
            f"criado={summary.get('created') or '-'} | "
            f"eventos={summary.get('events', 0)} | "
            f"terminado={'sim' if summary.get('done') else 'nao'}")
        targets = summary.get('targets') or []
        if targets:
            console.print("[dim]alvos:[/dim] " + ", ".join(str(t) for t in targets))
        phases = summary.get('phase_status') or {}
        if phases:
            console.print("[dim]fases:[/dim] " + ", ".join(
                f"{k}={v}" for k, v in phases.items()))
        fnd = summary.get('findings') or {}
        console.print(f"[bold]achados:[/bold] {fnd.get('total', 0)} "
                      + ", ".join(f"{k}={v}"
                                  for k, v in (fnd.get('by_severity') or {}).items()))
        for item in fnd.get('items', []):
            console.print(f"  - [{item.get('severity') or 'Info'}] "
                          f"{item.get('id', '')} {item.get('title', '')} "
                          f"({item.get('status') or '-'})")
        timing = summary.get('timing') or {}
        if timing:
            console.print(f"[dim]tempo: total={timing.get('total_s', 0)}s "
                          f"tool={timing.get('tool_s', 0)}s "
                          f"decisao={timing.get('decision_s', 0)}s[/dim]")
        return 0

    launch_enabled = bool(getattr(args, "launch_ui", False))
    if launch_enabled and not (args.password or ""):
        console.print("[red]viewer:[/red] --launch-ui exige --password "
                      "explicita, mesmo em bind loopback (fail-closed)")
        return 2
    if not args.json:
        modo_partes = [p for p in (
            "launch-ui" if launch_enabled else "",
            "hitl-ui" if getattr(args, "hitl_ui", False) and not launch_enabled else "",
            "steering-ui" if getattr(args, "steering_ui", False) else "",
            "ingest-ui" if getattr(args, "ingest_ui", False) else "",
        ) if p] or ["read-only"]
        console.print(f"[dim]viewer {'+'.join(modo_partes)}; runs-dir="
                      f"{args.runs_dir or (PROJECT_ROOT / 'runs')}[/dim]")
    try:
        return serve(runs_dir=runs_dir, host=args.host, port=args.port,
                     username=args.username or "", password=args.password or "",
                     hitl_enabled=bool(getattr(args, "hitl_ui", False)),
                     launch_enabled=launch_enabled,
                     steering_enabled=bool(getattr(args, "steering_ui", False)),
                     ingest_enabled=bool(getattr(args, "ingest_ui", False)))
    except ViewerError as e:
        console.print(f"[red]viewer:[/red] {e}")
        return 2
    except OSError as e:
        console.print(f"[red]viewer: falha ao abrir "
                      f"{args.host}:{args.port}:[/red] {e}")
        return 2


# --------------------------------------------------------------------------- #
# Fase 14 / P2.4: escopo de CI/CD derivado do diff (intersecao com a allowlist).
# --------------------------------------------------------------------------- #
def cmd_ci(args) -> int:
    """Deriva o escopo de um run de CI a partir dos arquivos alterados."""
    from pentagent.engagements.ci_scope import (CiScopeError, build_ci_scope,
                                                load_routes_map,
                                                read_changed_files,
                                                record_scope_change,
                                                write_ci_scope)
    if not args.changed_files:
        console.print("[red]informe --changed-files (saida de git diff "
                      "--name-only)[/red]")
        return 2
    try:
        route_map = load_routes_map(args.routes)
    except (FileNotFoundError, ValueError) as e:
        console.print(f"[red]mapa de rotas invalido:[/red] {e}")
        return 2
    try:
        changed = read_changed_files(args.changed_files)
    except (FileNotFoundError, CiScopeError) as e:
        console.print(f"[red]lista de arquivos invalida:[/red] {e}")
        return 2

    allow: List[str] = []
    deny: List[str] = []
    if args.scope_file:
        try:
            sf = load_scope_file(args.scope_file)
        except (FileNotFoundError, ValueError) as e:
            console.print(f"[red]escopo invalido:[/red] {e}")
            return 2
        allow = [a.strip() for a in sf.authorized if a.strip()]
        deny = [d.strip() for d in sf.out_of_scope if d.strip()]
    elif args.scope:
        allow = [s.strip() for s in args.scope.split(",") if s.strip()]
    if not allow:
        console.print("[yellow]sem allowlist-base (--scope-file/--scope): "
                      "escopo fail-closed (execute=False)[/yellow]")

    try:
        ci = build_ci_scope(changed, route_map, allow, deny,
                            base_url=args.base_url, max_risk=args.max_risk)
    except CiScopeError as e:
        console.print(f"[red]escopo de CI invalido:[/red] {e}")
        return 2

    run_dir = args.run_dir or str(
        PROJECT_ROOT / "runs" / f"{time.strftime('%Y%m%d-%H%M%S')}-ci")
    Path(run_dir).mkdir(parents=True, exist_ok=True)
    try:
        audit = AuditLog(Path(run_dir))
        record_scope_change(audit, ci, allow, deny)
    except Exception as e:  # auditoria nunca derruba o calculo do escopo
        console.print(f"[yellow]aviso: falha ao auditar escopo:[/yellow] {e}")
    p = write_ci_scope(run_dir, ci)

    if args.json:
        print(json.dumps(ci.to_dict(), ensure_ascii=False, indent=2))
        return 0

    color = {"ok": "green", "nada_executavel": "yellow",
             "sem_alvos_derivados": "red"}.get(ci.status(), "cyan")
    console.print(Panel.fit(
        f"[bold]escopo de CI[/bold] status=[{color}]{ci.status()}[/{color}] "
        f"max_risk={ci.max_risk} execute={ci.execute} "
        f"derivados={len(ci.derived_targets)} "
        f"executaveis={len(ci.executable_targets)}",
        border_style="cyan"))
    if ci.derived_targets:
        console.print("[green]alvos:[/green] " + ", ".join(ci.derived_targets))
    if ci.blocked_caution:
        console.print("[yellow]caution bloqueada (max_risk):[/yellow] "
                      + ", ".join(b["url"] for b in ci.blocked_caution))
    if ci.out_of_scope:
        console.print("[red]fora de escopo:[/red] "
                      + ", ".join(o["url"] for o in ci.out_of_scope))
    if ci.unmatched_files:
        console.print("[dim]arquivos sem rota:[/dim] "
                      + ", ".join(ci.unmatched_files))
    for w in ci.warnings:
        console.print(f"[yellow]aviso:[/yellow] {w}")
    console.print(f"[dim]ci_scope.json: {p}[/dim]")
    return 0


# --------------------------------------------------------------------------- #
# Fase 14 / P5: modo RETESTE (reexecuta achados de um laudo anterior).
# --------------------------------------------------------------------------- #
def _retest_executor(timeout: float):
    """Executor do reteste: o MESMO dispatch tipado do pentest (shell/argv)."""
    from pentagent.tools import dispatch

    def _exec(command: str) -> dict:
        res = dispatch(command, timeout=timeout)
        if res.timed_out:
            status = "timeout"
        elif res.exit_code not in (0, None):
            status = "falha"
        else:
            status = "ok"
        return {"status": status, "output": res.output, "command": command,
                "exit_code": res.exit_code, "duration_s": res.duration_s}

    return _exec


def cmd_retest(args) -> int:
    """Reexecuta os achados de um laudo anterior (persiste/corrigido/inconclusivo)."""
    from pentagent.retest.runner import run_retest
    from pentagent.safety.guard import Guard

    prior = (args.prior or "").strip()
    if not prior or not Path(prior).exists():
        console.print(f"[red]laudo anterior nao encontrado:[/red] "
                      f"{prior or '(vazio)'}")
        return 2

    scope = Scope([])
    if args.scope_file:
        try:
            sf = load_scope_file(args.scope_file)
        except (FileNotFoundError, ValueError) as e:
            console.print(f"[red]escopo invalido:[/red] {e}")
            return 2
        scope = Scope(sf.authorized, sf.out_of_scope)
    elif args.scope:
        scope = Scope([s.strip() for s in args.scope.split(",") if s.strip()])

    run_dir = args.run_dir or str(
        PROJECT_ROOT / "runs" / f"{time.strftime('%Y%m%d-%H%M%S')}-retest")
    Path(run_dir).mkdir(parents=True, exist_ok=True)

    # Politica de risco: caution auto (--yes), ask (TTY) ou never (sem TTY =>
    # fail-closed). blocked sempre never.
    if args.caution_policy:
        caution = args.caution_policy
    elif args.yes:
        caution = "auto"
    elif sys.stdin.isatty():
        caution = "ask"
    else:
        caution = "never"
    risk_policy = {"safe": "auto", "caution": caution, "blocked": "never"}

    executor = _retest_executor(args.timeout) if args.execute else None
    guard = Guard(scope)

    if not args.execute:
        console.print("[yellow]modo plano: sem --execute nenhum comando sera "
                      "executado; os passos ficam inconclusivos[/yellow]")
    console.print(f"[dim]politica caution={caution} execute={args.execute} "
                  f"run_dir={run_dir}[/dim]")

    try:
        out = run_retest(prior, run_dir, scope=scope, executor=executor,
                         guard=guard, risk_policy=risk_policy,
                         allow_discovery=args.allow_discovery,
                         template=args.template)
    except (FileNotFoundError, ValueError) as e:
        console.print(f"[red]reteste invalido:[/red] {e}")
        return 2

    if args.json:
        print(json.dumps(out.to_dict(), ensure_ascii=False, indent=2,
                         default=str))
        return 0

    counts = out.counts
    t = Table(title="reteste - decisao por achado")
    t.add_column("caso", style="cyan")
    t.add_column("severidade")
    t.add_column("ferramenta")
    t.add_column("decisao")
    for r in out.results:
        color = {"persiste": "red", "corrigido": "green",
                 "inconclusivo": "yellow"}.get(r.decision, "white")
        t.add_row(r.case_id, r.prior_severity or "-", r.tool or "-",
                  f"[{color}]{r.decision}[/{color}]")
    console.print(t)
    console.print(Panel.fit(
        f"[bold]resumo[/bold] persiste={counts.get('persiste', 0)} "
        f"corrigido={counts.get('corrigido', 0)} "
        f"inconclusivo={counts.get('inconclusivo', 0)} "
        f"nao_retestados={len(counts.get('not_retested', []))}",
        border_style="cyan"))
    console.print(f"  laudo:    {out.report_path}")
    console.print(f"  results:  {out.results_path}")
    # codigo de saida: 1 se algum achado PERSISTE (gate de CI)
    return 1 if counts.get("persiste", 0) else 0


# --------------------------------------------------------------------------- #
# Skills: catalogo de metodologia consultiva (list/show/verify/select/context/
# scan/import). Nenhum subcomando executa ferramenta do catalogo: apenas le e
# deduz/conferir o material que entraria no prompt. A selecao aqui usa o MESMO
# seletor deterministico do run, portanto `skills select/context` mostram o que
# o agente realmente veria.
# --------------------------------------------------------------------------- #
def _skills_stdout_utf8() -> None:
    """Garante que a saida aguente o texto das skills.

    No Windows o console padrao usa cp1252 e o conteudo das skills (setas,
    aspas tipograficas, acentos) nao encoda: ``print`` levantava
    ``UnicodeEncodeError`` e derrubava o comando. O conteudo da skill e DADO de
    terceiro - o comportamento correto e degradar o caractere
    (``errors="replace"``), nunca falhar o comando.
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError, ValueError):  # pragma: no cover
            pass


def _skills_dir(args) -> str:
    """Diretorio de skills efetivo (vazio = vendor pinado do pacote)."""
    return str(getattr(args, "skills_dir", "") or "")


def _skills_dest(args) -> Path:
    """Raiz REAL do catalogo (para verify/import e para exibir no console)."""
    from pentagent.skills import DEFAULT_VENDOR
    return Path(_skills_dir(args)) if _skills_dir(args) else Path(DEFAULT_VENDOR)


def _skills_registry(args):
    """Carrega o Registry (nao derruba o comando; problemas viram `errors`)."""
    from pentagent.skills import load_registry
    return load_registry(
        skills_dir=_skills_dir(args) or None,
        disabled=list(getattr(args, "disable_skill", []) or []))


def _skills_selection(args, registry):
    """Reproduz a selecao de UM passo com a politica default do seletor."""
    from pentagent.skills import select
    cap = int(getattr(args, "max", 0) or 0)
    return select(registry, phase=str(getattr(args, "phase", "") or ""),
                  request_text=str(getattr(args, "request", "") or ""),
                  **({"max_skills": cap} if cap > 0 else {}))


def cmd_skills(args) -> int:
    """Catalogo de skills: list/show/verify/select/context/scan/import."""
    _skills_stdout_utf8()
    sub = str(getattr(args, "skills_cmd", "") or "list")
    handler = {
        "list": _skills_cmd_list, "show": _skills_cmd_show,
        "verify": _skills_cmd_verify, "select": _skills_cmd_select,
        "context": _skills_cmd_context, "scan": _skills_cmd_scan,
        "import": _skills_cmd_import,
    }.get(sub)
    if handler is None:
        console.print(f"[red]subcomando de skills desconhecido:[/red] {sub}")
        return 2
    return handler(args)


def _skills_cmd_list(args) -> int:
    reg = _skills_registry(args)
    if getattr(args, "json", False):
        print(json.dumps(reg.to_dict(), ensure_ascii=False, indent=2))
        return 0 if reg.skills else 3
    if not reg.skills:
        console.print(f"[yellow]nenhuma skill carregada em[/yellow] {reg.root}")
        for e in reg.errors:
            console.print(f"  [dim]{e.kind}: {e.detail} ({e.path or '-'})[/dim]")
        return 3
    t = Table(title=f"skills ({reg.source.label()} | {_skills_dest(args)})")
    t.add_column("id", style="cyan")
    t.add_column("categoria")
    t.add_column("fases")
    t.add_column("tools")
    t.add_column("compat")
    t.add_column("ativa")
    t.add_column("chars", justify="right")
    t.add_column("sha256")
    for s in sorted(reg.skills, key=lambda x: x.id):
        rep = reg.compat.get(s.id)
        if rep is None:
            compat = "[dim]?[/dim]"
        elif rep.compatible:
            compat = ("[green]sim[/green]" if not rep.advisory_only
                      else "[cyan]processo[/cyan]")
        else:
            compat = "[red]nao[/red]"
        ativa = "[green]sim[/green]" if s.enabled else "[red]nao[/red]"
        t.add_row(s.id, s.category, ",".join(s.phases) or "-",
                  ",".join(s.mapped_tools) or "-", compat, ativa,
                  str(s.char_count()), (s.sha256 or "")[:12])
    console.print(t)
    console.print(f"  [dim]{reg.version_line()}[/dim]")
    for e in reg.errors:
        console.print(f"  [yellow]{e.kind}:[/yellow] {e.detail}")
    return 0


def _skills_cmd_show(args) -> int:
    reg = _skills_registry(args)
    skill = reg.get(str(args.id or "").strip().lower().replace("\\", "/"))
    if skill is None:
        if getattr(args, "json", False):
            print(json.dumps({"error": "skill inexistente", "id": args.id},
                             ensure_ascii=False, indent=2))
        else:
            console.print(f"[red]skill inexistente:[/red] {args.id}")
            console.print("  [dim]use `skills list` para ver os ids disponiveis[/dim]")
        return 2
    rep = reg.compat.get(skill.id)
    if getattr(args, "json", False):
        data = skill.to_dict(include_body=bool(getattr(args, "body", False)))
        data["compat"] = rep.as_event() if rep is not None else None
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return 0
    console.print(Panel.fit(
        f"[bold]{skill.id}[/bold]  [{skill.category}]\n"
        f"titulo: {skill.title or '-'}\n"
        f"fonte:  {skill.source.label()} (pinada={skill.source.pinned()})",
        border_style="cyan"))
    console.print(f"  ativa:      {'sim' if skill.enabled else 'nao'}"
                  f"{(' (' + skill.disabled_reason + ')') if skill.disabled_reason else ''}")
    console.print(f"  sha256:     {skill.sha256}")
    console.print(f"  arquivo:    {skill.path}")
    console.print(f"  fases:      {','.join(skill.phases) or '-'}")
    console.print(f"  tags:       {','.join(skill.tags) or '-'}")
    console.print(f"  tools:      {','.join(skill.mapped_tools) or '-'}"
                  f"  (ausentes: {','.join(rep.missing_tools) if rep else '-'})")
    if skill.description:
        console.print(f"  descricao:  {skill.description}")
    if rep is not None:
        console.print(f"  compat:     {'sim' if rep.compatible else 'NAO'}"
                      f"{' (somente processo)' if rep.advisory_only else ''}")
        for r in rep.reasons:
            console.print(f"    - {r}")
    # Padroes de manipulacao: determinismo textual, nunca execucao.
    from pentagent.skills import scan_injection
    hits = scan_injection(skill.body)
    if hits:
        console.print(f"  [yellow]padroes suspeitos: {len(hits)}[/yellow]")
        for h in hits:
            console.print(f"    - {h['kind']} @{h['offset']}: {h['match']}")
    else:
        console.print("  padroes suspeitos: nenhum")
    if getattr(args, "body", False):
        from pentagent.skills import render_skill
        console.print("\n[bold]corpo da skill (como entra no prompt, "
                      "delimitado como dado nao confiavel):[/bold]")
        print(render_skill(skill))
    return 0


def _skills_cmd_verify(args) -> int:
    """Reconfere os hashes do CONTEUDO vendorizado contra o manifesto."""
    from pentagent.skills import verify
    dest = _skills_dest(args)
    ok, problems = verify(dest)
    reg = _skills_registry(args)
    if getattr(args, "json", False):
        print(json.dumps({
            "dest": str(dest), "hashes_ok": bool(ok), "problems": list(problems),
            "manifest": reg.manifest_path,
            "source": reg.source.to_dict(), "stats": reg.stats(),
            "registry_errors": [e.as_event() for e in reg.errors],
        }, ensure_ascii=False, indent=2))
        return 0 if ok else 2
    console.print(f"catalogo: {dest}")
    console.print(f"proveniencia: {reg.source.label()} (pinada="
                  f"{reg.source.pinned()})")
    console.print(f"verificacao de hash: {'[green]OK[/green]' if ok else '[red]FALHOU[/red]'}")
    for p in problems:
        console.print(f"  [red]-[/red] {p}")
    for e in reg.errors:
        console.print(f"  [yellow]{e.kind}:[/yellow] {e.detail}")
    if not reg.source.pinned():
        console.print("  [yellow]aviso: fonte NAO pinada por tag/commit - "
                      "o conteudo nao e reprodutivel entre revisoes[/yellow]")
    return 0 if ok else 2


def _skills_cmd_select(args) -> int:
    reg = _skills_registry(args)
    sel = _skills_selection(args, reg)
    event = sel.as_event()
    event["registry"] = reg.version_line()
    from pentagent.skills import scan_selection
    event["injecao_suspeita"] = [h["skill"] for h in scan_selection(sel)]
    if getattr(args, "json", False):
        print(json.dumps(event, ensure_ascii=False, indent=2))
        return 0
    console.print(f"catalogo: {reg.version_line()}")
    console.print(f"politica: v{event['policy']} | min_score={event['min_score']} "
                  f"| max_skills={event['max_skills']} | fase={event['phase'] or '-'}")
    if not sel.skills:
        console.print("[yellow]nenehuma skill selecionada para este passo[/yellow]")
    else:
        t = Table(title="selecao deterministica do passo")
        t.add_column("id", style="cyan")
        t.add_column("score", justify="right")
        t.add_column("motivo")
        for s in sel.skills:
            t.add_row(s.id, f"{sel.scores.get(s.id, 0):.0f}",
                      sel.reasons.get(s.id, ""))
        console.print(t)
    if sel.skipped:
        console.print(f"  [dim]descartadas ({len(sel.skipped)}):[/dim]")
        for sid, why in sorted(sel.skipped.items()):
            console.print(f"    - {sid}: {why}")
    console.print(f"  [dim]caracteres do passo: {event['chars']}[/dim]")
    if event["injecao_suspeita"]:
        console.print(f"  [yellow]padrao suspeito em: "
                      f"{', '.join(event['injecao_suspeita'])}[/yellow]")
    return 0


def _skills_cmd_context(args) -> int:
    """Imprime o bloco EXATO que o papel receberia (sem chamar nenhum LLM)."""
    from pentagent.skills import build_context
    reg = _skills_registry(args)
    sel = _skills_selection(args, reg)
    role = str(getattr(args, "role", "executor") or "executor")
    block = build_context(sel, role=role)
    if not block:
        console.print("[yellow]bloco vazio (nenhuma skill selecionada)[/yellow] "
                      "- em modo off o prompt e byte-a-byte o legado")
        return 0
    console.print(f"[dim]catalogo: {reg.version_line()} | papel: {role} | "
                  f"selecionadas: {', '.join(sel.ids()) or '-'} | "
                  f"{len(block)} caracteres[/dim]")
    print(block)
    return 0


def _skills_cmd_scan(args) -> int:
    """Scan deterministico de padroes de manipulacao em TODO o catalogo."""
    from pentagent.skills import scan_injection
    reg = _skills_registry(args)
    findings = []
    for s in sorted(reg.skills, key=lambda x: x.id):
        hits = scan_injection(s.body)
        if hits:
            findings.append({"skill": s.id, "hits": hits})
    if getattr(args, "json", False):
        print(json.dumps({"catalog": reg.version_line(),
                          "skills": len(reg.skills),
                          "suspeitas": findings}, ensure_ascii=False, indent=2))
        return 1 if findings else 0
    console.print(f"catalogo: {reg.version_line()}")
    if not findings:
        console.print("[green]nenhum padrao de manipulacao encontrado no "
                      f"catalogo ({len(reg.skills)} skills)[/green]")
        return 0
    console.print(f"[yellow]{len(findings)} skill(s) com padrao suspeito[/yellow] "
                  "- o conteudo ja entra delimitado como dado, mas pede revisao:")
    for f in findings:
        for h in f["hits"]:
            console.print(f"  {f['skill']}: {h['kind']} @{h['offset']} -> {h['match']}")
    return 1


def _skills_cmd_import(args) -> int:
    """Vendoriza skills de uma fonte PINADA e confere os hashes."""
    from pentagent.skills import DEFAULT_VENDOR, import_skills, verify
    src = Path(args.src)
    ref = str(args.ref or "").strip()
    if ref.lower() in ("head", "main", "master", ""):
        console.print("[red]--ref precisa ser uma tag/commit pinado[/red] "
                      "(nunca HEAD/main/master): a comparacao do harness "
                      "depende disso")
        return 2
    if not src.exists():
        console.print(f"[red]checkout de origem inexistente:[/red] {src}")
        return 2
    dest = Path(args.dest) if getattr(args, "dest", "") else Path(DEFAULT_VENDOR)
    cats = [c.strip() for c in str(getattr(args, "categories", "") or "").split(",")
            if c.strip()] or None
    try:
        manifest = import_skills(src_root=src, dest_root=dest, ref=ref,
                                 categories=cats)
    except Exception as e:
        console.print(f"[red]importacao falhou:[/red] {type(e).__name__}: {e}")
        return 2
    ok, problems = verify(dest)
    if getattr(args, "json", False):
        print(json.dumps({"dest": str(dest), "imported": len(manifest["skills"]),
                          "missing": list(manifest.get("missing", [])),
                          "source": manifest.get("source", {}),
                          "hashes_ok": bool(ok), "problems": list(problems)},
                         ensure_ascii=False, indent=2))
        return 0 if ok else 2
    s = manifest.get("source", {})
    console.print(f"importadas [bold]{len(manifest['skills'])}[/bold] skills de "
                  f"{s.get('name', '')} {s.get('ref', '')} "
                  f"({str(s.get('commit', ''))[:8]})")
    console.print(f"destino: {dest}")
    if manifest.get("missing"):
        console.print(f"  [yellow]aviso: ausentes na origem:[/yellow] "
                      f"{', '.join(manifest['missing'])}")
    console.print(f"verificacao de hash: {'[green]OK[/green]' if ok else '[red]FALHOU[/red]'}")
    for p in problems:
        console.print(f"  [red]-[/red] {p}")
    reg = _skills_registry(args)
    console.print(f"  [dim]registry agora: {reg.version_line()}[/dim]")
    return 0 if ok else 2


# --------------------------------------------------------------------------- #
# Fase 14 / P2.1: servidores MCP configurados.
# --------------------------------------------------------------------------- #
def cmd_mcp_servers(args) -> int:
    """Lista os servidores MCP configurados (sem abrir conexao)."""
    from pentagent.tools.mcp_client import (McpConfigError, default_config_path,
                                            load_mcp_servers)
    path = args.config or None
    try:
        servers = load_mcp_servers(path)
    except McpConfigError as e:
        console.print(f"[red]config MCP invalida:[/red] {e}")
        return 2

    resolved = args.config or default_config_path()
    if args.json:
        print(json.dumps([{
            "name": s.name, "transport": s.transport, "trust": s.trust,
            "enabled": s.enabled,
            "target": " ".join(s.command) if s.transport == "stdio" else s.url,
            "token_env": s.token_env,
            "safe_capabilities": list(s.safe_capabilities),
            "timeout_s": s.timeout_s,
        } for s in servers], ensure_ascii=False, indent=2))
        return 0

    if not servers:
        console.print(f"[yellow]nenhum servidor MCP configurado[/yellow] "
                      f"({resolved})")
        return 0

    t = Table(title=f"servidores MCP ({resolved})")
    t.add_column("nome", style="cyan")
    t.add_column("transport")
    t.add_column("trust")
    t.add_column("enabled")
    t.add_column("alvo")
    t.add_column("safe_capabilities")
    for s in servers:
        target = " ".join(s.command) if s.transport == "stdio" else s.url
        trust_color = {"trusted": "green", "caution": "yellow",
                       "untrusted": "red"}.get(s.trust, "white")
        t.add_row(s.name, s.transport,
                  f"[{trust_color}]{s.trust}[/{trust_color}]",
                  "sim" if s.enabled else "nao", target or "-",
                  ", ".join(s.safe_capabilities) or "-")
    console.print(t)
    return 0


# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="pentagent",
        description="AI-Driven PentAgent - pentest orientado por IA com "
                    "guardrails, escopo e auditoria",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="executa um pentest agente")
    r.add_argument("--profile", default="",
                   help="Fase 65: aplica um preset nomeado de "
                        "profiles/<nome>.yaml (ou um caminho direto) como "
                        "DEFAULT das flags abaixo - qualquer flag passada "
                        "explicitamente nesta linha de comando continua "
                        "vencendo o perfil. Use 'pentagent profiles' para "
                        "listar os perfis disponiveis")
    r.add_argument("--spec", default="",
                   help="Fase 65: mesmo mecanismo do --profile, mas para um "
                        "arquivo de engajamento especifico e versionavel "
                        "(nao um preset reutilizavel). Quando os dois sao "
                        "passados, --spec vence sobre --profile nos campos "
                        "em comum")
    r.add_argument("--target", action="append", default=[],
                   help="alvo autorizado (host, host:porta ou URL); "
                        "repetivel. Obrigatorio (via flag, --profile ou "
                        "--spec) - nunca inferido")
    r.add_argument("--scope", default="",
                   help="allowlist adicional separada por virgula (IP, CIDR, dominio)")
    r.add_argument("--provider", default="ollama",
                   choices=["ollama", "openai", "openrouter", "groq", "anthropic",
                            "lmstudio"],
                   help="provedor do modelo (default: ollama)")
    r.add_argument("--model", default="llama3.2", help="nome do modelo")
    r.add_argument("--base-url", default=None,
                   help="endpoint compativel OpenAI customizado")
    r.add_argument("--api-key", default=None, help="chave de API (ou via .env)")
    r.add_argument("--temperature", type=float, default=0.2)
    r.add_argument("--mode", default="interactive",
                   choices=["interactive", "auto", "dry"],
                   help="interactive: HITL nos intrusivos | auto: SAFE automaticos | "
                        "dry: apenas plano")
    r.add_argument("--max-steps", type=int, default=25)
    r.add_argument("--max-steps-verify-extension", type=int, default=3,
                   help="Fase 26: passos extra alem de --max-steps so "
                        "concedidos para terminar verificacao de achado "
                        "ja pendente quando o teto normal e atingido "
                        "(nunca para exploracao nova)")
    r.add_argument("--yes", action="store_true",
                   help="auto-aprova comandos intrusivos (usar com criterio)")
    r.add_argument("--yes-tools", default="",
                   help="Fase 21: escopo granular do --yes. Lista de "
                        "ferramentas separadas por virgula (ex.: "
                        "'nmap,http_probe') que --yes aprova automaticamente "
                        "quando CAUTION; qualquer OUTRA ferramenta CAUTION "
                        "continua pedindo aprovacao humana normalmente. "
                        "Vazio (default) preserva o comportamento legado de "
                        "--yes: aprova TODO comando CAUTION do run.")
    r.add_argument("--creds", default="",
                   help="Fase 21: credenciais CONHECIDAS do operador para "
                        "fluxos de login, formato 'usuario:senha'. Sem isso, "
                        "a IA nao tem fonte de verdade para credenciais "
                        "reais e so poderia chutar valores ao propor "
                        "auth_login/browser_login. O valor e so uma DICA no "
                        "prompt do executor - NUNCA e auto-aprovado: o "
                        "comando proposto ainda passa pelo Guard/HITL "
                        "normalmente (auth_login/browser_login sao CAUTION "
                        "+ gate=True). Nunca persiste em disco (so entra no "
                        "prompt enviado ao provedor LLM); o comando que a "
                        "IA devolve ja e redigido na auditoria normalmente.")
    r.add_argument("--session-cookies", default="",
                   help="Fase 22: arquivo JSON com cookies de uma sessao JA "
                        "AUTENTICADA, capturada manualmente pelo operador "
                        "(util quando o login tem MFA/captcha/SSO e nao da "
                        "pra reproduzir via auth_login). Aceita o formato "
                        "nativo {\"<origin>\": {\"cookies\": {...}}} ou uma "
                        "lista flat de cookies ({\"domain\",\"name\",\"value\"}, "
                        "formato comum de extensoes de navegador). Os "
                        "cookies sao carregados no SessionStore no inicio "
                        "do run e reusados por http_probe/dirfuzz/"
                        "http_request/browser; nunca sao logados em texto "
                        "(so a contagem e as origens aparecem no console/"
                        "auditoria).")
    r.add_argument("--noise-profile", default="off",
                   choices=["off", "quiet", "balanced", "aggressive"],
                   help="Fase 22: governor de ruido por host para as "
                        "ferramentas HTTP nativas (http_probe, dirfuzz, "
                        "http_request, header_probe, form_probe). 'off' "
                        "(default) preserva o comportamento legado - sem "
                        "nenhuma pausa. 'quiet'/'balanced'/'aggressive' "
                        "aplicam espacamento minimo por host e recuo "
                        "automatico quando o alvo responde 429/503. Nao "
                        "afeta Guard/Scope nem o comando shell generico.")
    r.add_argument("--workers", type=int, default=1,
                   help="Fase 23: numero de workers concorrentes dentro "
                        "de uma mesma fase (inspirado no modelo "
                        "planner+workers do ARTEX - ver FLASH do FBI "
                        "sobre ele - mas sem herdar autonomia sem "
                        "controle: cada worker continua passando pelo "
                        "MESMO Guard/HITL individualmente). 1 (default) "
                        "preserva o loop sequencial legado byte-a-byte. "
                        ">1 so tem efeito quando ha 2+ itens do checklist "
                        "liberados na MESMA fase; e automaticamente "
                        "desativado (com aviso) se --hitl-steps=item.")
    r.add_argument("--hitl-ui", action="store_true",
                   help="Fase 23-B: portoes HITL sao respondidos pelo "
                        "viewer web (POST /api/run/<id>/approve) em vez "
                        "do stdin - util quando o operador acompanha o "
                        "run pelo navegador, ou quando o processo nao "
                        "tem terminal interativo. Requer subir o viewer "
                        "separadamente com 'pentagent viewer --hitl-ui' "
                        "apontando para a MESMA runs-dir; sem isso, o run "
                        "fica bloqueado esperando uma decisao que nunca "
                        "chega (Ctrl+C encerra com graca)")
    r.add_argument("--steering-ui", action="store_true",
                   help="Fase 66: habilita a fila de steering ao vivo "
                        "(o Supervisor passa a ler diretivas mandadas pelo "
                        "viewer web, POST /api/run/<id>/steer, a cada "
                        "passo). SO soma texto de prioridade ao prompt - "
                        "nunca aprova/executa nada sozinha, o Guard/Scope/"
                        "HITL continua sendo a UNICA autoridade sobre o "
                        "que de fato roda. Requer subir o viewer "
                        "separadamente com 'pentagent viewer --steering-ui' "
                        "apontando para a MESMA runs-dir")
    r.add_argument("--ingest-ui", action="store_true",
                   help="Fase 69: habilita a fila de ingestao externa ao "
                        "vivo (fundacao de proxy/extensao) - o Orchestrator "
                        "passa a ler capturas HTTP mandadas pelo viewer "
                        "web (POST /api/run/<id>/ingest) a cada passo e "
                        "tenta promove-las pro TargetGraph. Cada captura "
                        "passa pelo MESMO Scope/denylist de qualquer "
                        "comando nativo ANTES de entrar no grafo - uma "
                        "captura fora de escopo e sempre auditada, nunca "
                        "aceita em silencio. Requer subir o viewer "
                        "separadamente com 'pentagent viewer --ingest-ui' "
                        "apontando para a MESMA runs-dir")
    r.add_argument("--timeout", type=float, default=90,
                   help="timeout por comando em segundos")
    r.add_argument("--focus-phase", default="", choices=["", "recon", "enumerate",
                   "test", "exploit", "verify"], help="restringe a fase")
    r.add_argument("--run-id", default="")
    r.add_argument("--type", default="",
                   help="tipo de pentest: web|api|mobile|ai|infra|binary "
                        "(checklist modelo; aceita tipos customizados)")
    r.add_argument("--scope-file", default="",
                   help="arquivo YAML/JSON de escopo autorizado/nao autorizado")
    r.add_argument("--engagement", default="", help="nome do engajamento")
    r.add_argument("--hitl-steps", default="phase",
                   choices=["off", "phase", "item"],
                   help="validacao humana: off | phase (por fase) | item (por item)")
    r.add_argument("--task-approval-cap", type=int, default=15,
                   help="durante aprovacao interativa, resposta 't' aprova toda "
                        "a tarefa (fase+objetivo) atual sem perguntar de novo, "
                        "ate este numero de reusos (0 desativa o reuso)")
    r.add_argument("--box-mode", default="",
                   choices=["", "black", "gray", "white"],
                   help="modo de teste DECLARADO (black|gray|white). Vazio = "
                        "nao informado: o relatorio nao inventa um modo "
                        "(Fase 14 / P2.5)")
    r.add_argument("--approver", default="",
                   help="assina o laudo com o nome do responsavel (Fase 14 / P3.6)")
    r.add_argument("--sign-key", default="",
                   help="segredo para HMAC do laudo (default: env PENTAGENT_SIGN_KEY)")
    r.add_argument("--no-export", action="store_true",
                   help="nao gera SARIF/DefectDojo/Faraday (Fase 14 / P3.5)")
    # Skills: metodologia consultiva externa (default OFF = comportamento legado).
    r.add_argument("--skills", default="off", choices=["off", "on"],
                   help="injeta metodologia consultiva das skills vendorizadas "
                        "como CONTEXTO delimitado (default: off)")
    r.add_argument("--skills-dir", default="",
                   help="diretorio alternativo de skills (default: vendor "
                        "pinado do pacote)")
    r.add_argument("--disable-skill", action="append", default=[],
                   dest="disable_skill",
                   help="desabilita uma skill (id, nome ou categoria inteira); "
                        "repetivel; kill switch granular")
    r.add_argument("--max-skills", type=int, default=0, dest="max_skills",
                   help="teto de skills injetadas por passo (0 = politica "
                        "default do seletor)")

    rp = sub.add_parser("report", help="gera relatorio de um run")
    rp.add_argument("--run-dir", required=True, help="caminho do diretorio do run")
    rp.add_argument("--approver", default="",
                    help="assina o laudo com o nome do responsavel (Fase 14 / P3.6)")
    rp.add_argument("--sign-key", default="",
                    help="segredo para HMAC do laudo (default: env PENTAGENT_SIGN_KEY)")
    rp.add_argument("--no-export", action="store_true",
                    help="nao gera SARIF/DefectDojo/Faraday (Fase 14 / P3.5)")
    rp.add_argument("--verify", action="store_true",
                    help="apenas confere a assinatura/integridade do laudo")
    rp.add_argument("--export", dest="export_only", action="store_true",
                    help="apenas gera os formatos de plataforma (sem regerar)")

    rl = sub.add_parser(
        "replay", help="revisita um run salvo passo a passo (Fase 21, so "
        "LEITURA - nunca executa nada, nunca usa o Guard/rede)")
    rl.add_argument("--run-dir", required=True, help="caminho do diretorio do run")
    rl.add_argument("--json", action="store_true",
                    help="imprime a timeline como JSON (scripting)")
    rl.add_argument("--step", type=int, default=0,
                    help="mostra so este numero de passo (detalhado)")

    lb = sub.add_parser("lab", help="sobe o lab vulneravel local")
    lb.add_argument("--port", type=int, default=8008)

    dm = sub.add_parser("demo", help="demonstracao E2E deterministica (mock)")
    dm.add_argument("--port", type=int, default=8008)
    dm.add_argument("--type", default="", help="tipo de pentest (checklist modelo)")

    tp = sub.add_parser(
        "types",
        help="gerencia tipos de pentest e checklists "
             "(list/show/new/validate/add-item/rm-item)")
    tp.add_argument("--id", default="", help="mostra o checklist de um tipo (atalho)")
    tp.add_argument("--types-dir", default=None,
                    help="dir de tipos customizados (default: config/pentest-types)")
    tsub = tp.add_subparsers(dest="types_cmd")
    tl = tsub.add_parser("list", help="lista os tipos (embutidos + customizados)")
    tl.add_argument("--types-dir", default=None)
    tl.add_argument("--json", action="store_true", help="saida JSON")
    tsh = tsub.add_parser("show", help="mostra o checklist de um tipo")
    tsh.add_argument("--id", required=True, help="id/apelido do tipo")
    tsh.add_argument("--types-dir", default=None)
    tsh.add_argument("--json", action="store_true", help="saida JSON do tipo")
    tn = tsub.add_parser("new", help="cria um novo tipo customizado")
    tn.add_argument("--id", required=True, help="id do novo tipo (ex.: binary, iot)")
    tn.add_argument("--name", default="", help="nome legivel")
    tn.add_argument("--standard", default="", help="padrao/checklist de referencia")
    tn.add_argument("--description", default="", help="descricao")
    tn.add_argument("--from", dest="from_id", default="",
                    help="clona o checklist de um tipo existente")
    tn.add_argument("--dir", dest="types_dir", default=None,
                    help="dir de saida (default: config/pentest-types)")
    tn.add_argument("--format", default="json", choices=["json", "yaml", "yml"])
    tn.add_argument("--force", action="store_true", help="sobrescreve se existir")
    tv = tsub.add_parser("validate", help="valida um arquivo de tipo")
    tv.add_argument("--file", required=True, help="arquivo .yaml/.yml/.json")
    tai = tsub.add_parser("add-item", help="adiciona/edita um item de checklist")
    tai.add_argument("--id", required=True, help="id do tipo")
    tai.add_argument("--item-id", required=True,
                     help="id do item (ex.: BIN-STATIC-03)")
    tai.add_argument("--phase", required=True,
                     choices=["recon", "enumerate", "test", "exploit", "verify"])
    tai.add_argument("--title", required=True, help="titulo do item")
    tai.add_argument("--description", default="", help="descricao")
    tai.add_argument("--category", default="", help="categoria")
    tai.add_argument("--tools", default="",
                     help="ferramentas separadas por virgula")
    tai.add_argument("--risk", default="safe", choices=["safe", "caution"])
    tai.add_argument("--gate", action="store_true",
                     help="exige validacao humana (HITL)")
    tai.add_argument("--types-dir", default=None)
    tri = tsub.add_parser("rm-item", help="remove um item de checklist")
    tri.add_argument("--id", required=True, help="id do tipo")
    tri.add_argument("--item-id", required=True, help="id do item")
    tri.add_argument("--types-dir", default=None)

    sc = sub.add_parser("scope", help="valida um arquivo de escopo estruturado")
    sc.add_argument("--file", required=True, help="arquivo YAML/JSON de escopo")
    sc.add_argument("--check", action="append", default=[],
                    help="host/URL a validar contra allowlist/denylist (repetivel)")

    rl = sub.add_parser("release",
                        help="Fase 23-E/F: SBOM e assinatura de um "
                             "diretorio de release (empacotamento)")
    rl.add_argument("release_action", choices=["sbom", "sign", "verify"])
    rl.add_argument("--dir", default="dist",
                    help="diretorio do release (default: dist)")
    rl.add_argument("--out", default="",
                    help="arquivo de saida (sbom: default dist/sbom.json; "
                         "sign: nome do manifesto dentro de --dir, default "
                         "release.signature.json)")
    rl.add_argument("--file", action="append", default=[],
                    help="arquivo do release a assinar, relativo a --dir "
                         "(repetivel; obrigatorio para 'sign')")
    rl.add_argument("--manifest", default="",
                    help="caminho do manifesto para 'verify' (default: "
                         "<dir>/release.signature.json)")
    rl.add_argument("--key", default="",
                    help="chave HMAC (default: env PENTAGENT_SIGN_KEY; sem "
                         "nenhuma das duas, o manifesto sai sem HMAC - so "
                         "hash, sem deteccao de adulteracao por chave)")
    rl.add_argument("--approver", default="", help="quem assinou o release")
    rl.add_argument("--release-version", default="",
                    help="versao do release (default: __version__ do pacote)")

    mc = sub.add_parser("mcp", help="sobe o servidor MCP (stdio ou HTTP)")
    mc.add_argument("--transport", choices=["stdio", "http"], default="stdio",
                    help="transporte do servidor MCP (default: stdio)")
    mc.add_argument("--host", default="127.0.0.1",
                    help="host do transporte HTTP (default: 127.0.0.1)")
    mc.add_argument("--port", type=int, default=8765)
    mc.add_argument("--runs-dir", default=None,
                    help="diretorio de runs (default: <projeto>/runs)")
    mc.add_argument("--token", default=None,
                    help="token de autenticacao HTTP (default: env "
                         "PENTAGENT_MCP_TOKEN; sem nenhum dos dois, um "
                         "token e GERADO automaticamente - autenticacao e "
                         "o padrao, nunca opt-in)")
    mc.add_argument("--no-auth", action="store_true",
                    help="Fase 23-E/F: desliga a autenticacao HTTP "
                         "explicitamente (nunca o default) - so aceito em "
                         "bind loopback; licao do FBI FLASH sobre o ARTEX "
                         "(consoles expostos sem auth)")

    en = sub.add_parser("engagement",
                        help="banco persistente por engajamento (findings/hosts/handoff)")
    en.add_argument("--db", default="", help="caminho do SQLite (default: engagements/engagements.db)")
    esub = en.add_subparsers(dest="engcmd")
    ei = esub.add_parser("init", help="cria/atualiza um engajamento")
    ei.add_argument("--name", required=True, help="nome do engajamento")
    ei.add_argument("--type", default="",
                    help="tipo de pentest (web|api|mobile|ai|infra|binary|custom)")
    ei.add_argument("--standard", default="", help="padrao/checklist (ex.: OWASP WSTG)")
    ei.add_argument("--scope", default="", help="alvos autorizados (separado por virgula)")
    ei.add_argument("--out-of-scope", default="",
                    help="alvos NAO autorizados (denylist, separado por virgula)")
    ei.add_argument("--notes", default="", help="notas do engajamento")
    esub.add_parser("list", help="lista os engajamentos")
    es = esub.add_parser("stats", help="estatisticas de um engajamento")
    es.add_argument("--name", default="default", help="nome do engajamento")
    esh = esub.add_parser("show", help="mostra os achados persistidos")
    esh.add_argument("--name", default="default", help="nome do engajamento")
    esh.add_argument("--json", action="store_true", help="saida JSON completa")
    ee = esub.add_parser("export", help="exporta o engajamento para JSON")
    ee.add_argument("--name", default="default", help="nome do engajamento")
    ee.add_argument("--out", default="", help="arquivo de saida (default: <db>/<nome>.export.json)")
    eh = esub.add_parser("handoff", help="gera o handoff.md de continuidade")
    eh.add_argument("--name", default="default", help="nome do engajamento")
    eh.add_argument("--out", default="", help="arquivo de saida (default: <db>/<nome>/handoff.md)")

    dt = sub.add_parser("detect",
                        help="gera regras de deteccao Sigma/SPL/KQL dos achados")
    dt.add_argument("--run-dir", default="", help="diretorio de um run (usa state.json)")
    dt.add_argument("--engagement", default="",
                    help="engajamento do store (alternativa a --run-dir)")
    dt.add_argument("--db", default="", help="caminho do SQLite do store")
    dt.add_argument("--out", default="", help="diretorio de saida")

    vw = sub.add_parser("viewer",
                        help="viewer local read-only dos runs (Fase 14 / P2.3)")
    vw.add_argument("--runs-dir", default=None,
                    help="diretorio de runs (default: <projeto>/runs)")
    vw.add_argument("--host", default="127.0.0.1",
                    help="host de bind (default: 127.0.0.1; fora do loopback "
                         "exige --password)")
    vw.add_argument("--port", type=int, default=8030)
    vw.add_argument("--username", default="",
                    help="usuario do login web (Fase 53; default: admin, "
                         "se --password for informado)")
    vw.add_argument("--password", default="",
                    help="senha do login web (Fase 53, substitui o antigo "
                         "--token) - exigida em binds nao-loopback e sempre "
                         "que --launch-ui esta ligado")
    vw.add_argument("--list", action="store_true",
                    help="lista os runs disponiveis e sai")
    vw.add_argument("--run-id", default="",
                    help="mostra o resumo de um run e sai (sem subir servidor)")
    vw.add_argument("--json", action="store_true", help="saida JSON")
    vw.add_argument("--hitl-ui", action="store_true",
                    help="Fase 23-B: habilita POST /api/run/<id>/approve - "
                         "o operador aprova/nega os portoes HITL pela "
                         "pagina do run em vez do stdin. So tem efeito "
                         "junto com 'pentagent run --hitl-ui' (mesma "
                         "runs-dir); continua read-only por padrao "
                         "(desligado)")
    vw.add_argument("--launch-ui", action="store_true",
                    help="Fase 25: habilita GET /launch + POST /api/launch "
                         "- inicia um 'pentagent run' NOVO a partir de um "
                         "formulario web (mesmo Guard/Scope do CLI, nunca "
                         "bypassado). Exige --password SEMPRE, mesmo em bind "
                         "loopback (fail-closed - e a unica rota que inicia "
                         "uma acao ofensiva nova, nao so le ou aprova algo "
                         "que o agente ja pediu). Liga --hitl-ui "
                         "automaticamente; nenhum comando CAUTION do run "
                         "lancado e auto-aprovado. Default: desligado. "
                         "Leia o checklist de exposicao segura no README "
                         "antes de usar (motivado pelo caso ARTEX - FBI "
                         "FLASH-20261113-001)")
    vw.add_argument("--steering-ui", action="store_true",
                    help="Fase 66: habilita POST /api/run/<id>/steer - "
                         "o operador manda diretivas de texto pelo "
                         "navegador para o run em andamento. So tem efeito "
                         "junto com 'pentagent run --steering-ui' (mesma "
                         "runs-dir); a diretiva NUNCA aprova/executa nada "
                         "sozinha, so vira contexto de prioridade para o "
                         "Supervisor - o Guard/Scope/HITL de baixo continua "
                         "a unica autoridade. Default: desligado")
    vw.add_argument("--ingest-ui", action="store_true",
                    help="Fase 69: habilita POST /api/run/<id>/ingest - "
                         "o operador (ou, numa fase futura, uma extensao "
                         "de browser/proxy) manda capturas HTTP pelo "
                         "navegador para o run em andamento. So tem efeito "
                         "junto com 'pentagent run --ingest-ui' (mesma "
                         "runs-dir); cada captura passa pelo MESMO Scope "
                         "antes de entrar no grafo - uma fora de escopo e "
                         "auditada, nunca aceita em silencio. Default: "
                         "desligado")

    ci = sub.add_parser("ci",
                        help="escopo de CI/CD derivado do diff "
                             "(Fase 14 / P2.4)")
    ci.add_argument("--changed-files", required=True,
                    help="arquivo com a lista de arquivos alterados "
                         "(`git diff --name-only`)")
    ci.add_argument("--routes", required=True,
                    help="mapa de rotas (YAML/JSON) arquivo-glob -> rota")
    ci.add_argument("--scope-file", default="",
                    help="arquivo de escopo base (allowlist/denylist)")
    ci.add_argument("--scope", default="",
                    help="allowlist-base inline separada por virgula "
                         "(alternativa a --scope-file)")
    ci.add_argument("--base-url", default="",
                    help="URL base para montar alvos (ex.: https://app.local)")
    ci.add_argument("--max-risk", default="safe", choices=["safe", "caution"],
                    help="risco maximo executavel (default: safe)")
    ci.add_argument("--run-dir", default="",
                    help="diretorio de saida (default: runs/<ts>-ci)")
    ci.add_argument("--json", action="store_true", help="saida JSON")

    rt = sub.add_parser("retest",
                        help="reexecuta achados de um laudo anterior "
                             "(Fase 14 / P5)")
    rt.add_argument("--prior", required=True,
                    help="laudo anterior (Markdown/JSON) a retestar")
    rt.add_argument("--run-dir", default="",
                    help="diretorio do run de reteste (default: runs/<ts>-retest)")
    rt.add_argument("--scope-file", default="",
                    help="escopo atual (allowlist/denylist) para filtrar os casos")
    rt.add_argument("--scope", default="",
                    help="allowlist inline separada por virgula")
    rt.add_argument("--template", default="pentagent-v1",
                    help="template de leitura do laudo (default: pentagent-v1)")
    rt.add_argument("--allow-discovery", action="store_true",
                    help="permite passos de descoberta no reteste")
    rt.add_argument("--execute", action="store_true",
                    help="executa os passos (sem isso, apenas plano/inconclusivo)")
    rt.add_argument("--caution-policy", default="", choices=["", "ask", "auto",
                   "never"],
                    help="politica HITL para risco caution "
                         "(default: ask em TTY, nunca fora de TTY)")
    rt.add_argument("--yes", action="store_true",
                    help="auto-aprova comandos caution (usar com criterio)")
    rt.add_argument("--timeout", type=float, default=90,
                    help="timeout por comando em segundos")
    rt.add_argument("--json", action="store_true", help="saida JSON")

    sk = sub.add_parser(
        "skills",
        help="catalogo de skills consultivas "
             "(list/show/verify/select/context/scan/import)")
    sk.add_argument("--skills-dir", default="",
                    help="diretorio de skills (default: vendor pinado do pacote)")
    sk.add_argument("--disable-skill", action="append", default=[],
                    dest="disable_skill",
                    help="desabilita skill/categoria (id, nome ou categoria); "
                         "repetivel")
    sk.add_argument("--json", action="store_true", help="saida JSON")
    # Os subparsers repetem as flags globais com `SUPPRESS`: sem isso o default
    # do subparser ([]) sobrescreveria o valor ja lido no nivel do `skills`
    # (argparse copia o namespace do subparser por cima do namespace pai) e
    # `skills --disable-skill web list` seria silenciosamente ignorado.
    sksub = sk.add_subparsers(dest="skills_cmd")
    skl = sksub.add_parser("list", help="lista as skills do Registry")
    skl.add_argument("--skills-dir", default=argparse.SUPPRESS)
    skl.add_argument("--disable-skill", action="append", default=argparse.SUPPRESS,
                     dest="disable_skill")
    skl.add_argument("--json", action="store_true", default=argparse.SUPPRESS,
                     help="saida JSON")
    sksh = sksub.add_parser("show", help="detalha uma skill (sem executar nada)")
    sksh.add_argument("--id", required=True, help="id da skill (categoria/nome)")
    sksh.add_argument("--skills-dir", default=argparse.SUPPRESS)
    sksh.add_argument("--disable-skill", action="append", default=argparse.SUPPRESS,
                      dest="disable_skill")
    sksh.add_argument("--body", action="store_true",
                      help="imprime tambem o corpo usado no contexto")
    sksh.add_argument("--json", action="store_true", default=argparse.SUPPRESS,
                      help="saida JSON")
    skv = sksub.add_parser("verify",
                           help="reconfere hashes do conteudo contra o manifesto")
    skv.add_argument("--skills-dir", default=argparse.SUPPRESS)
    skv.add_argument("--disable-skill", action="append", default=argparse.SUPPRESS,
                     dest="disable_skill")
    skv.add_argument("--json", action="store_true", default=argparse.SUPPRESS,
                     help="saida JSON")
    sksel = sksub.add_parser("select",
                             help="mostra a selecao deterministica de um passo")
    sksel.add_argument("--phase", default="",
                       choices=["", "recon", "enumerate", "test", "exploit",
                                "verify"])
    sksel.add_argument("--request", default="",
                       help="texto do pedido/objetivo (mesma entrada do run)")
    sksel.add_argument("--max", type=int, default=0,
                       help="teto de skills do passo (0 = politica default)")
    sksel.add_argument("--skills-dir", default=argparse.SUPPRESS)
    sksel.add_argument("--disable-skill", action="append",
                       default=argparse.SUPPRESS, dest="disable_skill")
    sksel.add_argument("--json", action="store_true", default=argparse.SUPPRESS,
                       help="saida JSON")
    skc = sksub.add_parser("context",
                           help="imprime o bloco EXATO que iria ao prompt")
    skc.add_argument("--role", default="executor",
                     choices=["supervisor", "executor", "verifier", "synth"])
    skc.add_argument("--phase", default="",
                     choices=["", "recon", "enumerate", "test", "exploit",
                              "verify"])
    skc.add_argument("--request", default="")
    skc.add_argument("--max", type=int, default=0)
    skc.add_argument("--skills-dir", default=argparse.SUPPRESS)
    skc.add_argument("--disable-skill", action="append",
                     default=argparse.SUPPRESS, dest="disable_skill")
    skscan = sksub.add_parser("scan",
                              help="scan deterministico de padroes de "
                                   "manipulacao em todo o catalogo")
    skscan.add_argument("--skills-dir", default=argparse.SUPPRESS)
    skscan.add_argument("--disable-skill", action="append",
                        default=argparse.SUPPRESS, dest="disable_skill")
    skscan.add_argument("--json", action="store_true", default=argparse.SUPPRESS,
                        help="saida JSON")
    ski = sksub.add_parser("import",
                           help="vendoriza skills de uma fonte pinada "
                                "(tag/commit), com hash no manifesto")
    ski.add_argument("--src", required=True, help="checkout local da fonte")
    ski.add_argument("--ref", required=True,
                     help="tag/commit pinado (nunca HEAD/main)")
    ski.add_argument("--dest", default="", help="destino (default: vendor do pacote)")
    ski.add_argument("--categories", default="",
                     help="categorias a importar, separadas por virgula")
    # Sem `--force`: a reimportacao sempre recopia e regrava o manifesto com os
    # hashes novos (o override silencioso nao existe por design).
    ski.add_argument("--skills-dir", default=argparse.SUPPRESS)
    ski.add_argument("--json", action="store_true", default=argparse.SUPPRESS,
                     help="saida JSON")

    ms = sub.add_parser("mcp-servers",
                        help="lista os servidores MCP configurados "
                             "(Fase 14 / P2.1)")
    msub = ms.add_subparsers(dest="mcpsrv_cmd")
    msl = msub.add_parser("list", help="lista os servidores MCP (sem conectar)")
    msl.add_argument("--config", default="",
                     help="arquivo de config MCP (default: config/mcp.yaml)")
    msl.add_argument("--json", action="store_true", help="saida JSON")

    pf = sub.add_parser("profiles", help="lista perfis de CLI disponiveis "
                        "(profiles/*.yaml - Fase 65)")
    pf.add_argument("--name", default="",
                    help="mostra o conteudo bruto de um perfil especifico")

    sn = sub.add_parser("snapshot", help="Fase 70: snapshot versionado + "
                        "diff de TargetGraph entre execucoes (modo "
                        "continuo/CTEM, parte 1)")
    sn.add_argument("action", choices=["save", "list", "diff"])
    sn.add_argument("--target", default="", help="nome/slug do alvo "
                    "(a mesma string identifica o alvo entre execucoes)")
    sn.add_argument("--run-id", default="", help="run_id a salvar (acao save)")
    sn.add_argument("--from-run", default="", help="run_id mais antigo (acao diff)")
    sn.add_argument("--to-run", default="", help="run_id mais novo (acao diff)")
    sn.add_argument("--runs-dir", default="", help="de onde ler o run "
                    "(acao save) - default: <projeto>/runs")
    sn.add_argument("--snapshots-dir", default="", help="onde ficam os "
                    "snapshots persistidos - default: <projeto>/snapshots")
    sn.add_argument("--json", action="store_true", help="diff em JSON")

    # Fase 65: guarda a _SubParsersAction para main() localizar o subparser
    # `run` por nome (sub.choices["run"]) e aplicar --profile/--spec como
    # novos defaults ANTES do parse final, sem reconstruir o parser inteiro.
    p._pentagent_subparsers = sub  # type: ignore[attr-defined]
    return p


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else list(argv)
    parser = build_parser()
    # Fase 65: --profile/--spec so existem no subparser `run`, mas sao
    # resolvidos ANTES do parse final (parse_known_args nunca falha por
    # flag desconhecida, entao isso e seguro pra qualquer outro subcomando).
    if argv and argv[0] == "run":
        from pentagent.cli_profiles import apply_profile_and_spec
        try:
            run_subparser = parser._pentagent_subparsers.choices["run"]  # type: ignore[attr-defined]
            apply_profile_and_spec(run_subparser, argv)
        except (FileNotFoundError, ValueError) as e:
            console.print(f"[red]perfil/spec invalido:[/red] {e}")
            return 2
    args = parser.parse_args(argv)
    return {
        "run": cmd_run, "report": cmd_report, "lab": cmd_lab, "demo": cmd_demo,
        "mcp": cmd_mcp, "release": cmd_release, "types": cmd_types, "scope": cmd_scope,
        "engagement": cmd_engagement, "detect": cmd_detect,
        "viewer": cmd_viewer, "ci": cmd_ci, "retest": cmd_retest,
        "skills": cmd_skills,
        "mcp-servers": cmd_mcp_servers,
        "replay": cmd_replay,
        "profiles": cmd_profiles,
        "snapshot": cmd_snapshot,
    }[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())