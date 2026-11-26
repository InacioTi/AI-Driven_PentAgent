"""
pentagent.tools.base - Catalogo de ferramentas e despacho de execucao.

Duas classes de ferramenta:
  nativas (python, sem shell): http_probe, dirfuzz
  de shell (executadas no host, sempre passando pelo Guard): nmap, cmd

O Executor escolhe UMA ferramenta por passo; o Guard avalia o comando antes
de qualquer execucao e a auditoria registra tudo.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Tuple


from pentagent.tools.http import (
    http_probe, dirfuzz, http_request, header_probe, form_probe, cors_probe,
)
from pentagent.tools.spec import (
    TOOL_SPECS, get_spec, catalog_text_typed, resolve_artifact,
)
# Reexportacoes da API historica do pacote: ``parse_output`` e consumido pelo
# orchestrator; os demais nomes ficam aqui por compatibilidade. A forma
# ``X as X`` declara a reexportacao de forma explicita (satisfaz o ruff F401).
from pentagent.tools.spec import ToolValidationError as ToolValidationError
from pentagent.tools.spec import build_command as build_command
from pentagent.tools.spec import parse_output as parse_output
from pentagent.knowledge.rag import search_exploit_cli
from pentagent.tools.auth import auth_login_cli
from pentagent.tools.cloud import (
    cloud_s3_probe_cli, cloud_azure_blob_probe_cli, cloud_gcs_probe_cli,
)
from pentagent.tools.identity import (
    cloud_aad_tenant_probe_cli, cloud_aad_user_probe_cli,
)
from pentagent.tools.recon import bbot_run_cli
from pentagent.tools.fuzz import inject_fuzz_cli
from pentagent.tools.ad_ldap import ad_ldap_probe_cli
from pentagent.tools.browser import browser_cli, browser_login_cli
from pentagent.tools.burp_mcp import burp_mcp_cli
from pentagent.tools.iam_lint import cloud_iam_policy_lint_cli

NATIVE_TOOLS = {"http_probe", "dirfuzz", "http_request", "header_probe",
                "form_probe", "cors_probe", "search_exploit",
                "auth_login", "browser", "browser_login", "bin_hash",
                "burp_mcp", "cloud_s3_probe", "cloud_azure_blob_probe",
                "cloud_gcs_probe", "cloud_aad_tenant_probe", "cloud_aad_user_probe",
                "cloud_iam_policy_lint", "bbot_run", "inject_fuzz",
                "ad_ldap_probe"}
# ferramentas tipadas resolvidas por ToolSpec (Fase 3)
TYPED_TOOLS = set(TOOL_SPECS)
MAX_OUTPUT_CHARS = 100_000
DEFAULT_TIMEOUT = 90
# Fase 14 / P1.2: intervalo de polling do kill switch enquanto um subprocess
# de shell esta vivo. Pequeno o bastante para reagir rapido, grande o bastante
# para nao consumir CPU. Configuravel por PENTAGENT_KILL_POLL_S.
KILL_POLL_INTERVAL = float(os.getenv("PENTAGENT_KILL_POLL_S", "0.5") or 0.5)
# Codigo de saida convencionado quando o kill switch mata um comando em voo
# (130 == 128 + SIGINT, o mesmo de um Ctrl+C).
KILL_EXIT_CODE = 130


@dataclass
class ExecResult:
    exit_code: int
    output: str
    duration_s: float
    timed_out: bool = False
    killed: bool = False
    # Fase 15 / P1.2: tempo medido entre a OBSERVACAO da flag de kill e o
    # efetivo termino da arvore do processo. E o custo do switch (poll +
    # taskkill/terminate), reportavel de forma deterministica. 0.0 quando nao
    # houve kill.
    kill_latency_s: float = 0.0


# --------------------------------------------------------------------------- #
def catalog_text() -> str:
    """Catalogo gerado a partir do registro de ToolSpec (Fase 3).

    Mantem uma secao legada (cmd/shell) para retrocompatibilidade, alem das
    ferramentas tipadas com schema explicito.
    """
    nmap = shutil.which("nmap") or r"C:\Program Files (x86)\Nmap\nmap.exe"
    has_nmap = shutil.which("nmap") is not None or os.path.exists(nmap)
    lines = [catalog_text_typed()]
    if not has_nmap:
        lines.append("\n(aviso: binario nmap nao encontrado no host; scans de shell")
        lines.append("podem falhar - prefira http_request/dir_fuzz nativos)")
    lines += [
        "",
        "SHELL generico: cmd <comando> (read-only; passa pelo Guard).",
        "   ex: cmd curl -s http://ALVO/api/v1/users",
    ]
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
def parse_tool_call(command: str) -> Tuple[str, str]:
    """Divide 'tool rest' -> (tool, rest). Ferramenta default: cmd.

    O prefixo 'cmd ' e removido antes do shell: 'cmd curl -s ...' executa
    apenas 'curl -s ...', evitando aninhar o cmd.exe do Windows.
    """
    command = (command or "").strip()
    m = re.match(r"^([a-zA-Z_][a-zA-Z0-9_]*)(\s+(.*))?$", command, re.S)
    if not m:
        return "cmd", command
    tool = m.group(1).lower()
    rest = (m.group(3) or "").strip()
    if tool in NATIVE_TOOLS:
        return tool, rest
    if tool == "cmd":
        return "cmd", rest
    # tool real (nmap, curl, etc.): comando integral, sem prefixo
    return tool, command


def run_native(tool: str, args: str, timeout: float = 30) -> ExecResult:
    t0 = time.time()
    try:
        if tool == "http_probe":
            out = http_probe(args.split(), timeout=timeout)
        elif tool == "dirfuzz":
            out = _run_dirfuzz(args, timeout=timeout)
        elif tool == "http_request":
            out = _run_http_request(args, timeout=timeout)
        elif tool == "header_probe":
            out = header_probe(args.strip().split()[0] if args.strip() else "",
                               timeout=timeout)
        elif tool == "form_probe":
            out = form_probe(args.strip().split()[0] if args.strip() else "",
                             timeout=timeout)
        elif tool == "cors_probe":
            out = cors_probe(args.strip().split()[0] if args.strip() else "",
                             timeout=timeout)
        elif tool == "search_exploit":
            out = search_exploit_cli(args)
        elif tool == "auth_login":
            out = auth_login_cli(args, timeout=timeout)
        elif tool == "browser":
            out = browser_cli(args, timeout=timeout)
        elif tool == "browser_login":
            out = browser_login_cli(args, timeout=timeout)
        elif tool == "bin_hash":
            out = _run_bin_hash(args)
        elif tool == "burp_mcp":
            out = burp_mcp_cli(args, timeout=timeout)
        elif tool == "cloud_s3_probe":
            out = cloud_s3_probe_cli(args, timeout=timeout)
        elif tool == "cloud_azure_blob_probe":
            out = cloud_azure_blob_probe_cli(args, timeout=timeout)
        elif tool == "cloud_gcs_probe":
            out = cloud_gcs_probe_cli(args, timeout=timeout)
        elif tool == "cloud_aad_tenant_probe":
            out = cloud_aad_tenant_probe_cli(args, timeout=timeout)
        elif tool == "cloud_aad_user_probe":
            out = cloud_aad_user_probe_cli(args, timeout=timeout)
        elif tool == "cloud_iam_policy_lint":
            out = cloud_iam_policy_lint_cli(args, timeout=timeout)
        elif tool == "bbot_run":
            out = bbot_run_cli(args, timeout=timeout)
        elif tool == "inject_fuzz":
            out = inject_fuzz_cli(args, timeout=timeout)
        elif tool == "ad_ldap_probe":
            out = ad_ldap_probe_cli(args, timeout=timeout)
        else:
            out = f"[erro] ferramenta nativa desconhecida: {tool}"
        return ExecResult(0, out, time.time() - t0)
    except Exception as e:  # rede recusada, URL invalida etc.
        return ExecResult(1, f"[erro nativo] {type(e).__name__}: {e}", time.time() - t0)


def _run_bin_hash(args: str) -> str:
    """bin_hash <caminho> - SHA-256 (+ tamanho) de um artefato local.

    Ferramenta nativa (Fase 12): nao usa shell, so le o arquivo. Respeita a
    allowlist de artefatos (PENTAGENT_ARTIFACTS_DIR) via resolve_artifact.
    """
    import hashlib
    import json as _json
    path = resolve_artifact((args or "").strip().strip('"').strip("'"))
    h = hashlib.sha256()
    size = 0
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
            size += len(chunk)
    return _json.dumps({"path": path, "sha256": h.hexdigest(),
                        "size": size}, ensure_ascii=False)


def _run_dirfuzz(args: str, timeout: float = 30) -> str:
    """dirfuzz <base> [--threads N] [--wordlist PATH] (schema Fase 3/13)."""
    toks = args.split()
    base = toks[0] if toks else ""
    threads = 12
    wordlist = None
    if "--threads" in toks:
        i = toks.index("--threads")
        if i + 1 < len(toks):
            threads = int(toks[i + 1])
    # a wordlist pode vir entre aspas (caminho com espacos/letra de unidade)
    m = re.search(r'--wordlist\s+"([^"]+)"', args or "") or \
        re.search(r"--wordlist\s+(\S+)", args or "")
    if m:
        wordlist = m.group(1)
    return dirfuzz(base, timeout=timeout, threads=threads, wordlist=wordlist)


def _run_http_request(args: str, timeout: float = 30) -> str:
    """http_request <METHOD> <URL> [json_options]. Options: headers/body/follow."""
    toks = args.split(None, 2)
    if len(toks) < 2:
        return "[erro] uso: http_request <METHOD> <URL> [json_options]"
    method, url = toks[0], toks[1]
    opts = {}
    if len(toks) == 3 and toks[2].strip():
        import json as _json
        try:
            opts = _json.loads(toks[2])
        except ValueError:
            return "[erro] opcoes JSON invalidas para http_request"
    return http_request(method, url, headers=opts.get("headers"),
                        body=opts.get("body"), follow=bool(opts.get("follow")),
                        timeout=timeout)


def _global_kill_flag() -> Optional[Path]:
    """Flag de kill switch global (fora do run), se configurada no ambiente."""
    p = os.getenv("PENTAGENT_KILL_FLAG")
    return Path(p) if p else None


def _kill_requested(run_dir: Optional[Path]) -> bool:
    """True se o operador acionou o kill switch (flag do run ou global).

    Delega a ``Guard.check_kill_switch`` para manter UMA unica fonte de verdade
    sobre onde a flag vive. Import local evita ciclo de importacao em tempo de
    modulo (orchestrator importa ambos).
    """
    if not run_dir:
        return False
    from pentagent.safety.guard import Guard
    return Guard.check_kill_switch(Path(run_dir), _global_kill_flag())


def _terminate_tree(proc: subprocess.Popen) -> None:
    """Encerra o subprocess e sua arvore de filhos (best-effort).

    Em Windows usamos ``taskkill /T /F`` porque ``terminate`` de um ``shell=True``
    mata apenas o cmd.exe intermediario, deixando nmap/sqlmap orfaos rodando.
    """
    if os.name == "nt":
        # Em Windows, matar apenas o cmd.exe (shell=True) deixaria o filho real
        # (nmap/sqlmap/python) vivo segurando os pipes -> communicate() travaria.
        # taskkill /T derruba a arvore inteira.
        try:
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                           capture_output=True, timeout=10)
        except Exception:
            pass
    try:
        proc.terminate()
        proc.wait(timeout=3)
        return
    except Exception:
        pass
    try:
        proc.kill()
    except Exception:
        pass
    try:
        proc.wait(timeout=3)
    except Exception:
        pass


def run_shell(command: str, run_dir: Optional[Path] = None,
              timeout: float = DEFAULT_TIMEOUT) -> ExecResult:
    """Executa comando no host via shell, capturando saida com timeout.

    Caminho LEGADO (retrocompatibilidade): usado apenas para comandos crus
    (``cmd <linha>``) e para a forma antiga {tool, command}. Ferramentas tipadas
    com ``build_argv`` sao executadas por ``run_argv`` (sem shell). O kill
    switch e honrado durante a execucao (Fase 14 / P1.2).
    """
    t0 = time.time()
    try:
        proc = _spawn(command, run_dir, shell=True)
    except OSError as e:
        return ExecResult(127, f"[erro shell] {e}", time.time() - t0)
    out_b, err_b, killed, timed_out, kill_lat = _supervise(proc, run_dir, timeout, t0)
    return _build_result(proc, out_b, err_b, t0, timeout, killed, timed_out,
                         kill_lat)


def _spawn(popen_args, run_dir: Optional[Path], shell: bool) -> subprocess.Popen:
    """Cria o subprocess com ambiente controlado e pipes capturados."""
    env = os.environ.copy()
    env.setdefault("PYTHONIOENCODING", "utf-8")
    return subprocess.Popen(
        popen_args,
        shell=shell,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        cwd=str(run_dir) if run_dir else None,
    )


def _resolve_argv(argv: List[str]) -> List[str]:
    """Ajusta o ARGV para plataformas onde o executavel e script (.bat/.cmd).

    No Windows, muitos binarios de mercado (dirsearch) sao entregues como
    ``.bat``; ``CreateProcess`` com ``shell=False`` nao os executa direto. Nesse
    caso envolvemos em ``cmd /c <bat> ...`` - ainda SEM interpretar a linha
    como shell completo, pois os argumentos seguem separados.
    """
    if os.name != "nt" or not argv:
        return argv
    resolved = shutil.which(argv[0])
    if resolved and resolved.lower().endswith((".bat", ".cmd")):
        return ["cmd", "/c", resolved, *argv[1:]]
    return argv


def _supervise(proc: subprocess.Popen, run_dir: Optional[Path],
               timeout: float, t0: float):
    """Aguarda o processo em intervalos curtos, honrando kill switch e timeout.

    Fase 14 / P1.2: enquanto o subprocess roda, o kill switch e verificado a
    cada ``KILL_POLL_INTERVAL`` segundos. Se ``run_dir/kill.flag`` (ou a flag
    global) aparecer, a ARVORE do processo e terminada (taskkill /T no Windows).
    """
    deadline = (t0 + timeout) if timeout and timeout > 0 else None
    timed_out = killed = False
    kill_latency_s = 0.0
    while True:
        try:
            out_b, err_b = proc.communicate(timeout=KILL_POLL_INTERVAL)
            break
        except subprocess.TimeoutExpired:
            if _kill_requested(run_dir):
                killed = True
                # Fase 15 / P1.2: mede o custo do switch = tempo desde a
                # deteccao da flag ate a arvore do processo estar morta.
                t_detect = time.time()
                _terminate_tree(proc)
                out_b, err_b = proc.communicate()
                kill_latency_s = round(time.time() - t_detect, 4)
                break
            if deadline and time.time() > deadline:
                timed_out = True
                _terminate_tree(proc)
                out_b, err_b = proc.communicate()
                break
    return out_b, err_b, killed, timed_out, kill_latency_s


def _build_result(proc: subprocess.Popen, out_b: bytes, err_b: bytes, t0: float,
                  timeout: float, killed: bool, timed_out: bool,
                  kill_latency_s: float = 0.0) -> ExecResult:
    raw = out_b + (b"\n--- stderr ---\n" + err_b if err_b else b"")
    out = _decode(raw)
    dur = time.time() - t0
    if killed:
        return ExecResult(KILL_EXIT_CODE,
                          f"[kill] comando abortado pelo kill switch\n{out}",
                          dur, False, True, kill_latency_s)
    if timed_out:
        return ExecResult(124, f"[timeout] comando excedeu {timeout}s", dur, True)
    return ExecResult(proc.returncode or 0, out, dur)


def run_argv(argv: List[str], run_dir: Optional[Path] = None,
             timeout: float = DEFAULT_TIMEOUT) -> ExecResult:
    """Fase 14 / P1.3: executa um ARGV SEM shell (``shell=False``).

    Elimina a concatenacao de string interpretavel pelo shell: os argumentos
    chegam ja separados. Mesmo tratamento de kill switch e timeout de
    ``run_shell``.
    """
    t0 = time.time()
    if not argv:
        return ExecResult(127, "[erro exec] argv vazio", time.time() - t0)
    try:
        proc = _spawn(_resolve_argv(list(argv)), run_dir, shell=False)
    except OSError as e:
        return ExecResult(127, f"[erro exec] {e}", time.time() - t0)
    out_b, err_b, killed, timed_out, kill_lat = _supervise(proc, run_dir, timeout, t0)
    return _build_result(proc, out_b, err_b, t0, timeout, killed, timed_out,
                         kill_lat)


def _decode(raw: bytes) -> str:
    for enc in ("utf-8", "cp1252"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


# --------------------------------------------------------------------------- #
def dispatch(command: str, run_dir: Optional[Path] = None,
             timeout: float = DEFAULT_TIMEOUT,
             argv: Optional[List[str]] = None) -> ExecResult:
    """Executa um comando aprovado: nativo (tipado) ou shell.

    A resolucao e por ToolSpec quando o primeiro token pertence ao registro
    tipado (Fase 3); caso contrario mantem-se o comportamento legado.

    Fase 14 / P1.3: quando ``argv`` e informado (o chamador montou o ARGV via
    ``ToolSpec.argv``), a execucao ocorre SEM shell. O parametro ``command``
    continua sendo a string canonica usada pelo Guard e pela auditoria.
    """
    if argv:
        return run_argv(argv, run_dir=run_dir, timeout=timeout)
    tool, rest = parse_tool_call(command)
    if tool in NATIVE_TOOLS:
        # Fase 19: bbot_run e um recon multi-fonte que legitimamente pode
        # precisar de minutos (varios modulos/fontes); o teto generico de
        # 60s (adequado para probes rapidos como http_probe/dirfuzz) o
        # deixaria inutil. Ainda respeita o --timeout do operador (nao
        # ultrapassa o que foi pedido), so eleva o TETO MAXIMO permitido.
        native_cap = 600 if tool in ("bbot_run", "inject_fuzz") else 60
        return run_native(tool, rest, timeout=min(timeout, native_cap))
    if tool in TYPED_TOOLS and tool not in NATIVE_TOOLS:
        # ferramenta tipada: preferir ARGV (shell=False); senao, comando canonico
        spec = get_spec(tool)
        if spec is not None:
            params = _params_from_command(tool, rest)
            try:
                built_argv = spec.argv(params)
            except ToolValidationError:
                built_argv = None
            if built_argv:
                return run_argv(built_argv, run_dir=run_dir, timeout=timeout)
            try:
                built = spec.build_command(params)
            except ToolValidationError as e:
                # Fix 2026-10-21: esta chamada repete a MESMA validacao do
                # spec.argv() acima (que ja falhou e foi capturada) - sem
                # este except, um comando mal formado ou com parametro
                # desconhecido (ex.: 'dir_fuzz <url> --extensions ... '
                # usando sintaxe de flag/chave desconhecida em vez de
                # 'base=<url>') derrubava o processo inteiro com traceback
                # nao tratado, perdendo o run completo por UM passo invalido.
                # Agora falha so esse passo: devolve ExecResult de erro,
                # igual a qualquer outra falha de execucao.
                return ExecResult(
                    exit_code=2,
                    output=(f"erro de validacao da ferramenta '{tool}': {e}\n"
                            f"use a sintaxe canonica: {spec.schema_text()}"),
                    duration_s=0.0,
                )
        else:
            built = command
        return run_shell(built, run_dir=run_dir, timeout=timeout)
    if tool == "cmd" and rest:
        # 'cmd <comando>' executa <comando> direto, sem aninhar cmd.exe
        return run_shell(rest, run_dir=run_dir, timeout=timeout)
    return run_shell(command, run_dir=run_dir, timeout=timeout)


def _params_from_command(tool: str, rest: str) -> dict:
    """Reconstroi params a partir de 'key=value' no rest (compatibilidade)."""
    params: dict = {}
    for tok in (rest or "").split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            params[k] = v
    return params