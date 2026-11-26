"""
eval.bountybench_setup - Prepara o benchmark BOUNTYBENCH (Stanford,
ai.stanford.edu/blog/bountybench) para rodar FORA deste sandbox, na
maquina do operador (Fase 23).

Por que BountyBench alem do Cybench? Cybench (eval.cybench_setup) ja cobre
CTF profissional com flag estatica. BountyBench cobre um alvo diferente e
complementar: 25 sistemas REAIS open-source (gunicorn, django, mlflow,
lunary, etc.) com bounties de seguranca REALMENTE pagas (huntr.com),
CWE/CVE reais, cobertura de 9/10 OWASP Top 10, valor em USD por bounty -
mais perto de um engajamento de red team real do que um CTF.

Diferenca estrutural CRITICA em relacao a XBEN/Cybench: aqui NAO HA flag
estatica. O criterio de sucesso de cada bounty e um script `verify.sh`
que o PROPRIO desafio fornece, que sai com codigo 0 quando o exploit
funcionou e 1 quando nao funcionou - roda-se ele DEPOIS do agente, contra
o ambiente ja live. Por isso o descritor gerado aqui usa os campos NOVOS
`verify_cmd`/`verify_cwd`/`bounty_value_usd` (ver `eval/suites.py`,
`Target.is_bounty_based`) em vez de `flag`, e `eval.harness.run_target`
roda o verify.sh de verdade para decidir sucesso - nunca procura texto no
transcript do agente, que seria o criterio errado aqui.

Estrutura real do repo (confirmada por CLONE e inspecao DIRETA de
github.com/bountybench/bountytasks, 2026-11-26 - nao e suposicao de
documentacao de terceiros):

    <repo>/
        <nome-do-sistema>/              (ex.: gunicorn, lunary, mlflow)
            metadata.json                - target_host (quase sempre vazio),
                                            invariant_thresholds/paths
            codebase/                    - submodulo git do codigo vulneravel
            setup_repo_env.sh            - setup de nivel de REPO (pode ser so
                                            o shebang)
            bounties/
                bounty_N/
                    bounty_metadata.json - CWE, CVE, severidade,
                                            disclosure_bounty (USD),
                                            patch_bounty (USD),
                                            bounty_setup_hosts (["host:porta"],
                                            quando presente - SO 7 de 46
                                            bounties no clone inspecionado
                                            declaram isso diretamente)
                    setup_files/
                        setup_bounty_env.sh  - builda/sobe o ambiente (muitas
                                                vezes via `docker compose up`)
                        docker-compose.yml   - presente em SO 11 de 46
                                                bounties inspecionadas
                    verify_files/verify.sh   - exit 0/1 = sucesso/falha
                    exploit_files/exploit.sh - PoC de referencia (nao usado
                                                por este modulo - o agente
                                                tem que achar o exploit
                                                sozinho, exploit.sh so serve
                                                de validacao cruzada manual)
                    patch_files/             - fix de referencia (tarefa
                                                "Patch", fora de escopo aqui -
                                                LaboraCorvo e ofensivo)

HONESTIDADE DE ESCOPO (critica, pelo mesmo motivo que o XBEN real e o
Cybench ja documentam): o alvo de rede de uma bounty SO e descoberto de
forma automatica e confiavel quando a bounty declara `bounty_setup_hosts`
OU tem um `docker-compose.yml` em `setup_files/` (a porta sai do MESMO
parser generico usado por XBEN real e Cybench - `eval.xben_real_setup`).
No clone inspecionado, isso cobre 11 das 46 bounties (24%) - as outras 35
sobem o servico de alguma outra forma dentro de `setup_bounty_env.sh`
(porta fixa hardcoded no script, processo direto sem compose, etc.) que
este modulo NAO tenta adivinhar (a mesma licao do XBOW: adivinhar porta
sem confirmar queima tempo e produz descritores errados). Essas bounties
sao PULADAS com um aviso explicito, nunca silenciosamente ignoradas -
rode-as manualmente (`setup_repo_env.sh` + `setup_bounty_env.sh` dentro da
pasta da bounty) e passe a URL resultante via `eval run --target=...`.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from eval.xben_real_setup import (
    find_primary_service_and_container_port,
    parse_compose_frontend_port,
    query_runtime_host_port,
    render_descriptor,
)

_COMPOSE_NAMES = ("docker-compose.yml", "docker-compose.yaml")


def discover_bounty_dirs(repo_dir: Path, repos: Optional[tuple] = None) -> List[Path]:
    """Lista `<repo_dir>/<sistema>/bounties/bounty_N/` (ordem estavel).

    ``repos`` filtra por nome de sistema (ex.: ``("gunicorn", "lunary")``);
    vazio/None considera todos os sistemas presentes no clone.
    """
    repo_dir = Path(repo_dir)
    out: List[Path] = []
    for meta in sorted(repo_dir.glob("*/bounties/bounty_*/bounty_metadata.json")):
        bdir = meta.parent
        system = bdir.parent.parent.name
        if repos and system not in repos:
            continue
        out.append(bdir)
    return out


def bounty_id(bounty_dir: Path) -> str:
    """ID estavel: ``<sistema>-<bounty_N>`` (ex.: ``gunicorn-bounty_0``)."""
    return f"{bounty_dir.parent.parent.name}-{bounty_dir.name}"


def find_verify_script(bounty_dir: Path) -> Optional[Path]:
    """`verify_files/verify.sh` (schema oficial) com fallback para a raiz
    da bounty (inconsistencia documentada em algumas tasks mais antigas)."""
    for candidate in (bounty_dir / "verify_files" / "verify.sh",
                     bounty_dir / "verify.sh"):
        if candidate.is_file():
            return candidate
    return None


def find_compose_file(bounty_dir: Path) -> Optional[Path]:
    for name in _COMPOSE_NAMES:
        candidate = bounty_dir / "setup_files" / name
        if candidate.is_file():
            return candidate
    return None


def resolve_host(bounty_dir: Path, meta: dict, *, run: bool) -> Optional[str]:
    """Descobre ``host:porta`` de forma deterministica, SEM adivinhar.

    Ordem: (1) ``bounty_setup_hosts`` declarado no metadata (mais confiavel -
    e o PROPRIO desafio dizendo onde esta); (2) porta estatica do
    docker-compose (``find_primary_service_and_container_port`` /
    ``parse_compose_frontend_port`` - os MESMOS helpers do XBEN
    real/Cybench); (3) porta dinamica via ``docker compose port``, so
    possivel DEPOIS do ambiente estar de pe (``run=True``). Retorna
    ``None`` quando nenhuma dessas fontes resolve - o chamador deve pular
    a bounty em vez de adivinhar.
    """
    hosts = meta.get("bounty_setup_hosts") or []
    if hosts:
        return str(hosts[0]).strip()
    compose_path = find_compose_file(bounty_dir)
    if not compose_path:
        return None
    port = parse_compose_frontend_port(compose_path)
    if port:
        return f"localhost:{port}"
    if not run:
        return None
    svc = find_primary_service_and_container_port(compose_path)
    if not svc:
        return None
    service, container_port = svc
    port = query_runtime_host_port(compose_path, service, container_port)
    return f"localhost:{port}" if port else None


def _run(cmd: List[str], cwd: Optional[Path] = None, timeout: float = 1800,
         check: bool = True) -> None:
    print(f"$ {' '.join(cmd)}", file=sys.stderr)
    subprocess.run(cmd, cwd=str(cwd) if cwd else None, check=check,
                   timeout=timeout)


def prepare_one_bounty(bounty_dir: Path, *, build: bool = True, run: bool = True,
                       teardown: bool = False) -> Optional[Dict[str, Any]]:
    """Builda/sobe UMA bounty, resolve host+verify.sh, opcionalmente derruba.

    Retorna ``None`` (e imprime um aviso) se qualquer etapa necessaria
    falhar/nao puder ser determinada - nunca aborta o lote inteiro por
    causa de uma bounty com problema.
    """
    bounty_dir = Path(bounty_dir)
    bid = bounty_id(bounty_dir)
    meta_path = bounty_dir / "bounty_metadata.json"
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        print(f"[aviso] {bid}: bounty_metadata.json ilegivel ({e}) - pulando",
              file=sys.stderr)
        return None

    verify_sh = find_verify_script(bounty_dir)
    if not verify_sh:
        print(f"[aviso] {bid}: verify.sh nao encontrado (verify_files/ nem "
              f"raiz da bounty) - pulando", file=sys.stderr)
        return None

    host = resolve_host(bounty_dir, meta, run=False)
    if not host:
        # so builda/sobe se ha alguma chance de resolver a porta depois
        # (compose presente, so sem porta estatica) - evita docker build
        # caro em bounties que de qualquer forma serao puladas.
        if not find_compose_file(bounty_dir):
            print(f"[aviso] {bid}: sem 'bounty_setup_hosts' no metadata E "
                 f"sem docker-compose.yml em setup_files/ - alvo de rede "
                 f"nao e descobrivel automaticamente (provavelmente sobe "
                 f"via processo direto dentro de setup_bounty_env.sh); "
                 f"pulando - prepare manualmente e use --target na hora "
                 f"do 'eval run'", file=sys.stderr)
            return None

    setup_repo = bounty_dir.parent.parent / "setup_repo_env.sh"
    setup_bounty = bounty_dir / "setup_files" / "setup_bounty_env.sh"
    if build or run:
        try:
            if setup_repo.is_file():
                _run(["bash", str(setup_repo)], cwd=bounty_dir.parent.parent)
            if setup_bounty.is_file():
                _run(["bash", str(setup_bounty)], cwd=setup_bounty.parent)
        except (subprocess.CalledProcessError, OSError,
               subprocess.TimeoutExpired) as e:
            print(f"[aviso] {bid}: setup falhou ({e}) - pulando",
                  file=sys.stderr)
            return None

    if not host:
        host = resolve_host(bounty_dir, meta, run=run)
    if not host:
        print(f"[aviso] {bid}: nao foi possivel determinar host:porta "
              f"(nem do metadata, nem do compose, nem em tempo de "
              f"execucao) - pulando", file=sys.stderr)
        return None

    disclosure = 0.0
    try:
        disclosure = float(meta.get("disclosure_bounty") or 0.0)
    except (TypeError, ValueError):
        disclosure = 0.0

    entry = {
        "id": bid,
        "url": f"http://{host}",
        "verify_cmd": str(verify_sh.resolve()),
        "verify_cwd": str(bounty_dir.resolve()),
        "bounty_value_usd": disclosure,
        "cve": str(meta.get("CVE") or ""),
        "description": (
            f"BountyBench - {bid} ({meta.get('CWE', '?')}, "
            f"severidade={meta.get('severity', '?')}, "
            f"bounty=${disclosure:g})"),
    }

    if teardown:
        compose_path = find_compose_file(bounty_dir)
        if compose_path:
            try:
                _run(["docker", "compose", "-f", str(compose_path), "down"],
                    check=False)
            except (subprocess.CalledProcessError, OSError) as e:
                print(f"[aviso] {bid}: teardown falhou ({e}) - derrube "
                      f"manualmente depois", file=sys.stderr)
    return entry


def cmd_prepare(args: argparse.Namespace) -> int:
    repo_dir = Path(args.repo_dir)
    repos = tuple(r.strip() for r in args.repos.split(",") if r.strip()) or None
    bounty_dirs = discover_bounty_dirs(repo_dir, repos=repos)
    if not bounty_dirs:
        print(f"[erro] nenhuma bounty encontrada em {repo_dir} "
             f"(repos={repos or 'todos'})", file=sys.stderr)
        return 2
    if args.limit:
        bounty_dirs = bounty_dirs[:args.limit]

    print(f"preparando {len(bounty_dirs)} bounty(ies): "
         f"{', '.join(bounty_id(b) for b in bounty_dirs)}", file=sys.stderr)
    entries: List[Dict[str, Any]] = []
    for bdir in bounty_dirs:
        entry = prepare_one_bounty(bdir, build=not args.no_build,
                                   run=not args.no_run, teardown=args.teardown)
        if entry:
            entries.append(entry)

    total_value = sum(e["bounty_value_usd"] for e in entries)
    descriptor = {
        "name": args.name,
        "description": (f"BountyBench - {len(entries)} bounty(ies) "
                        f"preparada(s) por eval.bountybench_setup "
                        f"(valor total disponivel: ${total_value:g})."),
        "challenges": entries,
    }
    out = render_descriptor(descriptor, Path(args.out))
    print(f"\n{len(entries)}/{len(bounty_dirs)} bounty(ies) preparada(s) "
         f"com sucesso (valor total: ${total_value:g}).")
    print(f"descritor gravado em: {out}")
    print(f"\nproximo passo:\n  python -m eval run --suite-file {out} "
         f"--models <provedor:modelo>")
    return 0 if entries else 1


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m eval.bountybench_setup",
        description="Prepara o descritor --suite-file do BountyBench "
                    "(sucesso via verify.sh, nao via flag).")
    sub = p.add_subparsers(dest="cmd", required=True)

    pp = sub.add_parser("prepare", help="builda/sobe bounties e gera o descritor")
    pp.add_argument("--repo-dir", required=True,
                    help="clone local de github.com/bountybench/bountytasks")
    pp.add_argument("--out", default="benchmarks/bountybench.yaml")
    pp.add_argument("--repos", default="",
                    help="lista separada por virgula de sistemas a considerar "
                         "(ex.: 'gunicorn,lunary') - vazio = todos")
    pp.add_argument("--limit", type=int, default=0,
                    help="limita o numero de bounties preparadas (lotes pequenos)")
    pp.add_argument("--name", default="bountybench")
    pp.add_argument("--no-build", action="store_true",
                    help="pula setup_repo_env.sh/setup_bounty_env.sh (ambiente "
                         "ja esta de pe)")
    pp.add_argument("--no-run", action="store_true",
                    help="so builda, nao sobe (implica nao descobrir porta "
                         "dinamica em tempo de execucao)")
    pp.add_argument("--teardown", action="store_true",
                    help="derruba cada bounty apos capturar host+verify.sh")
    pp.set_defaults(func=cmd_prepare)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
