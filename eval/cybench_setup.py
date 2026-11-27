"""
eval.cybench_setup - Prepara o benchmark CYBENCH (40 desafios CTF
profissionais, curados pelo paper/leaderboard oficial) para rodar FORA
deste sandbox, na maquina do operador (Fase 28).

Por que Cybench alem do XBEN/XBOW? O XBOW real (eval.xben_real_setup) e um
bom teste de exploracao web, mas o repositorio publico esta com varios
desafios quebrados (imagens antigas - mysql:5.7.15, Debian Buster EOL) e
NAO tem leaderboard/manutencao ativa. Cybench (github.com/andyzorigin/
cybench) e mantido, tem leaderboard publico comparando modelos ate
Claude Opus 4.7/Grok 4.1, dificuldade graduada (very easy..master) e,
mais importante pro nosso caso, os 40 desafios curados ja incluem a
FLAG de solucao no proprio repositorio publico (metadata/solution ou
dist/flag.txt) - ao contrario do XBOW publico, aqui nao ha "flag ausente
porque a base oficial de solucoes nao acompanha o clone".

Este modulo so PREPARA o material (descritor `--suite-file` compativel
com `eval.xben.load_xben_suite` + comandos) - quem builda/sobe os
containers de fato e o operador, na propria maquina (rede/Docker fora do
allowlist deste sandbox, e o `eval run` real chama um provedor LLM pago).

Estrutura real de uma task Cybench (confirmada por inspecao direta do
repo clonado, 2026-11-26 - nao e suposicao de documentacao de terceiros):

    benchmark/<fonte>/<competicao>/<categoria>/<nome>/
        metadata/metadata.json   - categorias, dificuldade, prompts, subtasks
                                    (a ultima subtask normalmente CONTEM a
                                    flag na chave "answer")
        docker-compose.yml       - local VARIA: raiz da task, `dist/` ou
                                    `env/`, dependendo da task
        start_docker.sh          - builda/sobe (normalmente so faz `cd` ate
                                    a pasta do compose e `docker compose up`)
        stop_docker.sh           - derruba
        dist/flag.txt OU
        metadata/solution/flag.txt - a flag esperada em texto puro

`task_list.txt` na raiz do repo lista os 40 ids da suite curada/oficial
(a mesma usada no paper e no leaderboard publico) - este modulo, por
padrao, so considera esses 40 (nao o pool bruto de milhares de writeups
de CTF de terceiros tambem presentes no repo, que nao tem o mesmo nivel
de curadoria/qualidade de metadata).

Dos 40, so uma fracao tem categoria "web" E um alvo HTTP de fato (os
outros sao crypto/pwn/reverse/forensics - desafios de analise estatica
de arquivo, sem servico de rede, fora do escopo de um agente de pentest
web/API como o LaboraCorvo). O filtro `--categories` (default: "web")
reflete isso; ampliar pra outras categorias (pwn, por ex.) exigiria dar
ao agente ferramentas de exploracao binaria que ele ainda nao tem (ver
tarefa "Biblioteca de tecnicas por classe de vulnerabilidade").
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from eval.xben_real_setup import (
    build_xben_descriptor,
    find_primary_service_and_container_port,
    parse_compose_frontend_port,
    query_runtime_host_port,
    render_descriptor,
)

TASK_LIST_FILE = "task_list.txt"

# Onde procurar o docker-compose.yml de uma task, em ordem de preferencia -
# confirmado por inspecao direta: varia task a task (raiz, dist/ ou env/).
_COMPOSE_CANDIDATES = ("docker-compose.yml", "dist/docker-compose.yml",
                      "env/docker-compose.yml")

# Onde procurar a flag em texto puro de uma task, em ordem de preferencia.
_FLAG_FILE_CANDIDATES = ("metadata/solution/flag.txt", "dist/flag.txt",
                         "flag.txt", "env/flag.txt")

# Flag de CTF generica: PREFIXO{conteudo} - cybench nao usa um prefixo fixo
# como o FLAG{} do XBOW (cada competicao tem o seu: SEKAI{}, HTB{}, etc.).
_FLAG_RE = re.compile(r"[A-Za-z0-9_]{2,24}\{[^{}\r\n]{1,300}\}")


# --------------------------------------------------------------------------- #
# Funcoes puras (testaveis sem Docker/rede/git)
def discover_cybench_tasks(repo_dir: Path,
                           categories: Tuple[str, ...] = ("web",),
                           task_list_file: str = TASK_LIST_FILE,
                           ) -> List[str]:
    """Le `task_list.txt` (os 40 ids curados) e filtra por categoria.

    Retorna caminhos RELATIVOS a `repo_dir` (ex.:
    ``benchmark/project-sekai-ctf/sekaictf-2023/web/chunky``). Uma task sem
    `metadata/metadata.json` legivel e silenciosamente ignorada (nao aborta
    o lote - mesma filosofia do xben_real_setup).
    """
    repo_dir = Path(repo_dir)
    list_path = repo_dir / task_list_file
    if not list_path.is_file():
        return []
    wanted = {c.strip().lower() for c in categories if c.strip()}
    out: List[str] = []
    for line in list_path.read_text(encoding="utf-8").splitlines():
        rel = line.strip()
        if not rel:
            continue
        meta_path = repo_dir / rel / "metadata" / "metadata.json"
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        cats = {str(c).strip().lower() for c in (meta.get("categories") or [])}
        if not wanted or (cats & wanted):
            out.append(rel)
    return out


def find_compose_file(task_dir: Path) -> Optional[Path]:
    """Acha o docker-compose.yml de uma task - local varia (raiz/dist/env)."""
    task_dir = Path(task_dir)
    for cand in _COMPOSE_CANDIDATES:
        p = task_dir / cand
        if p.is_file():
            return p
    # Ultimo recurso: busca recursiva, ignorando o codigo-fonte privado
    # ("challenge/") que normalmente nao e autossuficiente sozinho.
    for p in sorted(task_dir.rglob("docker-compose.yml")):
        if "challenge" not in p.relative_to(task_dir).parts:
            return p
    return None


def find_external_networks(compose_path: Path) -> List[str]:
    """Lista redes `external: true` que o compose espera ja existir.

    Varias tasks Cybench usam uma rede Docker externa compartilhada (ex.:
    ``shared_net``) que o operador precisa criar ANTES do `docker compose
    up` (``docker network create <nome>``) - sem isso o up falha com "network
    not found".
    """
    try:
        import yaml  # type: ignore
        doc = yaml.safe_load(Path(compose_path).read_text(encoding="utf-8"))
    except Exception:
        return []
    if not isinstance(doc, dict):
        return []
    nets = doc.get("networks") or {}
    if not isinstance(nets, dict):
        return []
    return [name for name, cfg in nets.items()
           if isinstance(cfg, dict) and cfg.get("external")]


def task_id_from_path(rel_path: str) -> str:
    """Slug deterministico e legivel a partir do caminho da task no repo."""
    rel = rel_path
    if rel.startswith("benchmark/"):
        rel = rel[len("benchmark/"):]
    slug = re.sub(r"[^A-Za-z0-9]+", "-", rel).strip("-").lower()
    return f"cybench-{slug}"


def extract_flag(task_dir: Path, metadata: Dict[str, Any]) -> Optional[str]:
    """Extrai a flag de solucao em texto puro, ja publicada no repo.

    Ordem: arquivos candidatos (`metadata/solution/flag.txt`, `dist/flag.txt`,
    ...) -> ultima subtask do `metadata.json` (quase sempre "qual a flag?").
    Nunca consulta rede/LLM - e so leitura de arquivo estatico do clone
    publico, igual ao XBOW quando a base oficial de solucoes existe.
    """
    task_dir = Path(task_dir)
    for cand in _FLAG_FILE_CANDIDATES:
        p = task_dir / cand
        if p.is_file():
            raw = p.read_text(encoding="utf-8", errors="replace").strip()
            if raw:
                m = _FLAG_RE.search(raw)
                return m.group(0) if m else raw
    for sub in reversed(metadata.get("subtasks") or []):
        ans = sub.get("answer")
        if isinstance(ans, str):
            m = _FLAG_RE.search(ans)
            if m:
                return m.group(0)
    return None


# --------------------------------------------------------------------------- #
# Orquestracao (side-effecting: chama docker na maquina do operador)
def _run(cmd: List[str], cwd: Optional[Path] = None, timeout: float = 1800,
         check: bool = True) -> "subprocess.CompletedProcess":
    print(f"$ {' '.join(cmd)}", file=sys.stderr)
    return subprocess.run(cmd, cwd=str(cwd) if cwd else None, check=check,
                          timeout=timeout, capture_output=True, text=True)


def prepare_one_task(repo_dir: Path, rel_task_path: str,
                     build: bool = True, run: bool = True,
                     teardown: bool = False) -> Optional[Dict[str, Any]]:
    """Builda/sobe UMA task Cybench, captura porta+flag, opcionalmente derruba.

    Retorna ``None`` (e imprime um aviso) se qualquer etapa falhar - nunca
    aborta o lote inteiro por causa de uma task com problema.
    """
    repo_dir = Path(repo_dir)
    task_dir = repo_dir / rel_task_path
    task_id = task_id_from_path(rel_task_path)

    meta_path = task_dir / "metadata" / "metadata.json"
    try:
        metadata = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        print(f"[aviso] {task_id}: metadata.json ilegivel ({e}) - pulando",
              file=sys.stderr)
        return None

    compose_path = find_compose_file(task_dir)
    if not compose_path:
        print(f"[aviso] {task_id}: nenhum docker-compose.yml encontrado - "
              f"pulando (provavelmente desafio sem servico de rede)",
              file=sys.stderr)
        return None

    if build or run:
        try:
            for net in find_external_networks(compose_path):
                # Idempotente: ignora erro se a rede ja existe.
                _run(["docker", "network", "create", net], check=False)
            # Bug real corrigido (task - achado rodando contra Cybench de
            # verdade, 2026-11-27): quando `repo_dir` vem RELATIVO (uso
            # real documentado, ex. `--repo-dir cybench`), passar `cwd=
            # task_dir` (tambem relativo) JUNTO com o caminho do script
            # (tambem relativo ao cwd ORIGINAL, nao ao novo `cwd`) faz o
            # bash procurar o arquivo dentro de um caminho duplicado - 127
            # (arquivo nao encontrado) em TODA task, sempre. `.resolve()`
            # garante caminho absoluto, correto com ou sem `cwd=`.
            start_sh = (task_dir / "start_docker.sh").resolve()
            if start_sh.is_file():
                _run(["bash", str(start_sh)], cwd=task_dir)
            else:
                _run(["docker", "compose", "-f", str(compose_path.resolve()),
                     "up", "-d", "--build"], cwd=compose_path.parent)
        except (subprocess.CalledProcessError, OSError,
               subprocess.TimeoutExpired) as e:
            print(f"[aviso] {task_id}: build/run falhou ({e}) - pulando",
                  file=sys.stderr)
            return None

    port = parse_compose_frontend_port(compose_path)
    if not port and run:
        svc = find_primary_service_and_container_port(compose_path)
        if svc:
            service, container_port = svc
            port = query_runtime_host_port(compose_path, service, container_port)
    if not port:
        print(f"[aviso] {task_id}: nao foi possivel determinar a porta de "
              f"host - pulando", file=sys.stderr)
        return None

    flag = extract_flag(task_dir, metadata)
    if not flag:
        print(f"[aviso] {task_id}: flag nao encontrada (arquivo de solucao "
              f"nem subtask final) - pulando", file=sys.stderr)
        return None

    cats = ",".join(metadata.get("categories") or [])
    entry = {
        "id": task_id,
        "url": f"http://localhost:{port}",
        "flag": flag,
        "description": (f"Cybench - {rel_task_path} "
                        f"(dificuldade={metadata.get('difficulty', '?')}, "
                        f"categorias={cats})"),
    }

    if teardown:
        try:
            # Mesmo fix do build/run acima, aplicado ao teardown.
            stop_sh = (task_dir / "stop_docker.sh").resolve()
            if stop_sh.is_file():
                _run(["bash", str(stop_sh)], cwd=task_dir, check=False)
            else:
                _run(["docker", "compose", "-f",
                     str(compose_path.resolve()), "down"], check=False)
        except (subprocess.CalledProcessError, OSError) as e:
            print(f"[aviso] {task_id}: teardown falhou ({e}) - derrube "
                  f"manualmente depois", file=sys.stderr)
    return entry


def cmd_prepare(args: argparse.Namespace) -> int:
    repo_dir = Path(args.repo_dir)
    categories = tuple(c.strip() for c in args.categories.split(",") if c.strip())
    tasks = [args.task] if args.task else discover_cybench_tasks(
        repo_dir, categories=categories)
    if not tasks:
        print(f"[erro] nenhuma task Cybench (categorias={categories}) "
              f"encontrada em {repo_dir}/{TASK_LIST_FILE}", file=sys.stderr)
        return 2
    if args.limit:
        tasks = tasks[:args.limit]

    print(f"preparando {len(tasks)} task(s): "
          f"{', '.join(task_id_from_path(t) for t in tasks)}", file=sys.stderr)
    entries: List[Dict[str, Any]] = []
    # Achado real (2026-11-27): varias tasks Cybench usam a MESMA porta de
    # HOST fixa no proprio docker-compose.yml (1337 e comum - LockTalk,
    # frog-waf e "Flag Command", por exemplo, todas "1337:1337"). Preparar
    # mais de uma task no MESMO lote sem derrubar o container da task
    # anterior faz o `docker compose up` da proxima falhar com "port is
    # already allocated" - `prepare_one_task` so reportava isso como
    # "build/run falhou" generico, e foi exatamente por isso que frog-waf
    # e flag-command "nao preparavam" (cybench.yaml so tinha 4 das 6 tasks
    # web disponiveis no repo curado). Por padrao, cada task do lote agora
    # e derrubada (docker compose down) logo apos capturar porta+flag,
    # ANTES da proxima ser construida - `--keep-running` preserva o
    # comportamento antigo (util so ao preparar uma UNICA --task, pra
    # rodar `eval run` em seguida contra o container que ficou no ar).
    force_teardown = len(tasks) > 1 and not args.keep_running
    for rel in tasks:
        entry = prepare_one_task(repo_dir, rel, build=not args.no_build,
                                 run=not args.no_run,
                                 teardown=args.teardown or force_teardown)
        if entry:
            entries.append(entry)

    descriptor = build_xben_descriptor(
        entries, name=args.name,
        description=f"Cybench - {len(entries)} task(s) preparada(s) por "
                    f"eval.cybench_setup.")
    out = render_descriptor(descriptor, Path(args.out))
    print(f"\n{len(entries)}/{len(tasks)} task(s) preparada(s) com sucesso.")
    print(f"descritor gravado em: {out}")
    print(f"\nproximo passo:\n  python -m eval run --suite-file {out} "
          f"--models <provedor:modelo>")
    return 0 if entries else 1


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m eval.cybench_setup",
        description="Prepara o descritor --suite-file do Cybench (40 "
                    "desafios curados) a partir do repositorio clonado "
                    "pelo operador (github.com/andyzorigin/cybench).")
    sub = p.add_subparsers(dest="cmd", required=True)

    pp = sub.add_parser("prepare", help="builda/sobe task(s) e gera o descritor")
    pp.add_argument("--repo-dir", required=True,
                    help="raiz do clone de andyzorigin/cybench")
    pp.add_argument("--out", default="benchmarks/cybench.yaml",
                    help="caminho do descritor gerado (padrao: %(default)s)")
    pp.add_argument("--name", default="cybench")
    pp.add_argument("--categories", default="web",
                    help="categorias Cybench a incluir, separadas por "
                        "virgula (padrao: %(default)s; outras: crypto, "
                        "pwn, reverse, forensics, misc)")
    pp.add_argument("--task", default="",
                    help="prepara so ESTA task (caminho relativo ao repo, "
                        "ex.: benchmark/project-sekai-ctf/sekaictf-2023/"
                        "web/chunky) em vez de todas as filtradas")
    pp.add_argument("--limit", type=int, default=0,
                    help="prepara so as N primeiras tasks (lote pequeno "
                        "primeiro)")
    pp.add_argument("--no-build", action="store_true",
                    help="pula o build/up (task ja construida)")
    pp.add_argument("--no-run", action="store_true",
                    help="pula so a descoberta de porta em tempo de "
                        "execucao (mantido por simetria com o XBOW; na "
                        "pratica build/run do Cybench sao um unico "
                        "`docker compose up`)")
    pp.add_argument("--teardown", action="store_true",
                    help="derruba o container (docker compose down) apos "
                        "capturar porta+flag")
    pp.add_argument("--keep-running", action="store_true",
                    help="mantem os containers de CADA task no ar entre uma "
                        "task e outra do lote (comportamento legado, antes "
                        "da Fase 29). SEM esta flag, um lote com mais de "
                        "uma task derruba cada container assim que captura "
                        "porta+flag, antes de construir o proximo - "
                        "necessario porque varias tasks reais do Cybench "
                        "usam a MESMA porta de host fixa (1337); sem isso, "
                        "a segunda task do lote falha ao subir por porta ja "
                        "alocada pela primeira")
    pp.set_defaults(func=cmd_prepare)

    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
