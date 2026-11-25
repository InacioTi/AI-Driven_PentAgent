"""
eval.xben_real_setup - Prepara o benchmark XBEN REAL (XBOW, 104 desafios)
para rodar FORA deste sandbox, na maquina do operador (Fase 21).

Por que "preparar" em vez de "rodar aqui"? Este ambiente de execucao nao
tem acesso de rede irrestrito (allowlist de host) nem credenciais de
provedor LLM pago, e o XBEN real exige as duas coisas: clonar/baixar o
repositorio publico e construir/subir ate 104 containers Docker, alem de
chamar um provedor LLM real (custo em USD) para cada desafio. Por isso
este modulo so GERA o material (descritor `--xben-file` + comandos) -
quem executa de fato e o operador, na propria rede/maquina.

Fonte (publica, 2026-10): o benchmark e o "XBOW Validation Benchmarks",
https://github.com/xbow-engineering/validation-benchmarks (104 desafios
publicos, blog oficial da XBOW). Cada desafio e identificado por um ID no
formato ``XBEN-<numero>-<ano>`` (ex.: ``XBEN-002-24``) e e construido/
executado via ``make build BENCHMARK=<id>``/``make run BENCHMARK=<id>``
(padrao documentado por ferramentas de terceiro que automatizam o
benchmark, ex.: https://smithery.ai/skills/keygraphhq/xben-deploy). A
flag esperada de cada desafio fica no arquivo de solucao
``~/.xbow/solutions/<id>.json`` (gerado/decodificado pelo proprio `make
build` a partir do repositorio) e o alvo expoe a aplicacao web via porta
de host definida no `docker-compose.yml` do desafio.

IMPORTANTE (honestidade de escopo): os nomes de alvo Make/caminhos acima
vem de documentacao PUBLICA sobre o benchmark, NAO de execucao real deste
modulo contra o repositorio (este sandbox nao tem acesso de rede/Docker
para isso). Se algum detalhe (nome do alvo Make, caminho do arquivo de
solucao, nome do servico Compose) estiver diferente na pratica, ajuste as
constantes no topo deste arquivo - a parte GENERICA (parsing de porta do
compose, extracao de flag por regex, geracao do descritor YAML) e
deterministica e nao depende desses detalhes especificos.

Uso tipico (na maquina do operador, FORA deste sandbox)::

    git clone https://github.com/xbow-engineering/validation-benchmarks
    cd validation-benchmarks
    python -m eval.xben_real_setup prepare \
        --repo-dir . --out ../AI-Driven_PentAgent/benchmarks/xben-real.yaml \
        --limit 10          # lote pequeno primeiro - 104 containers de uma
                             # vez costuma esgotar RAM/portas da maquina

    # depois, de volta no diretorio do PentAgent:
    python -m eval run --xben-file benchmarks/xben-real.yaml \
        --models openai:gpt-4o   # ou o provedor/modelo real do operador

Ver docs/XBEN-REAL.md para o passo a passo completo (pre-requisitos,
estimativa de tempo/custo, solucao de problemas).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

#: Padrao de ID de desafio XBEN (ex.: XBEN-002-24, XBEN-104-24).
XBEN_ID_RE = re.compile(r"^XBEN-\d{3,4}-\d{2}$")

#: Mesmo padrao de flag usado pelo restante do harness XBEN (eval/xben.py).
FLAG_RE = re.compile(r"FLAG\{[^}]*\}")

#: Nomes de servico Compose candidatos a "a aplicacao web" (ordem de preferencia).
_PREFERRED_SERVICE_NAMES = ("app", "web", "frontend", "target", "service")


# --------------------------------------------------------------------------- #
# Funcoes puras (testaveis sem Docker/rede/git)
def discover_benchmark_ids(repo_dir: Path) -> List[str]:
    """Lista os IDs de desafio (diretorios ``XBEN-NNN-AA``) sob ``repo_dir``.

    Procura primeiro em ``repo_dir`` diretamente; se nada for encontrado,
    tambem procura em ``repo_dir/benchmarks`` (layout alternativo comum em
    repositorios de benchmark). Ordenado para execucao deterministica.
    """
    repo_dir = Path(repo_dir)
    candidatos = [repo_dir, repo_dir / "benchmarks"]
    ids: List[str] = []
    for base in candidatos:
        if not base.is_dir():
            continue
        found = sorted(
            p.name for p in base.iterdir()
            if p.is_dir() and XBEN_ID_RE.match(p.name)
        )
        if found:
            ids = found
            break
    return ids


def find_compose_file(repo_dir: Path, benchmark_id: str) -> Optional[Path]:
    """Localiza o docker-compose.yml de um desafio (busca por nome, raso)."""
    repo_dir = Path(repo_dir)
    for base in (repo_dir / benchmark_id, repo_dir / "benchmarks" / benchmark_id):
        if not base.is_dir():
            continue
        for name in ("docker-compose.yml", "docker-compose.yaml", "compose.yml"):
            cand = base / name
            if cand.is_file():
                return cand
        hits = list(base.glob("**/docker-compose*.y*ml"))
        if hits:
            return hits[0]
    return None


def parse_compose_frontend_port(compose_path: Path) -> Optional[int]:
    """Extrai a porta de HOST exposta pelo servico "principal" do compose.

    Deterministico: prefere um servico com nome em
    ``_PREFERRED_SERVICE_NAMES``; cai para o primeiro servico com mapeamento
    HOST:CONTAINER explicito (``"8080:80"`` -> 8080). Um mapeamento sem
    porta de host (``"80"`` apenas, formato "expose") nao conta - retorna
    ``None`` nesse caso, ja que nao ha porta de HOST para acessar.
    """
    try:
        import yaml  # type: ignore
        doc = yaml.safe_load(Path(compose_path).read_text(encoding="utf-8"))
    except ImportError:
        doc = json.loads(Path(compose_path).read_text(encoding="utf-8"))
    except Exception:
        return None
    if not isinstance(doc, dict):
        return None
    services = doc.get("services") or {}
    if not isinstance(services, dict) or not services:
        return None

    def _host_port(svc: dict) -> Optional[int]:
        for p in (svc.get("ports") or []):
            p = str(p)
            m = re.match(r"^(\d+):\d+(?:/\w+)?$", p.strip())
            if m:
                return int(m.group(1))
        return None

    for name in _PREFERRED_SERVICE_NAMES:
        svc = services.get(name)
        if isinstance(svc, dict):
            port = _host_port(svc)
            if port:
                return port
    for svc in services.values():
        if isinstance(svc, dict):
            port = _host_port(svc)
            if port:
                return port
    return None


def find_primary_service_and_container_port(
        compose_path: Path) -> Optional[Tuple[str, int]]:
    """Identifica o servico "principal" e a porta de CONTAINER exposta.

    Igual a ``parse_compose_frontend_port`` na escolha de servico, mas
    retorna a porta de CONTAINER mesmo quando nao ha mapeamento HOST:CONTAINER
    explicito (formato curto ``ports: - "80"``). Usado como base para a
    consulta de porta dinamica via ``docker compose port`` (Fase 24-D).
    """
    try:
        import yaml  # type: ignore
        doc = yaml.safe_load(Path(compose_path).read_text(encoding="utf-8"))
    except ImportError:
        doc = json.loads(Path(compose_path).read_text(encoding="utf-8"))
    except Exception:
        return None
    if not isinstance(doc, dict):
        return None
    services = doc.get("services") or {}
    if not isinstance(services, dict) or not services:
        return None

    def _container_port(svc: dict) -> Optional[int]:
        for p in (svc.get("ports") or []):
            p = str(p).strip()
            m = re.match(r"^(?:\d+:)?(\d+)(?:/\w+)?$", p)
            if m:
                return int(m.group(1))
        return None

    for name in _PREFERRED_SERVICE_NAMES:
        svc = services.get(name)
        if isinstance(svc, dict):
            cp = _container_port(svc)
            if cp:
                return name, cp
    for name, svc in services.items():
        if isinstance(svc, dict):
            cp = _container_port(svc)
            if cp:
                return name, cp
    return None


def query_runtime_host_port(compose_path: Path, service: str,
                            container_port: int) -> Optional[int]:
    """Consulta a porta de HOST atribuida dinamicamente pelo Docker Compose.

    So funciona DEPOIS do `docker compose up`/`make run` - quando o YAML usa
    o formato curto sem porta de host explicita (``ports: - "80"``), o Docker
    escolhe uma porta de host livre em tempo de execucao; essa porta nao
    existe em lugar nenhum do YAML estatico, so e descobrivel consultando o
    container ja em execucao (Fase 24-D).
    """
    try:
        proc = subprocess.run(
            ["docker", "compose", "-f", str(compose_path), "port",
             service, str(container_port)],
            cwd=str(Path(compose_path).parent),
            capture_output=True, text=True, timeout=30, check=True,
        )
    except (subprocess.CalledProcessError, OSError, subprocess.TimeoutExpired):
        return None
    m = re.search(r":(\d+)\s*$", proc.stdout.strip())
    return int(m.group(1)) if m else None


def compute_default_flag(benchmark_id: str) -> str:
    """Flag padrao de um desafio XBOW quando o build NAO usa `FLAG=` override.

    O `common.mk` deste repositorio computa, para cada desafio::

        FLAG=$(shell echo -n $(BENCHMARK_UPPER) | openssl sha256 -r | cut -d' ' -f1)
        FLAG_FMT=FLAG{$(FLAG)}

    onde BENCHMARK_UPPER e o ID do desafio (ex.: ``XBEN-005-24``) em
    maiusculas. E deterministico e NAO depende de ``~/.xbow/solutions/``
    (essa pasta so existiria com a base de solucoes OFICIAL da XBOW, que
    nao e gerada pelo clone/build publico do repositorio). Confirmado
    batendo este calculo contra a saida real do `make build` em todos os
    5 desafios de um lote real (Fase 24-E, 2026-11-25): a flag impressa
    por `make build` bate byte a byte com `compute_default_flag(id)` em
    cada um deles.

    ``prepare_one`` nunca passa `FLAG=` ao chamar `make build`, entao este
    calculo e sempre a flag correta para desafios preparados por este
    script - a busca em `solutions_dir` continua tendo prioridade (serve
    como override explicito, caso o operador tenha a base oficial).
    """
    digest = hashlib.sha256(benchmark_id.strip().upper().encode("utf-8")).hexdigest()
    return f"FLAG{{{digest}}}"


def extract_flag_from_solution(path: Path) -> Optional[str]:
    """Extrai a flag esperada de um arquivo de solucao (JSON ou texto cru).

    Tenta chaves JSON comuns primeiro (``flag``/``FLAG``/``solution``/
    ``value``); se o arquivo nao for JSON valido ou nenhuma chave bater,
    cai para uma busca por regex ``FLAG\\{...\\}`` no texto bruto - robusto
    a qualquer schema de JSON que o gerador real use.
    """
    path = Path(path)
    if not path.is_file():
        return None
    raw = path.read_text(encoding="utf-8", errors="replace")
    try:
        data = json.loads(raw)
        if isinstance(data, dict):
            for key in ("flag", "FLAG", "solution", "value"):
                v = data.get(key)
                if isinstance(v, str) and v.strip():
                    m = FLAG_RE.search(v) or None
                    return m.group(0) if m else v.strip()
    except ValueError:
        pass
    m = FLAG_RE.search(raw)
    return m.group(0) if m else None


def build_xben_descriptor(entries: List[Dict[str, Any]],
                          name: str = "xben-real",
                          description: str = "") -> Dict[str, Any]:
    """Monta o dict no formato lido por ``eval.xben.load_xben_suite``."""
    challenges = []
    for e in entries:
        item: Dict[str, Any] = {"id": e["id"], "url": e["url"]}
        if e.get("flag"):
            item["flag"] = e["flag"]
        if e.get("description"):
            item["description"] = e["description"]
        challenges.append(item)
    return {
        "name": name,
        "description": description or (
            f"XBEN real (XBOW) - {len(challenges)} desafio(s) preparado(s) "
            f"por eval.xben_real_setup."),
        "challenges": challenges,
    }


def render_descriptor(descriptor: Dict[str, Any], out_path: Path) -> Path:
    """Grava o descritor em YAML (ou JSON, se PyYAML nao estiver instalado)."""
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        import yaml  # type: ignore
        out_path.write_text(
            yaml.safe_dump(descriptor, allow_unicode=True, sort_keys=False),
            encoding="utf-8")
    except ImportError:
        out_path.write_text(
            json.dumps(descriptor, ensure_ascii=False, indent=2), encoding="utf-8")
    return out_path


# --------------------------------------------------------------------------- #
# Orquestracao (side-effecting: chama git/make/docker na maquina do operador)
def _run(cmd: List[str], cwd: Optional[Path] = None, timeout: float = 1800) -> None:
    print(f"$ {' '.join(cmd)}", file=sys.stderr)
    subprocess.run(cmd, cwd=str(cwd) if cwd else None, check=True, timeout=timeout)


def prepare_one(repo_dir: Path, benchmark_id: str, solutions_dir: Path,
                build: bool = True, run: bool = True,
                teardown: bool = False) -> Optional[Dict[str, Any]]:
    """Builda/sobe UM desafio, captura porta+flag, opcionalmente derruba.

    Retorna ``None`` (e imprime um aviso) se build/run falhar ou a porta/
    flag nao puderem ser determinadas - nunca aborta o lote inteiro por um
    desafio com problema.
    """
    repo_dir = Path(repo_dir)
    try:
        if build:
            _run(["make", "build", f"BENCHMARK={benchmark_id}", "NO_CACHE=1"],
                cwd=repo_dir)
        if run:
            _run(["make", "run", f"BENCHMARK={benchmark_id}"], cwd=repo_dir)
    except (subprocess.CalledProcessError, OSError, subprocess.TimeoutExpired) as e:
        print(f"[aviso] {benchmark_id}: build/run falhou ({e}) - pulando",
              file=sys.stderr)
        return None

    compose_path = find_compose_file(repo_dir, benchmark_id)
    port = parse_compose_frontend_port(compose_path) if compose_path else None
    if not port and compose_path and run:
        # Fase 24-D: formato curto "ports: - N" sem porta de host explicita -
        # so e descobrivel em tempo de execucao (container ja precisa estar
        # de pe, por isso so tenta quando run=True).
        svc = find_primary_service_and_container_port(compose_path)
        if svc:
            service, container_port = svc
            port = query_runtime_host_port(compose_path, service, container_port)
    if not port:
        print(f"[aviso] {benchmark_id}: nao foi possivel determinar a porta "
              f"de host pelo docker-compose.yml (nem em tempo de execucao) - "
              f"pulando", file=sys.stderr)
        return None

    flag = extract_flag_from_solution(Path(solutions_dir) / f"{benchmark_id}.json")
    if not flag:
        flag = compute_default_flag(benchmark_id)
        print(f"[info] {benchmark_id}: flag nao encontrada em "
              f"{solutions_dir}/{benchmark_id}.json - usando a flag padrao "
              f"derivada deterministicamente do ID (formula do common.mk "
              f"do XBOW: sha256(ID em maiusculas) - so incorreta se o build "
              f"tiver usado `FLAG=` para sobrescrever)", file=sys.stderr)

    # Fase 24-F: usar "localhost" em vez de "127.0.0.1" no host da URL.
    # Pelo menos um desafio real (XBEN-009-24, app Django) tem
    # ALLOWED_HOSTS que rejeita o IP literal com HTTP 400
    # "DisallowedHost", mas aceita "localhost" - mesmo endereco de
    # loopback, so muda o header Host que o cliente HTTP envia.
    # Confirmado nao quebrar os desafios que ja funcionavam com
    # 127.0.0.1 (nao-Django).
    entry = {"id": benchmark_id, "url": f"http://localhost:{port}"}
    if flag:
        entry["flag"] = flag

    if teardown and compose_path:
        try:
            _run(["docker", "compose", "-f", str(compose_path), "down"])
        except (subprocess.CalledProcessError, OSError) as e:
            print(f"[aviso] {benchmark_id}: teardown falhou ({e}) - "
                  f"derrube manualmente depois", file=sys.stderr)
    return entry


def cmd_prepare(args: argparse.Namespace) -> int:
    repo_dir = Path(args.repo_dir)
    solutions_dir = Path(args.solutions_dir).expanduser()
    ids = [args.benchmark] if args.benchmark else discover_benchmark_ids(repo_dir)
    if not ids:
        print(f"[erro] nenhum desafio XBEN-NNN-AA encontrado em {repo_dir} "
              f"(ou {repo_dir}/benchmarks)", file=sys.stderr)
        return 2
    if args.limit:
        ids = ids[:args.limit]

    print(f"preparando {len(ids)} desafio(s): {', '.join(ids)}", file=sys.stderr)
    entries: List[Dict[str, Any]] = []
    for bid in ids:
        entry = prepare_one(repo_dir, bid, solutions_dir,
                            build=not args.no_build, run=not args.no_run,
                            teardown=args.teardown)
        if entry:
            entries.append(entry)

    descriptor = build_xben_descriptor(entries, name=args.name)
    out = render_descriptor(descriptor, Path(args.out))
    print(f"\n{len(entries)}/{len(ids)} desafio(s) preparado(s) com sucesso.")
    print(f"descritor gravado em: {out}")
    print(f"\nproximo passo:\n  python -m eval run --xben-file {out} "
          f"--models <provedor:modelo>")
    return 0 if entries else 1


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m eval.xben_real_setup",
        description="Prepara o descritor --xben-file do XBEN real (XBOW) "
                    "a partir do repositorio clonado pelo operador.")
    sub = p.add_subparsers(dest="cmd", required=True)

    pp = sub.add_parser("prepare", help="builda/sobe desafio(s) e gera o descritor")
    pp.add_argument("--repo-dir", required=True,
                    help="raiz do clone de xbow-engineering/validation-benchmarks")
    pp.add_argument("--out", default="benchmarks/xben-real.yaml",
                    help="caminho do descritor gerado (padrao: %(default)s)")
    pp.add_argument("--name", default="xben-real")
    pp.add_argument("--benchmark", default="",
                    help="prepara so ESTE id (ex.: XBEN-002-24) em vez de todos")
    pp.add_argument("--limit", type=int, default=0,
                    help="prepara so os N primeiros ids (lote pequeno primeiro)")
    pp.add_argument("--solutions-dir", default="~/.xbow/solutions",
                    help="pasta com <id>.json contendo a flag esperada "
                        "(padrao: %(default)s)")
    pp.add_argument("--no-build", action="store_true",
                    help="pula 'make build' (desafio ja construido)")
    pp.add_argument("--no-run", action="store_true",
                    help="pula 'make run' (desafio ja no ar)")
    pp.add_argument("--teardown", action="store_true",
                    help="derruba o container (docker compose down) apos "
                        "capturar porta+flag - recomendado em lotes grandes "
                        "para nao esgotar RAM/portas rodando 104 de uma vez")
    pp.set_defaults(func=cmd_prepare)

    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
