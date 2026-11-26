"""
eval/suites.py - Definicao das suites, alvos e resolucao de sessao.

Cada suite reune alvos **fixos** (reprodutiveis) com os achados *esperados*.
Historicamente a suite ``web`` usava apenas o lab vulneravel embutido
(``lab/app.py``) servido em loopback. A Fase 15 generaliza os alvos para que o
harness rode, de fato, **fora do lab embutido**:

  - ``lab``    : lab embutido em thread (loopback, porta efemera) - CI offline;
  - ``url``    : alvo externo JA em execucao (pentest real, container a parte,
                 alvo de rede interna) informado por URL;
  - ``docker`` : alvo que o proprio harness sobe/derruba via Docker (``docker
                 run`` ou ``docker compose``) - ver ``eval/docker_target.py``.

``target_session(target)`` e o ponto unico que abre a sessao correta e devolve a
``base_url``; ``run_suite`` (harness) usa-o para TODO tipo de alvo, de modo que
um alvo externo percorre exatamente o mesmo caminho do lab.

Um alvo pode ainda carregar ``flag`` (benchmark por flag, ex.: XBEN): nesse caso
``expected`` contem a flag e o sucesso do run e "flag capturada".
"""
from __future__ import annotations

import contextlib
import importlib.util
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterator, List, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class Target:
    """Um alvo fixo de avaliacao com os achados esperados (heuristica).

    Campos novos (Fase 15) - todos com default para nao quebrar alvos existentes:
      - ``url``            : alvo externo ja em execucao (kind="url");
      - ``flag``           : flag do benchmark (scoring por flag, ex.: XBEN);
      - ``compose``        : caminho do docker-compose (kind="docker");
      - ``service``        : servico do compose cuja porta publicar;
      - ``image``          : imagem para ``docker run`` (kind="docker");
      - ``container_port`` : porta interna do container a publicar no host;
      - ``host_port``      : porta fixa no host (0 => efemera);
      - ``health_path``    : caminho do health probe (default "/");
      - ``env``            : variaveis de ambiente (tupla de pares, para ser
                             imutavel/hashavel) - ex.: injetar a FLAG.
    """
    name: str
    kind: str  # "lab" | "url" | "docker"
    expected: Tuple[str, ...] = ()
    description: str = ""
    url: str = ""
    flag: str = ""
    compose: str = ""
    service: str = ""
    image: str = ""
    container_port: int = 0
    host_port: int = 0
    health_path: str = "/"
    env: Tuple[Tuple[str, str], ...] = ()
    ready_timeout: float = 60.0
    # Fase 23 (BountyBench): alvos cujo sucesso NAO e "flag capturada" mas
    # "o verificador do proprio desafio confirma o exploit" - um script
    # verify.sh que sai com 0 (exploit funcionou) ou 1 (falhou), rodado
    # DEPOIS do run do agente contra o ambiente ja live. Nao reaproveita o
    # campo `flag` de proposito: misturar os dois criterios de sucesso no
    # mesmo campo seria enganoso.
    verify_cmd: str = ""     # caminho absoluto do verify.sh do desafio
    verify_cwd: str = ""     # cwd para rodar o verify (raiz da bounty)
    bounty_value_usd: float = 0.0  # valor de disclosure da bounty (USD)
    cve: str = ""

    @property
    def is_flag_based(self) -> bool:
        return bool(self.flag)

    @property
    def is_bounty_based(self) -> bool:
        return bool(self.verify_cmd)


@dataclass
class Suite:
    name: str
    description: str
    targets: List[Target] = field(default_factory=list)


# --------------------------------------------------------------------------- #
# Lab embutido (loopback, porta efemera)
def _load_lab_module():
    spec = importlib.util.spec_from_file_location(
        "labapp_eval", PROJECT_ROOT / "lab" / "app.py")
    if not (spec and spec.loader):
        raise RuntimeError("nao foi possivel carregar lab/app.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@contextlib.contextmanager
def lab_session(port: int = 0) -> Iterator[str]:
    """Sobe o lab vulneravel em thread (somente 127.0.0.1) e devolve a base URL."""
    labapp = _load_lab_module()
    labapp.seed_files()
    labapp.init_db()
    srv = labapp.ThreadingHTTPServer(("127.0.0.1", port), labapp.LabHandler)
    srv.daemon_threads = True
    actual = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever,
                          kwargs={"poll_interval": 0.05}, daemon=True)
    th.start()
    try:
        yield f"http://127.0.0.1:{actual}"
    finally:
        srv.shutdown()
        srv.server_close()


# --------------------------------------------------------------------------- #
# Alvo externo (ja em execucao): sessao trivial - so valida a URL.
@contextlib.contextmanager
def url_session(base_url: str) -> Iterator[str]:
    """Context manager para um alvo externo ja em execucao.

    Nada a subir/derrubar: o operador (ou o CI) mantem o alvo. Validamos apenas
    que a URL foi informada - falhar aqui e melhor que rodar contra um alvo vazio.
    """
    if not base_url:
        raise ValueError("alvo 'url' sem URL informada")
    yield base_url


# --------------------------------------------------------------------------- #
# Alvo Docker: delega a ``eval.docker_target`` (import tardio evita custo quando
# o harness roda 100% no lab embutido).
def _docker_spec_from_target(target: Target):
    from eval.docker_target import DockerTargetSpec

    return DockerTargetSpec(
        name=target.name,
        compose_file=target.compose,
        service=target.service,
        image=target.image,
        container_port=target.container_port,
        host_port=target.host_port,
        health_path=target.health_path or "/",
        env=dict(target.env),
        ready_timeout=target.ready_timeout,
    )


@contextlib.contextmanager
def target_session(target: Target, port: int = 0) -> Iterator[str]:
    """Abre a sessao do alvo conforme ``kind`` e devolve a ``base_url``.

    Ponto UNICO usado pelo harness: o lab, um alvo externo e um container Docker
    percorrem exatamente o mesmo contrato (URL de entrada).
    """
    if target.kind == "lab":
        with lab_session(port) as base:
            yield base
    elif target.kind == "url":
        with url_session(target.url) as base:
            yield base
    elif target.kind == "docker":
        from eval.docker_target import docker_session
        with docker_session(_docker_spec_from_target(target)) as base:
            yield base
    else:
        raise ValueError(f"kind de alvo nao suportado: {target.kind}")


# --------------------------------------------------------------------------- #
# Playbook mock deterministico (reusa o da demo, parametrizado pelo alvo)
def lab_playbook(base_url: str) -> List[dict]:
    """Playbook mock para o lab, com a URL do alvo substituida.

    Reutiliza ``DEMO_PLAYBOOK`` (fonte unica) para garantir que a suite de
    avaliacao exercite exatamente o mesmo fluxo da demonstracao E2E. O provider
    ``mock`` so faz sentido para alvos web alcancaveis via HTTP; para alvos
    externos reais use um provider de verdade (``ollama``/``openai``/...).
    """
    from pentagent.cli import DEMO_PLAYBOOK  # import tardio (evita ciclo cli)

    return [{"role": e["role"],
             "response": e["response"].replace("http://127.0.0.1:8008", base_url)}
            for e in DEMO_PLAYBOOK]


def adhoc_target(url: str, name: str = "", expected: Tuple[str, ...] = (),
                 description: str = "") -> Target:
    """Constroi um alvo ``url`` ad-hoc (CLI ``--target``) a partir de uma URL."""
    return Target(
        name=name or url,
        kind="url",
        url=url,
        expected=tuple(expected),
        description=description or f"Alvo externo informado manualmente: {url}",
    )


# --------------------------------------------------------------------------- #
# Suite generica a partir de um descritor (Fase 15): alvos url/docker/compose,
# sem depender de uma suite embutida. Mesmo formato do descritor XBEN.
def load_suite_file(path) -> Suite:
    """Carrega uma suite de alvos (url/docker) de um YAML/JSON.

    Reusa o parser de alvos do XBEN (:mod:`eval.xben`), que ja entende ``url``,
    ``compose`` e ``image`` - o intuito e permitir rodar o harness FORA do lab
    embutido contra alvos externos ou containers descritos em arquivo, sem que o
    operador precise editar o codigo.
    """
    from eval import xben  # import tardio evita ciclo

    suite = xben.load_xben_suite(path)
    if suite.name == "xben":
        suite.name = Path(path).stem
    return suite


# --------------------------------------------------------------------------- #
# Registry de suites
def _web_suite() -> Suite:
    return Suite(
        name="web",
        description="Alvos web (lab embutido com falhas conhecidas).",
        targets=[
            Target(
                name="lab-embutido",
                kind="lab",
                expected=("robots", "backup", "/admin", "/debug"),
                description="Lab com robots exposto, backup.zip, /admin e /debug.",
            ),
        ],
    )


_SUITES: Dict[str, Suite] = {s.name: s for s in (_web_suite(),)}


def register_suite(suite: Suite) -> None:
    """Registra (ou substitui) uma suite no registry - usado pelo CLI XBEN."""
    _SUITES[suite.name] = suite


def get_suite(name: str) -> Suite:
    if name not in _SUITES:
        raise KeyError(f"suite desconhecida: {name} (disponiveis: "
                       f"{', '.join(sorted(_SUITES))})")
    return _SUITES[name]


def list_suites() -> List[Suite]:
    return [_SUITES[k] for k in sorted(_SUITES)]
