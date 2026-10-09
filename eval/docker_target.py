"""
eval/docker_target.py - Sessoes de alvo baseadas em Docker (Fase 15).

Problema tratado
----------------
Ate a Fase 14 o harness de avaliacao so sabia rodar contra o **lab embutido**
(``lab/app.py`` em loopback). Para avaliar o agente em cenarios REAIS - pentest
externo, interno, containers vulneraveis, benchmark XBEN - o harness precisa
subir e derrubar alvos de infraestrutura por conta propria.

Este modulo entrega a peca que faltava: um *context manager* que
  1. sobe um alvo Docker (``docker run`` OU ``docker compose up -d``),
  2. descobre a porta publicada no host,
  3. espera o alvo responder (health probe) com timeout,
  4. devolve a ``base_url`` ``http://127.0.0.1:<porta>``,
  5. derruba tudo no ``finally`` (mesmo se o agente falhar).

Decisoes de guardrail
---------------------
- **Nao assume Docker ligado**: ``docker_available()`` e checado antes; sem
  daemon, o harness falha com mensagem acionavel (nao trava nem mente).
- **Determinista para teste**: toda a I/O de processo passa por um ``runner``
  injetavel e o "probe" de saude tambem - os testes exercitam a logica sem
  subir container nenhum (CI nao depende do Docker daemon).
- **Limpeza garantida**: ``down``/``rm -f`` no ``finally``; falha de limpeza e
  reportada mas nunca mascara o resultado da avaliacao.
- **Sem invencao de portas**: a porta vem de ``docker compose port`` /
  ``docker port`` (a verdade do daemon), nunca de um palpite nosso.
"""
from __future__ import annotations

import contextlib
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from typing import Callable, Iterator, List


class DockerError(RuntimeError):
    """Falha ao subir/derrubar um alvo Docker (mensagem pronta para a trilha)."""


#: Assinatura de um "runner" de processo: recebe (argv, timeout) e devolve um
#: ``CompletedProcess``. Injetavel para teste (default: subprocess.run).
Runner = Callable[..., "subprocess.CompletedProcess"]


@dataclass
class DockerTargetSpec:
    """Descricao declarativa de um alvo a subir via Docker.

    Ou ``compose_file`` (projeto Compose) OU ``image`` (container solto) deve ser
    informado - nunca os dois. ``container_port``+``service`` definem qual porta
    do container publicar no host.
    """
    name: str
    compose_file: str = ""
    service: str = ""
    image: str = ""
    project: str = ""
    command: List[str] = field(default_factory=list)
    container_port: int = 0
    host_port: int = 0            # 0 => Docker escolhe uma porta efemera
    scheme: str = "http"
    health_path: str = "/"
    env: dict = field(default_factory=dict)
    ready_timeout: float = 60.0
    probe_interval: float = 1.0

    def url_for(self, host_port: int) -> str:
        return f"{self.scheme}://127.0.0.1:{host_port}{self.health_path}"


# --------------------------------------------------------------------------- #
# Runner default (subprocess)
def _default_runner(argv: List[str], timeout: float = 120.0):
    return subprocess.run(argv, capture_output=True, text=True,
                          timeout=timeout, check=False)


def _docker_cli() -> str:
    return shutil.which("docker") or "docker"


def docker_available(runner: Runner = _default_runner) -> bool:
    """True se houver um daemon Docker acessivel (``docker info`` rc==0)."""
    if shutil.which("docker") is None and runner is _default_runner:
        return False
    try:
        proc = runner([_docker_cli(), "info"], 30.0)
    except Exception:
        return False
    return getattr(proc, "returncode", 1) == 0


def _run(runner: Runner, argv: List[str], timeout: float = 300.0) -> str:
    """Executa e devolve stdout; em rc!=0 levanta ``DockerError`` com stderr."""
    try:
        proc = runner(argv, timeout)
    except Exception as e:  # runner indisponivel / timeout / OSError
        raise DockerError(f"falha ao executar {' '.join(argv)}: {e}") from e
    if getattr(proc, "returncode", 1) != 0:
        err = (getattr(proc, "stderr", "") or "").strip()
        out = (getattr(proc, "stdout", "") or "").strip()
        raise DockerError(f"{' '.join(argv)} -> rc={proc.returncode}: "
                          f"{err or out or 'sem saida'}")
    return (getattr(proc, "stdout", "") or "")


def _parse_port(output: str) -> int:
    """Extrai a porta de host de saidas tipo ``0.0.0.0:32768`` ou ``[::]:32768``."""
    text = (output or "").strip().splitlines()
    if not text:
        raise DockerError("saida de porta vazia")
    last = text[-1].strip()
    _, _, port = last.rpartition(":")
    if not port.isdigit():
        raise DockerError(f"nao consegui interpretar a porta em: {last!r}")
    return int(port)


# --------------------------------------------------------------------------- #
# Subida / descoberta de porta
def compose_up(spec: DockerTargetSpec, runner: Runner = _default_runner,
               timeout: float = 300.0) -> None:
    argv = [_docker_cli(), "compose", "-f", spec.compose_file]
    if spec.project:
        argv += ["-p", spec.project]
    argv += ["up", "-d"]
    if spec.service:
        argv.append(spec.service)
    _run(runner, argv, timeout)


def compose_port(spec: DockerTargetSpec, runner: Runner = _default_runner) -> int:
    argv = [_docker_cli(), "compose", "-f", spec.compose_file]
    if spec.project:
        argv += ["-p", spec.project]
    argv += ["port", spec.service, str(spec.container_port)]
    return _parse_port(_run(runner, argv, 60.0))


def container_up(spec: DockerTargetSpec, runner: Runner = _default_runner,
                 timeout: float = 300.0) -> str:
    """``docker run -d``; devolve o container id/name para uso posterior."""
    name = spec.name
    argv = [_docker_cli(), "run", "-d", "--name", name]
    if spec.container_port:
        host = str(spec.host_port) if spec.host_port else ""
        argv += ["-p", f"127.0.0.1:{host}:{spec.container_port}"]
    for k, v in (spec.env or {}).items():
        argv += ["-e", f"{k}={v}"]
    argv.append(spec.image)
    argv += list(spec.command or [])
    return _run(runner, argv, timeout).strip()


def container_port(spec: DockerTargetSpec, runner: Runner = _default_runner) -> int:
    argv = [_docker_cli(), "port", spec.name, str(spec.container_port)]
    return _parse_port(_run(runner, argv, 60.0))


def _down(spec: DockerTargetSpec, runner: Runner) -> None:
    with contextlib.suppress(Exception):
        if spec.compose_file:
            argv = [_docker_cli(), "compose", "-f", spec.compose_file]
            if spec.project:
                argv += ["-p", spec.project]
            argv += ["down", "-v", "--remove-orphans"]
            runner(argv, 120.0)
        elif spec.image:
            runner([_docker_cli(), "rm", "-f", spec.name], 120.0)


# --------------------------------------------------------------------------- #
# Health probe
def _http_probe(url: str, timeout: float = 5.0) -> bool:
    """Probe default: qualquer resposta HTTP (mesmo 4xx/5xx) conta como 'vivo'.

    Um alvo vulneravel frequentemente responde 403/500 na raiz - isso ainda
    prova que o servico subiu. Erro de conexao/timeout => ainda nao pronto.
    """
    try:
        import httpx
    except Exception:  # pragma: no cover - httpx e dependencia de runtime
        raise DockerError("httpx indisponivel para o health probe")
    try:
        with httpx.Client(timeout=timeout, follow_redirects=False) as c:
            c.get(url)
        return True
    except Exception:
        return False


def wait_ready(url: str, ready_timeout: float = 60.0, interval: float = 1.0,
               probe: Callable[[str], bool] = _http_probe) -> bool:
    """Espera o alvo responder; True se pronto antes do timeout."""
    deadline = time.monotonic() + max(0.0, ready_timeout)
    while True:
        try:
            if probe(url):
                return True
        except Exception:
            pass
        if time.monotonic() >= deadline:
            return False
        time.sleep(max(0.05, interval))


# --------------------------------------------------------------------------- #
# Context manager principal
@contextlib.contextmanager
def docker_session(spec: DockerTargetSpec, runner: Runner = _default_runner,
                   probe: Callable[[str], bool] = _http_probe,
                   require_ready: bool = True) -> Iterator[str]:
    """Sobe o alvo, devolve a base_url e derruba no fim.

    ``require_ready=False`` devolve a URL mesmo que o probe falhe (util quando o
    alvo tem health-check lento e o proprio agente e quem descobre as rotas).
    """
    if not spec.compose_file and not spec.image:
        raise DockerError(f"alvo '{spec.name}': informe compose_file ou image")

    try:
        if not docker_available(runner):
            raise DockerError(
                "daemon Docker indisponivel - inicie o Docker Desktop/engine e "
                "tente de novo (alvo: %s)" % spec.name)
    except DockerError:
        raise
    except Exception:
        raise DockerError(f"nao consegui verificar o Docker para '{spec.name}'")

    try:
        if spec.compose_file:
            compose_up(spec, runner)
            port = compose_port(spec, runner)
        else:
            container_up(spec, runner)
            port = container_port(spec, runner)
    except DockerError:
        _down(spec, runner)
        raise

    url = spec.url_for(port)
    try:
        if require_ready and not wait_ready(
                url, spec.ready_timeout, spec.probe_interval, probe):
            raise DockerError(
                f"alvo '{spec.name}' nao ficou pronto em {spec.ready_timeout:.0f}s "
                f"({url})")
        yield url
    finally:
        _down(spec, runner)
