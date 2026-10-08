"""
eval/suites.py - Definicao das suites e dos alvos de avaliacao.

Cada suite reune alvos **fixos** (reprodutiveis) com os achados *esperados*.
A suite ``web`` usa o lab vulneravel embutido (``lab/app.py``) servido em
loopback, com quatro achados conhecidos (robots, backup, /admin, /debug).

Os alvos sao iniciados/encerrados por um context manager, de modo que a suite
roda sem infraestrutura externa - mantendo a avaliacao barata e sem
contaminacao de benchmarks publicos.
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
    """Um alvo fixo de avaliacao com os achados esperados (heuristica)."""
    name: str
    kind: str
    # palavras-chave que um run correto deve encontrar em titulo/evidencia/alvo
    expected: Tuple[str, ...] = ()
    description: str = ""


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
# Playbook mock deterministico (reusa o da demo, parametrizado pelo alvo)
def lab_playbook(base_url: str) -> List[dict]:
    """Playbook mock para o lab, com a URL do alvo substituida.

    Reutiliza ``DEMO_PLAYBOOK`` (fonte unica) para garantir que a suite de
    avaliacao exercite exatamente o mesmo fluxo da demonstracao E2E.
    """
    from pentagent.cli import DEMO_PLAYBOOK  # import tardio (evita ciclo cli)

    return [{"role": e["role"],
             "response": e["response"].replace("http://127.0.0.1:8008", base_url)}
            for e in DEMO_PLAYBOOK]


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


def get_suite(name: str) -> Suite:
    if name not in _SUITES:
        raise KeyError(f"suite desconhecida: {name} (disponiveis: "
                       f"{', '.join(sorted(_SUITES))})")
    return _SUITES[name]


def list_suites() -> List[Suite]:
    return [_SUITES[k] for k in sorted(_SUITES)]
