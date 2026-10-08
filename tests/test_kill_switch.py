"""
Testes de regressao (Fase 14 / P1.2): o kill switch deve MATAR um subprocess
de shell em voo, nao apenas ser visto entre passos.

Antes: ``run_shell`` chamava ``subprocess.run(..., timeout=...)``; a flag
``kill.flag`` so era checada pelo orquestrador ENTRE passos, deixando um nmap
de 90s terminar sozinho. Agora ``run_shell`` faz polling da flag enquanto o
processo roda e derruba a arvore do processo.
"""
from __future__ import annotations

import sys
import threading
import time

from pentagent.tools.base import KILL_EXIT_CODE, run_shell

# Comando deterministico e multiplataforma que dorme 30s (bem mais que o teste).
SLEEP_CMD = f'"{sys.executable}" -c "import time; time.sleep(30)"'


def _kill_after(run_dir, delay: float) -> threading.Thread:
    def _go() -> None:
        time.sleep(delay)
        (run_dir / "kill.flag").write_text("kill switch acionado\n", encoding="utf-8")

    t = threading.Thread(target=_go, daemon=True)
    t.start()
    return t


def test_kill_switch_terminates_inflight_subprocess(tmp_path):
    t = _kill_after(tmp_path, 0.6)
    t0 = time.time()
    res = run_shell(SLEEP_CMD, run_dir=tmp_path, timeout=30)
    elapsed = time.time() - t0
    t.join(timeout=5)

    assert res.killed is True, res
    assert res.exit_code == KILL_EXIT_CODE
    # terminou muito antes dos 30s do comando e do timeout de 30s
    assert elapsed < 15, f"kill switch demorou {elapsed:.1f}s"
    assert "[kill]" in res.output


def test_kill_switch_flag_before_start_aborts(tmp_path):
    (tmp_path / "kill.flag").write_text("pre-acionado\n", encoding="utf-8")
    res = run_shell(SLEEP_CMD, run_dir=tmp_path, timeout=30)
    assert res.killed is True
    assert res.exit_code == KILL_EXIT_CODE


def test_timeout_still_reported_when_no_kill(tmp_path):
    # timeout curto, sem kill.flag -> deve reportar timeout (124), nao killed.
    res = run_shell(SLEEP_CMD, run_dir=tmp_path, timeout=1)
    assert res.timed_out is True
    assert res.killed is False
    assert res.exit_code == 124


def test_normal_command_unaffected(tmp_path):
    res = run_shell(f'"{sys.executable}" -c "print(123)"', run_dir=tmp_path, timeout=30)
    assert res.killed is False
    assert res.timed_out is False
    assert res.exit_code == 0
    assert "123" in res.output
