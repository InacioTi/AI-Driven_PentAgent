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


# --------------------------------------------------------------------------- #
# Fase 15 / P1.2: MEDICAO do tempo do kill switch
#
# O operador precisa saber QUANTO tempo o switch leva para derrubar um comando
# em voo (flag -> processo morto). Medimos de duas formas complementares:
#   * `kill_latency_s` (instrumentado em `_supervise`): deteccao da flag ate a
#     arvore do processo estar morta (custo do taskkill/terminate);
#   * wall-clock do teste: do `write_text(kill.flag)` ate `run_shell` retornar.
# O limite superior e KILL_POLL_INTERVAL (espera do polling) + folga do SO.
# --------------------------------------------------------------------------- #
from pentagent.tools.base import KILL_POLL_INTERVAL  # noqa: E402


def test_kill_switch_reporta_latencia_medida(tmp_path):
    t = _kill_after(tmp_path, 0.6)
    res = run_shell(SLEEP_CMD, run_dir=tmp_path, timeout=30)
    t.join(timeout=5)

    assert res.killed is True
    # latencia medida (>0) e dentro do custo esperado do switch
    assert res.kill_latency_s > 0.0
    assert res.kill_latency_s < KILL_POLL_INTERVAL + 5.0, res.kill_latency_s


def test_kill_flag_ate_termino_e_rapido(tmp_path):
    """Wall-clock: do flag escrito ate a funcao retornar fica proximo do poll."""
    flag = tmp_path / "kill.flag"

    def _go():
        time.sleep(0.6)
        flag.write_text("acionado\n", encoding="utf-8")

    th = threading.Thread(target=_go, daemon=True)
    th.start()
    res = run_shell(SLEEP_CMD, run_dir=tmp_path, timeout=30)
    th.join(timeout=5)

    assert res.killed is True
    # o comando dormia 30s; terminar em < KILL_POLL_INTERVAL + folga prova o kill
    assert res.duration_s < KILL_POLL_INTERVAL + 5.0, res.duration_s


def test_sem_kill_latencia_e_zero(tmp_path):
    """Sem kill, `kill_latency_s` fica 0.0 (campo so reporta custo real)."""
    res_timeout = run_shell(SLEEP_CMD, run_dir=tmp_path, timeout=1)
    assert res_timeout.killed is False
    assert res_timeout.kill_latency_s == 0.0

    res_ok = run_shell(f'"{sys.executable}" -c "print(1)"',
                       run_dir=tmp_path, timeout=30)
    assert res_ok.kill_latency_s == 0.0
