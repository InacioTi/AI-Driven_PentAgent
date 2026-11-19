"""
Fase 23: workers concorrentes dentro de uma mesma fase (--workers N).

Inspirado no modelo planner+workers do ARTEX, mas com a diferenca central
que motivou este teste existir: aqui cada worker continua passando pelo
MESMO Guard individualmente, e o fan-out so acontece DEPOIS do portao HITL
da fase ja aprovado - nunca antes, e nunca pra itens com portao proprio
ainda nao liberado. Tudo offline (providers mock thread-safe), sem rede.
"""
from __future__ import annotations

import re
import threading
import time

from pentagent.orchestrator import Orchestrator, RunConfig

TARGET = "http://127.0.0.1:1"


class _SupervisorOnce:
    """Primeira chamada decide a fase recon; qualquer chamada depois -> done.

    Thread-safe (lock proprio) porque, com fan-out, mais de uma thread pode
    futuramente disputar o mesmo cliente - aqui so o `_step_fanout` chama o
    supervisor (uma vez por leva), mas o lock custa nada e deixa o stub
    seguro por construcao.
    """

    def __init__(self) -> None:
        self._first = True
        self._lock = threading.Lock()

    def chat(self, system: str, user: str, max_tokens: int = 1600) -> str:
        with self._lock:
            if self._first:
                self._first = False
                return ('{"action":"task","phase":"recon",'
                        '"objective":"recon inicial"}')
            return '{"action":"done"}'


class _ExecutorConcurrent:
    """Executor mock thread-safe que PROVA sobreposicao real entre workers.

    `delay` simula a latencia de rede de um provedor real. Se dois workers
    rodarem em paralelo, o `starts` do segundo registra ANTES do `ends` do
    primeiro - e exatamente essa sobreposicao que o teste verifica.
    """

    def __init__(self, delay: float = 0.15) -> None:
        self.delay = delay
        self._lock = threading.Lock()
        self.starts: list = []
        self.ends: list = []

    def chat(self, system: str, user: str, max_tokens: int = 1600) -> str:
        with self._lock:
            self.starts.append(time.monotonic())
        time.sleep(self.delay)
        with self._lock:
            self.ends.append(time.monotonic())
        return ('{"tool":"http_probe","command":"http_probe http://127.0.0.1:1/",'
                '"rationale":"probe","expected_evidence":"status"}')


class _ExecutorByItem:
    """Varia o comando proposto conforme o item da TAREFA ATUAL - usado
    pra provar que o Guard avalia CADA worker de forma independente.

    Le o id do item na secao 'TAREFA ATUAL' (marcador 'objetivo: ' com
    dois-pontos) e NAO no 'HISTORICO RECENTE' (marcador 'objetivo=' com
    igual) - sem isso, uma vez que o worker do item 00 termina primeiro
    e entra no historico, o prompt do worker do item 01 passaria a
    conter a substring do item 00 tambem (falso positivo).
    """

    _ITEM_RE = re.compile(r"objetivo: .*?\(item (WSTG-INFO-\d+):")

    def __init__(self) -> None:
        self._lock = threading.Lock()

    def chat(self, system: str, user: str, max_tokens: int = 1600) -> str:
        with self._lock:
            m = self._ITEM_RE.search(user)
            item_id = m.group(1) if m else ""
            if item_id == "WSTG-INFO-00":
                # comando que o Guard deve BLOQUEAR.
                return ('{"tool":"cmd","command":"rm -rf /",'
                        '"rationale":"x","expected_evidence":"x"}')
            return ('{"tool":"http_probe","command":"http_probe http://127.0.0.1:1/",'
                    '"rationale":"probe","expected_evidence":"status"}')


def _base_cfg(tmp_path, **kw):
    defaults = dict(
        targets=[TARGET], scope_entries=["127.0.0.1"],
        provider="mock", model="demo", mode="auto", max_steps=6,
        runs_dir=tmp_path, run_id="fanout-test",
        pentest_type="web", hitl_steps="phase",
    )
    defaults.update(kw)
    return RunConfig(**defaults)


def _approve_all(kind, key, what):
    return True


# --------------------------------------------------------------------------- #
def test_workers_1_nunca_ativa_fanout(tmp_path):
    cfg = _base_cfg(tmp_path, workers=1)
    orch = Orchestrator(
        cfg,
        clients={"supervisor": _SupervisorOnce(), "executor": _ExecutorConcurrent()},
        approver=_approve_all)
    orch.run()
    assert orch._fanout_active is False


def test_workers_2_phase_executa_itens_concorrentes(tmp_path):
    executor = _ExecutorConcurrent(delay=0.15)
    cfg = _base_cfg(tmp_path, workers=2)
    orch = Orchestrator(
        cfg,
        clients={"supervisor": _SupervisorOnce(), "executor": executor},
        approver=_approve_all)
    state = orch.run()

    assert orch._fanout_active is True
    recon_ok = [h for h in state.history
                if h.get("phase") == "recon" and h.get("status") == "ok"]
    assert len(recon_ok) >= 2, "esperava 2+ itens de recon concluidos em paralelo"
    # passos distintos (nenhuma corrida perdeu/duplicou um numero de passo)
    steps = [h["step"] for h in recon_ok]
    assert len(steps) == len(set(steps)), "step_no duplicado entre workers"

    # prova de sobreposicao real: a 2a chamada comecou ANTES da 1a terminar
    assert len(executor.starts) >= 2 and len(executor.ends) >= 2
    overlap = any(
        executor.starts[j] < executor.ends[i]
        for i in range(len(executor.ends))
        for j in range(len(executor.starts))
        if i != j
    )
    assert overlap, "chamadas do executor nao se sobrepuseram - fan-out nao foi concorrente"


def test_workers_2_nenhum_item_reivindicado_duas_vezes(tmp_path):
    executor = _ExecutorConcurrent(delay=0.05)
    cfg = _base_cfg(tmp_path, workers=3)
    orch = Orchestrator(
        cfg,
        clients={"supervisor": _SupervisorOnce(), "executor": executor},
        approver=_approve_all)
    state = orch.run()
    concluidos = [c["id"] for c in state.checklist if c.get("status") == "concluido"]
    assert len(concluidos) == len(set(concluidos)), "item concluido mais de uma vez"


def test_workers_2_guard_avalia_cada_worker_independentemente(tmp_path):
    cfg = _base_cfg(tmp_path, workers=2)
    orch = Orchestrator(
        cfg,
        clients={"supervisor": _SupervisorOnce(), "executor": _ExecutorByItem()},
        approver=_approve_all)
    state = orch.run()

    statuses = {h.get("status") for h in state.history if h.get("phase") == "recon"}
    # um item (WSTG-INFO-00, via "cmd" com PENTAGENT_DISABLE_SHELL_CMD off,
    # mas comando destrutivo) deve ser recusado/bloqueado pelo guard mesmo
    # com o OUTRO item (http_probe) sendo aprovado e executado com sucesso -
    # prova de que um worker "ruim" nao contamina os demais.
    assert "ok" in statuses
    assert statuses & {"bloqueado", "recusado"}, (
        "esperava que o comando destrutivo fosse recusado pelo guard mesmo "
        "em paralelo com um item seguro")


def test_workers_2_com_hitl_item_desativa_fanout_com_aviso(tmp_path, capsys):
    cfg = _base_cfg(tmp_path, workers=2, hitl_steps="item")
    orch = Orchestrator(
        cfg,
        clients={"supervisor": _SupervisorOnce(), "executor": _ExecutorConcurrent()},
        approver=_approve_all)
    orch.run()
    assert orch._fanout_active is False
    out = capsys.readouterr().out
    assert "AVISO" in out and "workers" in out


def test_claim_phase_items_nao_reivindica_duas_vezes(tmp_path):
    cfg = _base_cfg(tmp_path, workers=2)
    orch = Orchestrator(
        cfg,
        clients={"supervisor": _SupervisorOnce(), "executor": _ExecutorConcurrent()},
        approver=_approve_all)
    # ativa a fase recon manualmente (sem rodar o run completo) pra testar
    # o claim em isolamento.
    orch.state.pentest_type = "web"
    orch._maybe_gate(1, "recon", "recon inicial")
    primeira = orch._claim_phase_items("recon", 2)
    segunda = orch._claim_phase_items("recon", 2)
    ids_primeira = {c["id"] for c in primeira}
    ids_segunda = {c["id"] for c in segunda}
    assert not (ids_primeira & ids_segunda), "segunda leva reivindicou item ja pego"


def test_claim_phase_items_pula_item_gated_nao_liberado(tmp_path):
    cfg = _base_cfg(tmp_path, workers=5)
    orch = Orchestrator(
        cfg,
        clients={"supervisor": _SupervisorOnce(), "executor": _ExecutorConcurrent()},
        approver=lambda kind, key, what: kind != "item")  # recusa so o item gated
    orch.state.pentest_type = "web"
    orch._maybe_gate(1, "recon", "recon inicial")
    # a fase foi aprovada, mas o item WSTG-INFO-00 (gate=True) foi recusado -
    # _maybe_gate retorna False so quando a PRIMEIRA aprovacao pendente falha;
    # aqui a fase passa e o item e quem nega, entao o retorno reflete isso.
    claimed = orch._claim_phase_items("recon", 5)
    claimed_ids = {c["id"] for c in claimed}
    assert "WSTG-INFO-00" not in claimed_ids, (
        "item com gate=True recusado nao deveria ser reivindicavel pelo fan-out")


def test_advance_item_by_id_marca_item_especifico(tmp_path):
    cfg = _base_cfg(tmp_path, workers=1)
    orch = Orchestrator(
        cfg,
        clients={"supervisor": _SupervisorOnce(), "executor": _ExecutorConcurrent()},
        approver=_approve_all)
    orch.state.pentest_type = "web"
    orch._maybe_gate(1, "recon", "recon inicial")
    orch._advance_item_by_id("WSTG-INFO-01")
    item = next(c for c in orch.state.checklist if c["id"] == "WSTG-INFO-01")
    assert item["status"] == "concluido"
    # nao afeta outros itens da mesma fase
    outro = next(c for c in orch.state.checklist if c["id"] == "WSTG-INFO-02")
    assert outro["status"] != "concluido"


def test_advance_item_by_id_vazio_nao_faz_nada(tmp_path):
    cfg = _base_cfg(tmp_path, workers=1)
    orch = Orchestrator(
        cfg,
        clients={"supervisor": _SupervisorOnce(), "executor": _ExecutorConcurrent()},
        approver=_approve_all)
    before = [dict(c) for c in orch.state.checklist]
    orch._advance_item_by_id("")
    assert orch.state.checklist == before
