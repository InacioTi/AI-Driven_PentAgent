"""
Fase 23-B - pentagent.reporting.hitl_bridge (aprovacao HITL via viewer web).

Testa o bridge ISOLADO do Orchestrator/viewer HTTP (que tem seus proprios
testes de integracao): ``FileApprover.decide`` bloqueia ate uma decisao
aparecer em disco, ignora decisoes de OUTRO portao (corrida), e falha
fechado (nega) em timeout - nunca aprova por omissao.
"""
from __future__ import annotations

import threading
import time


from pentagent.reporting import hitl_bridge as hb


def test_decide_bloqueia_ate_decisao_aparecer(tmp_path):
    app = hb.FileApprover(tmp_path, poll_s=0.02)
    result = {}

    def run():
        result["approved"] = app.decide("fase", "recon", "iniciar recon")

    th = threading.Thread(target=run)
    th.start()
    time.sleep(0.15)
    pending = hb.read_pending(tmp_path)
    assert pending is not None
    assert pending["kind"] == "fase" and pending["key"] == "recon"
    assert pending["what"] == "iniciar recon"

    hb.write_decision(tmp_path, "fase", "recon", True)
    th.join(timeout=5)
    assert result["approved"] is True
    # limpeza: nem pending nem decision sobrevivem a decisao consumida
    assert hb.read_pending(tmp_path) is None
    assert not (tmp_path / hb.DECISION_FILENAME).exists()


def test_decide_nega_quando_decisao_e_false(tmp_path):
    app = hb.FileApprover(tmp_path, poll_s=0.02)
    result = {}

    def run():
        result["approved"] = app.decide("item", "WSTG-INFO-00", "executar item")

    th = threading.Thread(target=run)
    th.start()
    time.sleep(0.1)
    hb.write_decision(tmp_path, "item", "WSTG-INFO-00", False)
    th.join(timeout=5)
    assert result["approved"] is False


def test_decide_ignora_decisao_de_outro_portao(tmp_path):
    """Decisao gravada para um kind/key DIFERENTE nunca destrava o portao
    atual - evita aplicar uma aprovacao atrasada ao portao errado."""
    app = hb.FileApprover(tmp_path, poll_s=0.02)
    result = {}

    def run():
        result["approved"] = app.decide("fase", "test", "iniciar fase test")

    th = threading.Thread(target=run)
    th.start()
    time.sleep(0.1)
    hb.write_decision(tmp_path, "fase", "recon", True)  # portao errado
    time.sleep(0.15)
    assert "approved" not in result  # ainda bloqueado
    hb.write_decision(tmp_path, "fase", "test", True)  # portao certo
    th.join(timeout=5)
    assert result["approved"] is True


def test_decide_timeout_falha_fechado(tmp_path):
    app = hb.FileApprover(tmp_path, poll_s=0.02, timeout_s=0.15)
    t0 = time.time()
    approved = app.decide("fase", "recon", "iniciar recon")
    elapsed = time.time() - t0
    assert approved is False
    assert elapsed < 2.0  # nao ficou esperando indefinidamente
    assert hb.read_pending(tmp_path) is None  # limpo mesmo apos timeout


def test_read_pending_sem_arquivo_e_none(tmp_path):
    assert hb.read_pending(tmp_path) is None


def test_read_pending_json_corrompido_e_none(tmp_path):
    (tmp_path / hb.PENDING_FILENAME).write_text("{nao e json", encoding="utf-8")
    assert hb.read_pending(tmp_path) is None


def test_write_decision_e_atomica_via_rename(tmp_path):
    hb.write_decision(tmp_path, "fase", "recon", True)
    assert (tmp_path / hb.DECISION_FILENAME).exists()
    assert not (tmp_path / f".{hb.DECISION_FILENAME}.tmp").exists()


def test_multiplos_approvers_sequenciais_mesmo_run_dir(tmp_path):
    """Simula duas fases HITL sucessivas no MESMO run_dir (como o
    Orchestrator realmente usa - um `FileApprover` por run, chamado varias
    vezes ao longo do loop)."""
    app = hb.FileApprover(tmp_path, poll_s=0.02)

    def approve_after(kind, key, delay):
        time.sleep(delay)
        hb.write_decision(tmp_path, kind, key, True)

    th1 = threading.Thread(target=approve_after, args=("fase", "recon", 0.05))
    th1.start()
    assert app.decide("fase", "recon", "iniciar recon") is True
    th1.join()

    th2 = threading.Thread(target=approve_after, args=("fase", "enumerate", 0.05))
    th2.start()
    assert app.decide("fase", "enumerate", "iniciar enumerate") is True
    th2.join()
