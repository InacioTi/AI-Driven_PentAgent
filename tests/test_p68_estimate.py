"""
Fase 68 (parte 1) - estimativa de custo/tempo historica, ANTES de um run.

Nunca inventa numero: agrega so o que ja existe em eval/results/*.json (o
harness de benchmark, Fase 15/P4). Sem historico -> runs=0 e aviso
explicito, nunca um chute.
"""
from __future__ import annotations

import json
from pathlib import Path

from pentagent.estimate import format_estimate, historical_stats


def _write_eval_result(path: Path, rows):
    path.write_text(json.dumps({
        "suite": "cybench", "specs": [], "generated_at": "2026-01-01",
        "results": rows, "aggregates": [],
    }), encoding="utf-8")


def test_sem_historico_devolve_runs_zero_e_nao_inventa_numero(tmp_path):
    stats = historical_stats("openrouter", "modelo-nunca-visto",
                             results_dir=tmp_path)
    assert stats["runs"] == 0
    assert stats["avg_cost_usd"] is None
    assert stats["avg_duration_s"] is None
    assert "sem historico" in stats["source"]


def test_agrega_media_de_varias_execucoes(tmp_path):
    _write_eval_result(tmp_path / "r1.json", [
        {"provider": "openrouter", "model": "m1", "cost_usd": 0.10,
         "duration_s": 100.0, "suite": "cybench", "target": "alvo-web-1"},
        {"provider": "openrouter", "model": "m1", "cost_usd": 0.20,
         "duration_s": 200.0, "suite": "cybench", "target": "alvo-web-2"},
    ])
    stats = historical_stats("openrouter", "m1", results_dir=tmp_path)
    assert stats["runs"] == 2
    assert stats["avg_cost_usd"] == 0.15
    assert stats["avg_duration_s"] == 150.0


def test_filtra_por_provider_e_model_exatos(tmp_path):
    _write_eval_result(tmp_path / "r1.json", [
        {"provider": "openrouter", "model": "m1", "cost_usd": 1.0,
         "duration_s": 10.0},
        {"provider": "openrouter", "model": "m2", "cost_usd": 999.0,
         "duration_s": 999.0},
        {"provider": "ollama", "model": "m1", "cost_usd": 999.0,
         "duration_s": 999.0},
    ])
    stats = historical_stats("openrouter", "m1", results_dir=tmp_path)
    assert stats["runs"] == 1
    assert stats["avg_cost_usd"] == 1.0


def test_narrowing_por_pentest_type_quando_casa_algum_resultado(tmp_path):
    _write_eval_result(tmp_path / "r1.json", [
        {"provider": "p", "model": "m", "cost_usd": 1.0, "duration_s": 10.0,
         "suite": "cybench-web"},
        {"provider": "p", "model": "m", "cost_usd": 5.0, "duration_s": 50.0,
         "suite": "cybench-api"},
    ])
    stats = historical_stats("p", "m", pentest_type="web", results_dir=tmp_path)
    assert stats["runs"] == 1
    assert stats["avg_cost_usd"] == 1.0


def test_narrowing_por_pentest_type_sem_nenhum_match_usa_tudo(tmp_path):
    """Melhor um sinal aproximado (todo historico do provider/model) do que
    nenhum - so restringe quando RESTRINGIR deixa algo pra mostrar."""
    _write_eval_result(tmp_path / "r1.json", [
        {"provider": "p", "model": "m", "cost_usd": 2.0, "duration_s": 20.0,
         "suite": "cybench-geral"},
    ])
    stats = historical_stats("p", "m", pentest_type="mobile", results_dir=tmp_path)
    assert stats["runs"] == 1
    assert stats["avg_cost_usd"] == 2.0


def test_arquivo_corrompido_e_ignorado_sem_quebrar(tmp_path):
    (tmp_path / "ruim.json").write_text("{nao e json valido", encoding="utf-8")
    _write_eval_result(tmp_path / "bom.json", [
        {"provider": "p", "model": "m", "cost_usd": 3.0, "duration_s": 30.0},
    ])
    stats = historical_stats("p", "m", results_dir=tmp_path)
    assert stats["runs"] == 1


def test_format_estimate_sem_historico():
    msg = format_estimate({"runs": 0, "provider": "p", "model": "m"})
    assert "sem historico" in msg
    assert "p/m" in msg


def test_format_estimate_com_historico():
    msg = format_estimate({
        "runs": 3, "provider": "p", "model": "m",
        "avg_cost_usd": 0.5, "avg_duration_s": 120.0,
    }, max_steps=20)
    assert "0.5000" in msg or "$0.5000" in msg
    assert "120" in msg
    assert "3 execucao" in msg
    assert "max_steps=20" in msg


# --------------------------------------------------------------------------- #
# Integracao com cmd_run via _confirm_estimate_or_abort: a estimativa e so
# uma LINHA informativa, nunca bloqueia/trava um run nao-interativo (sem
# TTY, como sob pytest) mesmo sem --yes - o prompt de confirmacao so
# aparece com stdin.isatty() == True, pra nunca esperar por uma entrada
# que nunca vem num run automatizado/scriptado.
class _FakeArgs:
    def __init__(self, *, yes=False, provider="ollama", model="llama3.2",
                max_steps=10):
        self.yes = yes
        self.provider = provider
        self.model = model
        self.max_steps = max_steps


def test_confirm_estimate_sem_tty_e_sem_yes_prossegue(monkeypatch):
    from pentagent.cli import _confirm_estimate_or_abort

    monkeypatch.setattr("sys.stdin.isatty", lambda: False, raising=False)
    assert _confirm_estimate_or_abort(_FakeArgs(yes=False), "") is True


def test_confirm_estimate_com_yes_nunca_pergunta(monkeypatch):
    from pentagent.cli import _confirm_estimate_or_abort

    def _boom():
        raise AssertionError("nao deveria perguntar quando --yes")
    monkeypatch.setattr("builtins.input", lambda *a: _boom())
    assert _confirm_estimate_or_abort(_FakeArgs(yes=True), "") is True


def test_confirm_estimate_tty_resposta_negativa_aborta(monkeypatch):
    from pentagent.cli import _confirm_estimate_or_abort

    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    monkeypatch.setattr("builtins.input", lambda *a: "n")
    assert _confirm_estimate_or_abort(_FakeArgs(yes=False), "") is False


def test_confirm_estimate_tty_resposta_vazia_prossegue(monkeypatch):
    """Resposta vazia (so Enter) e o padrao positivo (prompt mostra [S/n])."""
    from pentagent.cli import _confirm_estimate_or_abort

    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    monkeypatch.setattr("builtins.input", lambda *a: "")
    assert _confirm_estimate_or_abort(_FakeArgs(yes=False), "") is True
