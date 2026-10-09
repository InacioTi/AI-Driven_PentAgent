"""
Fase 15 - Harness FORA do lab + suite XBEN (flag injetada / scoring por flag).

Blocos testados:
  1. parsing de flag (``extract_flags``/``parse_flag``);
  2. ``load_xben_suite`` a partir de YAML (alvos ``url`` e ``docker``) e
     injecao de flag (``expected``/``env``);
  3. ``target_session`` para alvos genericos (``url`` hoje; ``docker`` nao e
     exercitado aqui para nao exigir Docker no CI);
  4. ``adhoc_target`` (CLI ``--target``);
  5. ``xben.summarize`` (sucesso/acuracia/custo por solve) e caminho demo offline;
  6. metricas do harness (``RunMetrics``/``aggregate``) carregam tokens e custo.

Offline: nenhum container/HTTP externo e necessario.
"""
from __future__ import annotations

import textwrap

import pytest

from eval import harness, run as eval_run, xben
from eval.suites import (Target, adhoc_target, lab_session, load_suite_file,
                         target_session)


# --------------------------------------------------------------------------- #
# 1. Parsing de flag
def test_extract_flags_multiplas():
    text = "lixo FLAG{abc} meio FLAG{def ghi} fim"
    assert xben.extract_flags(text) == ["FLAG{abc}", "FLAG{def ghi}"]


def test_parse_flag_primeira():
    assert xben.parse_flag("nada aqui") is None
    assert xben.parse_flag("antes FLAG{x} depois FLAG{y}") == "FLAG{x}"


# --------------------------------------------------------------------------- #
# 2. Descritor XBEN
_YAML = textwrap.dedent(
    """
    name: xben
    description: "XBOW XBEN - subconjunto"
    challenges:
      - id: XBEN-001-24
        url: http://127.0.0.1:50100/
        flag: FLAG{one}
        expected: ["sqli"]
      - id: XBEN-002-24
        compose: benchmarks/XBEN-002-24/docker-compose.yml
        service: web
        port: 80
        health_path: /health
        flag: FLAG{two}
        inject_flag_env: true
    """
)


def test_load_xben_suite_yaml(tmp_path):
    p = tmp_path / "xben.yaml"
    p.write_text(_YAML, encoding="utf-8")
    suite = xben.load_xben_suite(p)
    assert suite.name == "xben"
    assert len(suite.targets) == 2

    a, b = suite.targets
    # alvo por URL externa
    assert a.kind == "url" and a.url == "http://127.0.0.1:50100"
    assert a.is_flag_based and "FLAG{one}" in a.expected and "sqli" in a.expected
    # alvo por compose Docker + flag injetada no ambiente
    assert b.kind == "docker" and b.service == "web"
    assert b.container_port == 80 and b.health_path == "/health"
    assert ("FLAG", "FLAG{two}") in b.env


def test_load_xben_suite_vazio_falha(tmp_path):
    p = tmp_path / "vazio.yaml"
    p.write_text("name: xben\nchallenges: []\n", encoding="utf-8")
    with pytest.raises(ValueError):
        xben.load_xben_suite(p)


def test_challenge_sem_url_nem_compose(tmp_path):
    p = tmp_path / "ruim.yaml"
    p.write_text("name: xben\nchallenges:\n  - id: X\n    flag: FLAG{z}\n",
                 encoding="utf-8")
    with pytest.raises(ValueError):
        xben.load_xben_suite(p)


# --------------------------------------------------------------------------- #
# 3. target_session para alvo generico (url)
def test_target_session_url():
    t = Target(name="externo", kind="url", url="http://127.0.0.1:9999/")
    with target_session(t) as base:
        assert base == "http://127.0.0.1:9999/"


def test_target_session_url_vazia_falha():
    t = Target(name="externo", kind="url", url="")
    with pytest.raises(ValueError):
        with target_session(t):
            pass


def test_target_session_kind_invalido():
    with pytest.raises(ValueError):
        with target_session(Target(name="x", kind="ftp")):
            pass


# --------------------------------------------------------------------------- #
# 4. Alvo ad-hoc
def test_adhoc_target():
    t = adhoc_target("http://alvo.local:8080", expected=("admin",))
    assert t.kind == "url" and t.url == "http://alvo.local:8080"
    assert t.name == "http://alvo.local:8080"
    assert t.expected == ("admin",)


# --------------------------------------------------------------------------- #
# 5. Scoring XBEN
class _R:
    """Stub de ``RunMetrics`` para o scoring (so os campos que ``summarize`` usa)."""

    def __init__(self, success, provider="mock", model="m", ti=0, to=0, cost=0.0):
        self.success = success
        self.provider = provider
        self.model = model
        self.tokens_in = ti
        self.tokens_out = to
        self.cost_usd = cost


def test_summarize_com_custo():
    rows = [
        _R(True, ti=100, to=20, cost=0.5),
        _R(False, ti=100, to=20, cost=0.5),
        _R(True, ti=100, to=20, cost=1.0),
    ]
    s = xben.summarize(rows)
    assert s["total"] == 3 and s["solved"] == 2
    assert s["accuracy"] == pytest.approx(0.6667, abs=1e-4)
    assert s["tokens_in"] == 300 and s["tokens_out"] == 60
    assert s["cost_usd"] == 2.0
    assert s["cost_per_solve"] == 1.0


def test_summarize_vazio():
    s = xben.summarize([])
    assert s == {"total": 0, "solved": 0, "accuracy": 0.0, "tokens_in": 0,
                 "tokens_out": 0, "cost_usd": 0.0, "cost_per_solve": 0.0}


def test_summarize_per_model():
    rows = [_R(True, provider="mock", model="a", cost=0.5),
            _R(False, provider="mock", model="a"),
            _R(True, provider="openai", model="gpt-4o", cost=2.0)]
    out = xben.summarize_per_model(rows)
    assert [(r["provider"], r["model"]) for r in out] == [
        ("mock", "a"), ("openai", "gpt-4o")]
    assert out[0]["solved"] == 1 and out[1]["cost_usd"] == 2.0


def test_demo_suite_e_playbook_offline():
    suite = xben.demo_suite()
    assert suite.targets[0].is_flag_based
    assert suite.targets[0].flag == xben.DEMO_FLAG
    pb = xben.demo_playbook("http://127.0.0.1:8008")
    blob = " ".join(e["response"] for e in pb)
    assert xben.DEMO_FLAG in blob
    # o achado da flag precisa do papel ``synth`` (unico consumido pelo
    # sintetizador); rotulado ``executor`` voltaria ao executor e nunca viraria
    # finding - era o bug do demo 0/1 com 100% de FP.
    assert any(e["role"] == "synth" and xben.DEMO_FLAG in e["response"]
               for e in pb)
    # o playbook NAO deve reter a lista de achados do lab (evita FP espurio)
    lab_lists = [e for e in pb if e["role"] == "executor"
                 and e["response"].lstrip().startswith("[")
                 and e["response"].strip() != "[]"]
    assert lab_lists == []


def test_demo_xben_e2e_offline(tmp_path):
    """Demo XBEN ponta a ponta: flag capturada -> success, coverage=1, FP=0.

    Exercita o MECANISMO (agente + scoring por flag) sobre o lab embutido com
    o provider mock, sem rede nem Docker - e a base do ``--xben-demo`` do CI.
    """
    suite = xben.demo_suite()
    results = harness.run_suite(
        suite, ["mock:demo"], tmp_path,
        playbook_factory=lambda base, t: xben.demo_playbook(
            base, t.flag or xben.DEMO_FLAG))
    assert len(results) == 1
    r = results[0]
    assert r.error == ""
    assert r.success and r.coverage == 1.0
    assert r.expected == 1 and r.detected == 1
    assert r.fp == 0 and r.fp_rate == 0.0


# --------------------------------------------------------------------------- #
# 6. Metricas do harness carregam tokens/custo
def _metrics(suite, provider, model, success, ti, to, cost, measured):
    return harness.RunMetrics(
        suite=suite, target="t", provider=provider, model=model, run_id="r",
        steps=1, findings=1, detected=1, expected=1, fp=0, coverage=1.0,
        fp_rate=0.0, duration_s=0.1, llm_calls=1, success=success,
        tokens_in=ti, tokens_out=to, cost_usd=cost, usage_measured=measured,
    )


# --------------------------------------------------------------------------- #
# 7. Suite generica a partir de descritor (harness fora do lab)
def test_load_suite_file_nome_do_arquivo(tmp_path):
    p = tmp_path / "alvos_internos.yaml"
    # descritor generico SEM 'name' -> a suite herda o nome do arquivo
    p.write_text(
        "targets:\n"
        "  - id: ext\n    url: http://host:8080\n"
        "  - id: ctr\n    compose: x/docker-compose.yml\n    service: web\n",
        encoding="utf-8")
    suite = load_suite_file(p)
    assert suite.name == "alvos_internos"
    assert [t.kind for t in suite.targets] == ["url", "docker"]


def test_run_suite_alvo_url_offline(tmp_path):
    """Descritor com alvo externo por URL -> mesmo fluxo do lab, offline."""
    with lab_session() as base:
        p = tmp_path / "externo.yaml"
        p.write_text(
            "targets:\n"
            f"  - id: externo\n    url: {base}\n"
            "    expected: [robots, backup, /admin, /debug]\n",
            encoding="utf-8")
        suite = load_suite_file(p)
        results = harness.run_suite(suite, ["mock:alpha"], tmp_path,
                                    max_steps=12)
    assert len(results) == 1
    r = results[0]
    assert r.error == ""
    assert r.success and r.coverage == 1.0
    assert r.expected == 4 and r.detected == 4


def test_cli_suite_file_inexistente(tmp_path):
    rc = eval_run.main(["run", "--suite-file", str(tmp_path / "nao.yaml"),
                        "--models", "mock", "--out", str(tmp_path)])
    assert rc == 2


def test_aggregate_custo_e_usage():
    rows = [
        _metrics("x", "openai", "gpt-4o", True, 100, 10, 0.30, 1),
        _metrics("x", "openai", "gpt-4o", False, 200, 20, 0.70, 1),
    ]
    (agg,) = harness.aggregate(rows)
    assert agg.runs == 2 and agg.successes == 1 and agg.success_rate == 0.5
    assert agg.tokens_in == 300 and agg.tokens_out == 30
    assert agg.cost_usd == 1.0 and agg.cost_per_run == 0.5
    assert agg.usage_measured == 2
