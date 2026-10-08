"""
Testes da Fase 14 / P2.1 - log de mudanca de escopo EM TEMPO DE EXECUCAO.

Regra implementada: qualquer edicao do arquivo de escopo enquanto um run esta
ativo gera um evento de auditoria explicito com (1) timestamp, (2) diff
antes/depois campo a campo e (3) atribuicao de autoria (melhor esforco).

Decisoes de guardrail verificadas aqui:

  * a mudanca e lida APENAS do arquivo do operador (a IA nao e autoridade de
    escopo) e aplicada de forma deterministica (Scope/Guard);
  * denylist mantem precedencia apos o reload;
  * arquivo ausente/ilegivel -> escopo anterior MANTIDO (fail-closed);
  * ampliacao com HITL ativo -> exige portao humano (recusa mantem o escopo);
  * o evento passa pelo AuditLog (redacao P1.1 continua valendo);
  * alvos vindos do CLI/--target continuam autorizados (nao sao apagados pelo
    reload do arquivo).
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from pentagent.orchestrator import Orchestrator, RunConfig
from pentagent.safety.scope_watch import (
    DIRECTIONS,
    ScopeWatcher,
    classify,
    current_actor,
)

# --------------------------------------------------------------------------- #
# Helpers
BASE = {
    "pentest_type": "web",
    "engagement": "acme",
    "authorization": "contrato-123",
    "authorized": ["app.local"],
    "out_of_scope": ["admin.app.local"],
}


def _write_json(path: Path, data: dict) -> None:
    path.write_text(json.dumps(data), encoding="utf-8")


@pytest.fixture
def scope_path(tmp_path):
    p = tmp_path / "scope.json"
    _write_json(p, BASE)
    return p


class FakeClient:
    provider = "mock"
    model = "mock"

    def __init__(self, resposta: str = "[]"):
        self.resposta = resposta
        self.calls = []

    def chat(self, system: str, user: str, max_tokens: int = 1600) -> str:
        self.calls.append({"system": system, "user": user})
        return self.resposta


def _orchestrator(tmp_path, scope_path, **kw):
    """Orquestrador minimo (mock) vigiando `scope_path`.

    `scope_entries` mistura um alvo do CLI (127.0.0.1) e um alvo do arquivo
    (app.local): o reload deve preservar o primeiro e seguir o arquivo para o
    segundo.
    """
    run_id = kw.pop("run_id", "run-p21")
    extra = kw.pop("cfg_extra", {})
    cfg = RunConfig(
        targets=["127.0.0.1"],
        scope_entries=["127.0.0.1", "app.local"],
        run_id=run_id,
        runs_dir=tmp_path,
        mode="dry",
        scope_file=str(scope_path),
        **extra,
    )
    orch = Orchestrator(cfg, clients={"supervisor": FakeClient()}, **kw)
    return orch


def _events(orch, event: str) -> list:
    return [e for e in orch.audit.read_all() if e.get("event") == event]


# --------------------------------------------------------------------------- #
# 1) Watcher: deteccao e diff
def test_watcher_sem_mudanca_retorna_none(scope_path):
    w = ScopeWatcher(scope_path)
    assert w.poll() is None
    assert w.poll() is None


def test_watcher_detecta_ampliacao(scope_path):
    w = ScopeWatcher(scope_path)
    antes = w.sha256
    data = dict(BASE, authorized=["app.local", "api.local"])
    _write_json(scope_path, data)
    ch = w.poll()
    assert ch is not None
    assert ch.direction == "widen"
    assert ch.added_authorized == ["api.local"]
    assert ch.removed_authorized == []
    assert ch.sha_before == antes and ch.sha_after != antes
    assert ch.actor and ch.actor_source
    assert ch.detected_ts
    assert "api.local" in ch.summary()
    assert w.poll() is None, "a mudanca ja consumida nao deve repetir"


def test_watcher_detecta_reducao_e_denylist(scope_path):
    w = ScopeWatcher(scope_path)
    _write_json(scope_path, dict(BASE, authorized=[],
                                 out_of_scope=["admin.app.local", "api.local"]))
    ch = w.poll()
    assert ch.direction == "narrow"
    assert ch.removed_authorized == ["app.local"]
    assert ch.added_out_of_scope == ["api.local"]


def test_watcher_detecta_mixed(scope_path):
    w = ScopeWatcher(scope_path)
    _write_json(scope_path, dict(BASE, authorized=["api.local"]))
    ch = w.poll()
    assert ch.direction == "mixed"
    assert ch.added_authorized == ["api.local"]
    assert ch.removed_authorized == ["app.local"]


def test_watcher_detecta_metadados(scope_path):
    w = ScopeWatcher(scope_path)
    _write_json(scope_path, dict(BASE, notes="janela alterada",
                                 engagement="acme-v2"))
    ch = w.poll()
    assert ch.direction == "metadata"
    assert set(ch.metadata_changes) == {"engagement", "notes"}
    assert ch.metadata_changes["engagement"]["before"] == "acme"
    assert ch.metadata_changes["engagement"]["after"] == "acme-v2"
    assert ch.added_authorized == [] and ch.added_out_of_scope == []


def test_watcher_detecta_arquivo_removido(scope_path):
    w = ScopeWatcher(scope_path)
    scope_path.unlink()
    ch = w.poll()
    assert ch is not None and ch.deleted is True
    assert ch.direction == "removed"
    assert ch.removed_authorized == ["app.local"]
    assert w.poll() is None


def test_watcher_detecta_arquivo_invalido(scope_path):
    w = ScopeWatcher(scope_path)
    scope_path.write_text("{ isto nao e json", encoding="utf-8")
    ch = w.poll()
    assert ch is not None
    assert ch.direction == "invalid"
    assert ch.parse_error
    assert ch.after is None


def test_classify_prioriza_removido_e_invalido():
    from pentagent.engagements.scope_file import ScopeFile

    sf = ScopeFile(authorized=["a"], out_of_scope=["b"])
    assert classify(sf, None, deleted=True) == "removed"
    assert classify(sf, None, parse_error="boom") == "invalid"
    assert classify(sf, sf) == "metadata"
    assert classify(None, sf) == "metadata"
    for d in ("widen", "narrow", "mixed", "metadata", "removed", "invalid"):
        assert d in DIRECTIONS


def test_ator_explicito_e_derivacao_do_so(scope_path, monkeypatch):
    w = ScopeWatcher(scope_path, actor="auditor", actor_source="ticket-42")
    assert (w.actor, w.actor_source) == ("auditor", "ticket-42")

    import pentagent.safety.scope_watch as sw

    def _boom():
        raise OSError("sem passwd")

    monkeypatch.setattr(sw.getpass, "getuser", _boom)
    monkeypatch.setenv("USER", "operador-teste")
    assert current_actor() == ("operador-teste", "env:USER")
    monkeypatch.delenv("USER")
    monkeypatch.setenv("USERNAME", "operador-win")
    assert current_actor() == ("operador-win", "env:USERNAME")


def test_as_event_tem_todos_os_campos_de_auditoria(scope_path):
    w = ScopeWatcher(scope_path)
    _write_json(scope_path, dict(BASE, authorized=["app.local", "api.local"]))
    ev = w.poll().as_event()
    for campo in ("scope_file", "direction", "actor", "actor_source",
                  "sha256_before", "sha256_after", "added_authorized",
                  "removed_authorized", "added_out_of_scope",
                  "removed_out_of_scope", "metadata_changes", "diff",
                  "before", "after"):
        assert campo in ev
    assert ev["before"]["authorized"] == ["app.local"]
    assert ev["after"]["authorized"] == ["app.local", "api.local"]


# --------------------------------------------------------------------------- #
# 2) Integracao com o orquestrador (loop do run)
def _fake_step_editando(arquivo: Path, novo_conteudo, passos: list):
    """Cria um `_step` falso que edita o arquivo de escopo e encerra o passo."""

    def _step(self):
        passos.append(self.state.steps_done)
        if isinstance(novo_conteudo, str):
            arquivo.write_text(novo_conteudo, encoding="utf-8")
        elif novo_conteudo is None:
            arquivo.unlink()
        else:
            _write_json(arquivo, novo_conteudo)
        self.state.steps_done += 1
        self.state.save(self._state_path())

    return _step


def test_run_registra_evento_e_aplica_ampliacao(tmp_path, scope_path, monkeypatch):
    orch = _orchestrator(tmp_path, scope_path)
    passos = []
    monkeypatch.setattr(
        Orchestrator, "_step",
        _fake_step_editando(scope_path,
                            dict(BASE, authorized=["app.local", "api.local"]),
                            passos))
    orch.cfg.max_steps = 1
    orch.run()

    eventos = _events(orch, "scope_change")
    assert len(eventos) == 1
    ev = eventos[0]
    assert ev["ts"]  # timestamp do evento
    assert ev["direction"] == "widen"
    assert ev["added_authorized"] == ["api.local"]
    assert ev["actor"] and ev["actor_source"]  # quem alterou (melhor esforco)
    assert ev["sha256_before"] != ev["sha256_after"]
    assert "api.local" in ev["diff"]
    assert ev["before"]["authorized"] == ["app.local"]
    assert ev["after"]["authorized"] == ["app.local", "api.local"]

    aplicados = _events(orch, "scope_change_applied")
    assert len(aplicados) == 1
    assert "api.local" in aplicados[0]["authorized"]

    # escopo efetivo (deterministico) foi ampliado e persiste no state.json
    assert orch.scope.contains_host("api.local")
    estado = json.loads((orch.run_dir / "state.json").read_text(encoding="utf-8"))
    assert "api.local" in estado["scope"]


def test_run_denylist_tem_precedencia_apos_reload(tmp_path, scope_path, monkeypatch):
    orch = _orchestrator(tmp_path, scope_path)
    monkeypatch.setattr(
        Orchestrator, "_step",
        _fake_step_editando(
            scope_path,
            dict(BASE, authorized=["app.local", "api.local"],
                 out_of_scope=["admin.app.local", "api.local"]),
            []))
    orch.cfg.max_steps = 1
    orch.run()

    assert orch.scope.is_denied("api.local")
    assert not orch.scope.contains_host("api.local")
    assert not orch.scope.contains_host("admin.app.local")
    assert orch.scope.contains_host("app.local")


def test_run_reducao_remove_alvo_do_arquivo_mas_mantem_alvo_do_cli(
        tmp_path, scope_path, monkeypatch):
    orch = _orchestrator(tmp_path, scope_path)
    monkeypatch.setattr(
        Orchestrator, "_step",
        _fake_step_editando(scope_path, dict(BASE, authorized=[]), []))
    orch.cfg.max_steps = 1
    orch.run()

    assert _events(orch, "scope_change")[0]["direction"] == "narrow"
    # alvo removido do ARQUIVO deixa de ser autorizado...
    assert not orch.scope.contains_host("app.local")
    # ...mas o alvo passado no CLI continua autorizado
    assert orch.scope.contains_host("127.0.0.1")


def test_run_arquivo_invalido_mantem_escopo_anterior(tmp_path, scope_path,
                                                     monkeypatch):
    orch = _orchestrator(tmp_path, scope_path)
    monkeypatch.setattr(
        Orchestrator, "_step",
        _fake_step_editando(scope_path, "{ nao e json valido", []))
    orch.cfg.max_steps = 1
    orch.run()

    ev = _events(orch, "scope_change")
    assert len(ev) == 1 and ev[0]["direction"] == "invalid" and ev[0]["parse_error"]
    assert _events(orch, "scope_change_applied") == []
    assert orch.scope.contains_host("app.local"), "escopo anterior deve ser mantido"
    assert any("escopo anterior mantido" in e.get("msg", "")
               for e in _events(orch, "lifecycle"))


def test_run_arquivo_removido_mantem_escopo_anterior(tmp_path, scope_path,
                                                    monkeypatch):
    orch = _orchestrator(tmp_path, scope_path)
    monkeypatch.setattr(Orchestrator, "_step",
                        _fake_step_editando(scope_path, None, []))
    orch.cfg.max_steps = 1
    orch.run()

    ev = _events(orch, "scope_change")
    assert ev and ev[0]["direction"] == "removed" and ev[0]["deleted"] is True
    assert _events(orch, "scope_change_applied") == []
    assert orch.scope.contains_host("app.local")


def test_ampliacao_com_hitl_exige_aprovacao_e_pode_ser_recusada(
        tmp_path, scope_path, monkeypatch):
    """Com HITL ativo, ampliar escopo em tempo de execucao pede aprovacao humana;
    sem aprovacao, o escopo anterior e mantido (evento continua auditado)."""
    recusas = []

    def _negar(kind, key, what):
        recusas.append((kind, key, what))
        return False

    orch = _orchestrator(tmp_path, scope_path, approver=_negar,
                         cfg_extra={"pentest_type": "web", "hitl_steps": "item"})
    monkeypatch.setattr(
        Orchestrator, "_step",
        _fake_step_editando(scope_path,
                            dict(BASE, authorized=["app.local", "api.local"]),
                            []))
    orch.cfg.max_steps = 1
    orch.run()

    assert recusas and recusas[0][0] == "scope_change"
    assert "api.local" in recusas[0][2]
    assert _events(orch, "scope_change")[0]["direction"] == "widen"
    rejeitados = _events(orch, "scope_change_rejected")
    assert rejeitados and rejeitados[0]["applied"] is False
    assert _events(orch, "scope_change_applied") == []
    assert not orch.scope.contains_host("api.local")
    assert orch.scope.contains_host("app.local")


def test_ampliacao_com_hitl_aprovada_e_aplicada(tmp_path, scope_path, monkeypatch):
    aprovacoes = []

    def _aprovar(kind, key, what):
        aprovacoes.append(kind)
        return True

    orch = _orchestrator(tmp_path, scope_path, approver=_aprovar,
                         cfg_extra={"pentest_type": "web", "hitl_steps": "item"})
    monkeypatch.setattr(
        Orchestrator, "_step",
        _fake_step_editando(scope_path,
                            dict(BASE, authorized=["app.local", "api.local"]),
                            []))
    orch.cfg.max_steps = 1
    orch.run()

    assert aprovacoes == ["scope_change"]
    assert orch.scope.contains_host("api.local")
    assert _events(orch, "scope_change_applied")


def test_run_mudanca_apenas_de_metadados_e_aplicada_sem_portao(
        tmp_path, scope_path, monkeypatch):
    """Metadado (notas/tipo/janela) nao altera autorizacao: e auditado e
    aplicado sem portao humano."""
    orch = _orchestrator(tmp_path, scope_path)
    monkeypatch.setattr(
        Orchestrator, "_step",
        _fake_step_editando(scope_path, dict(BASE, notes="nova nota"), []))
    orch.cfg.max_steps = 1
    orch.run()

    ev = _events(orch, "scope_change")
    assert ev and ev[0]["direction"] == "metadata"
    assert ev[0]["metadata_changes"]["notes"]["after"] == "nova nota"
    assert _events(orch, "scope_change_applied")
    assert orch.scope.contains_host("app.local")


def test_sem_scope_file_nao_vigia_e_nao_emite_evento(tmp_path):
    cfg = RunConfig(targets=["127.0.0.1"], scope_entries=["127.0.0.1"],
                    run_id="run-sem-vigia", runs_dir=tmp_path, mode="dry")
    orch = Orchestrator(cfg, clients={"supervisor": FakeClient()})
    assert orch._scope_watcher is None
    orch._poll_scope_changes()  # nao deve explodir
    assert _events(orch, "scope_change") == []


def test_watchdog_inicial_e_auditado(tmp_path, scope_path):
    orch = _orchestrator(tmp_path, scope_path)
    vigias = _events(orch, "scope_watch")
    assert vigias and vigias[0]["status"] == "vigiando"
    assert vigias[0]["sha256"]
    assert vigias[0]["scope_file"].endswith("scope.json")


def test_scope_file_invalido_no_inicio_nao_quebra_o_run(tmp_path):
    p = tmp_path / "quebrado.json"
    p.write_text("{ invalido", encoding="utf-8")
    cfg = RunConfig(targets=["127.0.0.1"], scope_entries=["127.0.0.1"],
                    run_id="run-invalido", runs_dir=tmp_path, mode="dry",
                    scope_file=str(p))
    orch = Orchestrator(cfg, clients={"supervisor": FakeClient()})
    assert orch._scope_watcher is None  # vigia desligada, run segue valido
    ev = _events(orch, "scope_watch")
    assert ev and ev[0]["status"] == "invalido" and ev[0]["parse_error"]


def test_evento_de_escopo_passa_pela_redacao(tmp_path, scope_path, monkeypatch):
    """P1.1 continua valendo: segredo em metadado do escopo nao vaza no audit."""
    orch = _orchestrator(tmp_path, scope_path)
    monkeypatch.setattr(
        Orchestrator, "_step",
        _fake_step_editando(
            scope_path,
            dict(BASE, notes="api_key=--token VALORSUPERSECRETO123456"),
            []))
    orch.cfg.max_steps = 1
    orch.run()
    texto = (orch.run_dir / "audit.jsonl").read_text(encoding="utf-8")
    assert "VALORSUPERSECRETO123456" not in texto
    assert "***REDACTED***" in texto


# --------------------------------------------------------------------------- #
# 3) Regressoes estaticas / API publica
def test_cli_passa_o_arquivo_de_escopo_para_o_run():
    src = (Path(__file__).resolve().parents[1] / "pentagent"
           / "cli.py").read_text(encoding="utf-8")
    assert "scope_file=(args.scope_file or" in src, (
        "cmd_run deve entregar o scope_file ao RunConfig para o run vigiar")


def test_orchestrator_chama_o_poll_nos_dois_lados_do_passo():
    src = (Path(__file__).resolve().parents[1] / "pentagent"
           / "orchestrator.py").read_text(encoding="utf-8")
    assert src.count("self._poll_scope_changes()") >= 2, (
        "esperado: poll ANTES e DEPOIS de cada passo do loop")


def test_yaml_tambem_e_vigiado(tmp_path):
    pytest.importorskip("yaml")
    p = tmp_path / "scope.yaml"
    p.write_text("engagement: acme\nauthorized:\n  - app.local\n", encoding="utf-8")
    w = ScopeWatcher(p)
    assert w.snapshot is not None and w.snapshot.authorized == ["app.local"]
    p.write_text("engagement: acme\nauthorized:\n  - app.local\n  - api.local\n",
                 encoding="utf-8")
    ch = w.poll()
    assert ch is not None and ch.direction == "widen"
    assert ch.added_authorized == ["api.local"]
