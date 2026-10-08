"""
Testes da Fase 14 / P2.5 - modo de teste (black/gray/white box) EXPLICITO.

Problema tratado: o modo de teste do engajamento existia apenas de forma
implicita (presenca de credencial ou artefato). Na pratica o relatorio podia
sugerir "gray box" so porque o run achou uma credencial, sem que o operador
tivesse declarado nada - heuristica disfarcada de fato.

Aqui o modo vira um CAMPO DECLARADO (`box_mode`) no arquivo de escopo / CLI, e a
origem do valor passa a ser rastreada explicitamente:

    declarado     -> veio do escopo/flag do operador (autoridade)
    inferido      -> heuristica a partir de credenciais/artefatos observados
    nao_informado -> nada declarado e nada observado

Decisoes de guardrail verificadas aqui:
  * o modo apenas DESCREVE o contexto: nao relaxa escopo, denylist, HITL nem
    kill switch (um run declarado `white` continua sob as mesmas guardrails);
  * o valor declarado tem PRECEDENCIA sobre a heuristica;
  * a heuristica nunca e apresentada como declaracao (rotulo distinto no
    audit.jsonl e no relatorio);
  * o evento passa pelo AuditLog (redacao P1.1 continua valendo) e nao carrega
    texto do alvo (P1.4) - e so um rotulo curto;
  * retrocompatibilidade: escopo/state.json antigos, sem `box_mode`, carregam
    como "nao informado" em vez de quebrar.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from pentagent.engagements.scope_file import (
    BOX_MODES,
    BOX_SOURCE_DECLARED,
    BOX_SOURCE_INFERRED,
    BOX_SOURCE_UNKNOWN,
    ScopeFile,
    infer_box_mode,
    load_scope_file,
    normalize_box_mode,
    resolve_box_mode,
)
from pentagent.memory import RunState
from pentagent.orchestrator import Orchestrator, RunConfig
from pentagent.reporting.report import generate_report
from pentagent.safety.scope_watch import ScopeWatcher

PROJECT_ROOT = Path(__file__).resolve().parents[1]


# --------------------------------------------------------------------------- #
# Helpers
class FakeClient:
    """Cliente supervisor minimo: nao propoe nada (run encerra no 1o passo)."""

    provider = "mock"
    model = "mock"

    def __init__(self, resposta: str = "[]"):
        self.resposta = resposta
        self.calls = []

    def chat(self, system: str, user: str, max_tokens: int = 1600) -> str:
        self.calls.append({"system": system, "user": user})
        return self.resposta


def _write_json(path: Path, data: dict) -> None:
    path.write_text(json.dumps(data), encoding="utf-8")


def _orchestrator(tmp_path, **extra):
    cfg = RunConfig(
        targets=["127.0.0.1"],
        scope_entries=["127.0.0.1", "app.local"],
        run_id=extra.pop("run_id", "run-p25"),
        runs_dir=tmp_path,
        mode="dry",
        max_steps=1,
        **extra,
    )
    return Orchestrator(cfg, clients={"supervisor": FakeClient()})


def _events(orch, event: str) -> list:
    return [e for e in orch.audit.read_all() if e.get("event") == event]


# --------------------------------------------------------------------------- #
# 1) Normalizacao do rotulo
@pytest.mark.parametrize("valor,esperado", [
    ("black", "black"),
    ("BLACK", "black"),
    ("blackbox", "black"),
    ("black-box", "black"),
    ("gray", "gray"),
    ("grey", "gray"),
    ("graybox", "gray"),
    ("Gray Box", "gray"),
    ("white", "white"),
    ("whitebox", "white"),
    ("  White  ", "white"),
])
def test_normaliza_aliases_para_canonico(valor, esperado):
    assert normalize_box_mode(valor) == esperado


@pytest.mark.parametrize("vazio", ["", "   ", None])
def test_vazio_normaliza_para_vazio(vazio):
    assert normalize_box_mode(vazio) == ""


def test_valor_invalido_levanta_erro_explicito():
    with pytest.raises(ValueError) as e:
        normalize_box_mode("purple-box")
    assert "box_mode invalido" in str(e.value)
    for m in BOX_MODES:
        assert m in str(e.value)


# --------------------------------------------------------------------------- #
# 2) Heuristica (PISTA, nao autoridade)
def test_heuristica_mapeia_artefato_credencial_ou_nada():
    assert infer_box_mode(credentials=0, artifacts=0) == "black"
    assert infer_box_mode(credentials=2, artifacts=0) == "gray"
    assert infer_box_mode(credentials=0, artifacts=1) == "white"
    assert infer_box_mode(credentials=1, artifacts=1) == "white"


def test_declarado_vence_a_heuristica():
    modo, fonte = resolve_box_mode("black", credentials=3, artifacts=1)
    assert (modo, fonte) == ("black", BOX_SOURCE_DECLARED)


def test_sem_declaracao_com_sinal_observado_e_inferido():
    assert resolve_box_mode("", credentials=1) == ("gray", BOX_SOURCE_INFERRED)
    assert resolve_box_mode("", artifacts=1) == ("white", BOX_SOURCE_INFERRED)


def test_sem_declaracao_e_sem_sinal_fica_nao_informado():
    """Ausencia de informacao NAO pode virar 'black box' silenciosamente."""
    assert resolve_box_mode("", credentials=0, artifacts=0) == (
        "", BOX_SOURCE_UNKNOWN)


# --------------------------------------------------------------------------- #
# 3) Leitura do arquivo de escopo
def test_scope_file_le_box_mode_canonico(tmp_path):
    p = tmp_path / "scope.json"
    _write_json(p, {"authorized": ["app.local"], "box_mode": "gray"})
    sf = load_scope_file(p)
    assert sf.box_mode == "gray"
    assert "gray" in sf.summary()


def test_scope_file_aceita_aliases_de_campo(tmp_path):
    p = tmp_path / "scope.json"
    _write_json(p, {"authorized": ["app.local"], "modo_de_teste": "whitebox"})
    assert load_scope_file(p).box_mode == "white"


def test_scope_file_sem_box_mode_nao_inventa_modo(tmp_path):
    p = tmp_path / "scope.json"
    _write_json(p, {"authorized": ["app.local"]})
    sf = load_scope_file(p)
    assert sf.box_mode == ""
    assert "(nao declarado)" in sf.summary()


def test_scope_file_box_mode_invalido_e_rejeitado(tmp_path):
    p = tmp_path / "scope.json"
    _write_json(p, {"authorized": ["app.local"], "box_mode": "roxo"})
    with pytest.raises(ValueError):
        load_scope_file(p)


def test_scope_file_to_dict_serializa_box_mode(tmp_path):
    sf = ScopeFile(authorized=["app.local"], box_mode="black")
    assert sf.to_dict()["box_mode"] == "black"


# --------------------------------------------------------------------------- #
# 4) Orquestrador: propagacao, precedencia e auditoria
def test_modo_declarado_chega_ao_estado_e_a_auditoria(tmp_path):
    orch = _orchestrator(tmp_path, box_mode="gray")
    assert orch.state.box_mode == "gray"
    assert orch.state.box_mode_source == BOX_SOURCE_DECLARED
    ev = _events(orch, "box_mode")
    assert ev and ev[-1]["mode"] == "gray"
    assert ev[-1]["source"] == BOX_SOURCE_DECLARED
    assert ev[-1]["severity"] == "info"


def test_sem_declaracao_fica_nao_informado_e_alerta(tmp_path):
    orch = _orchestrator(tmp_path)
    assert orch.state.box_mode == ""
    assert orch.state.box_mode_source == BOX_SOURCE_UNKNOWN
    ev = _events(orch, "box_mode")
    assert ev and ev[-1]["mode"] == ""
    assert ev[-1]["severity"] == "warning", (
        "modo nao declarado nao pode ser registrado como 'info' (pareceria fato)")


def test_modo_declarado_nao_e_sobrescrito_no_fim_do_run(tmp_path):
    """Credencial observada NAO pode reclassificar um modo DECLARADO."""
    orch = _orchestrator(tmp_path, box_mode="black")
    orch.state.graph.credentials.append(
        {"username": "u", "secret": "s", "target": "app.local", "source": "t"})
    orch.run()
    assert orch.state.box_mode == "black"
    assert orch.state.box_mode_source == BOX_SOURCE_DECLARED
    assert len(_events(orch, "box_mode")) == 1, (
        "declarado nao deve gerar um segundo evento heurístico")


def test_credencial_observada_vira_pista_marcada_como_inferida(tmp_path):
    orch = _orchestrator(tmp_path)
    orch.state.graph.credentials.append(
        {"username": "u", "secret": "s", "target": "app.local", "source": "t"})
    orch.run()
    assert orch.state.box_mode == "gray"
    assert orch.state.box_mode_source == BOX_SOURCE_INFERRED
    ev = _events(orch, "box_mode")[-1]
    assert ev["source"] == BOX_SOURCE_INFERRED
    assert ev["severity"] == "warning"
    assert ev["credentials"] == 1
    assert ev["declared"] == ""


def test_run_sem_sinal_segue_nao_informado_apos_finalizar(tmp_path):
    orch = _orchestrator(tmp_path)
    orch.run()
    assert orch.state.box_mode == ""
    assert orch.state.box_mode_source == BOX_SOURCE_UNKNOWN


def test_lifecycle_registra_o_modo_e_a_origem(tmp_path):
    orch = _orchestrator(tmp_path, box_mode="white")
    orch.run()
    finais = [e for e in _events(orch, "lifecycle")
              if e.get("msg") == "run finalizado"]
    assert finais and finais[-1]["box_mode"] == "white"
    assert finais[-1]["box_mode_source"] == BOX_SOURCE_DECLARED
    criados = [e for e in _events(orch, "lifecycle")
               if e.get("msg") == "run criado"]
    assert criados and criados[0]["box_mode"] == "white"


def test_lifecycle_marca_nao_informado_quando_ausente(tmp_path):
    orch = _orchestrator(tmp_path)
    orch.run()
    finais = [e for e in _events(orch, "lifecycle")
              if e.get("msg") == "run finalizado"]
    assert finais[-1]["box_mode"] == "(nao informado)"


# --------------------------------------------------------------------------- #
# 5) Guardrails NAO sao relaxados pelo modo declarado
def test_modo_white_nao_relaxa_denylist_nem_escopo(tmp_path):
    orch = _orchestrator(tmp_path, box_mode="white",
                         scope_deny=["admin.app.local"])
    assert orch.scope.is_denied("admin.app.local")
    assert not orch.scope.contains_host("admin.app.local")
    assert orch.scope.contains_host("app.local")
    # o guard continua avaliando normalmente (nao foi afrouxado pelo modo)
    assert orch.guard is not None
    assert orch.state.max_steps == 1


def test_box_mode_carrega_apenas_o_rotulo_nao_texto_do_alvo(tmp_path):
    """P1.4: o evento nao pode servir de canal para conteudo do alvo."""
    orch = _orchestrator(tmp_path, box_mode="gray")
    ev = _events(orch, "box_mode")[-1]
    assert {"event", "ts", "mode", "source", "declared"} <= set(ev)
    for campo in ("output", "stdout", "raw", "body", "digest"):
        assert campo not in ev


def test_evento_de_box_mode_passa_pela_redacao(tmp_path):
    """P1.1 continua valendo: segredo em metadado nao vaza no audit.jsonl."""
    orch = _orchestrator(tmp_path)
    orch.state.graph.credentials.append(
        {"username": "u", "secret": "--token VALORSUPERSECRETO123456",
         "target": "app.local", "source": "t"})
    orch.run()
    texto = (orch.run_dir / "audit.jsonl").read_text(encoding="utf-8")
    assert "VALORSUPERSECRETO123456" not in texto


# --------------------------------------------------------------------------- #
# 6) Persistencia / retrocompatibilidade
def test_state_json_persiste_modo_e_origem(tmp_path):
    orch = _orchestrator(tmp_path, box_mode="gray", run_id="run-p25-state")
    orch.run()
    dados = json.loads((orch.run_dir / "state.json").read_text(encoding="utf-8"))
    assert dados["box_mode"] == "gray"
    assert dados["box_mode_source"] == BOX_SOURCE_DECLARED
    recarregado = RunState.load(orch.run_dir / "state.json")
    assert recarregado.box_mode == "gray"
    assert recarregado.box_mode_source == BOX_SOURCE_DECLARED


def test_state_json_antigo_sem_box_mode_carrega_com_default(tmp_path):
    """Retrocompatibilidade: state.json de run anterior nao pode quebrar."""
    antigo = tmp_path / "state.json"
    _write_json(antigo, {
        "run_id": "run-legado",
        "created": "2024-01-01T00:00:00",
        "targets": ["127.0.0.1"],
        "scope": ["127.0.0.1"],
        "provider": "mock",
        "model": "mock",
    })
    st = RunState.load(antigo)
    assert st.box_mode == ""
    assert st.box_mode_source == ""


def test_scope_file_antigo_sem_box_mode_carrega_com_default(tmp_path):
    p = tmp_path / "scope.json"
    _write_json(p, {"pentest_type": "web", "authorized": ["app.local"]})
    sf = load_scope_file(p)
    assert sf.box_mode == ""


# --------------------------------------------------------------------------- #
# 7) ScopeWatcher: box_mode e METADADO (nao altera autorizacao)
def test_alteracao_de_box_mode_e_metadado(tmp_path):
    p = tmp_path / "scope.json"
    _write_json(p, {"authorized": ["app.local"], "box_mode": "black"})
    w = ScopeWatcher(p)
    _write_json(p, {"authorized": ["app.local"], "box_mode": "gray"})
    ch = w.poll()
    assert ch is not None
    assert ch.direction == "metadata"
    assert ch.added_authorized == [] and ch.removed_authorized == []
    assert ch.metadata_changes["box_mode"]["before"] == "black"
    assert ch.metadata_changes["box_mode"]["after"] == "gray"


def test_box_mode_nao_entra_na_allowlist(tmp_path):
    p = tmp_path / "scope.json"
    _write_json(p, {"authorized": ["app.local"], "box_mode": "white"})
    w = ScopeWatcher(p)
    assert w.snapshot.authorized == ["app.local"]


# --------------------------------------------------------------------------- #
# 8) Relatorio
def test_relatorio_distingue_declarado_de_inferido(tmp_path):
    """Rotulos diferentes: o leitor nao pode confundir declaracao com heuristica."""
    (tmp_path / "a").mkdir(parents=True, exist_ok=True)
    (tmp_path / "b").mkdir(parents=True, exist_ok=True)
    decl = _orchestrator(tmp_path / "a", box_mode="gray", run_id="run-decl")
    decl.run()
    texto_decl = Path(generate_report(decl.state, decl.run_dir)).read_text(
        encoding="utf-8")
    assert "declarado no escopo" in texto_decl
    assert "INFERIDO" not in texto_decl

    inf = _orchestrator(tmp_path / "b", run_id="run-inf")
    inf.state.graph.credentials.append(
        {"username": "u", "secret": "s", "target": "app.local", "source": "t"})
    inf.run()
    texto_inf = Path(generate_report(inf.state, inf.run_dir)).read_text(
        encoding="utf-8")
    assert "INFERIDO" in texto_inf
    assert "declarado no escopo" not in texto_inf


def test_relatorio_marca_nao_informado_quando_ausente(tmp_path):
    orch = _orchestrator(tmp_path, run_id="run-sem-modo")
    orch.run()
    texto = Path(generate_report(orch.state, orch.run_dir)).read_text(
        encoding="utf-8")
    assert "nao informado" in texto
    assert "declarado no escopo" not in texto


# --------------------------------------------------------------------------- #
# 9) CLI / regressoes estaticas
def test_cli_expoe_flag_box_mode_e_propaga_para_o_run():
    src = (PROJECT_ROOT / "pentagent" / "cli.py").read_text(encoding="utf-8")
    assert '"--box-mode"' in src, "cmd_run deve permitir declarar o modo"
    assert "box_mode=box_mode," in src, (
        "o modo declarado (flag/escopo) deve chegar ao RunConfig")


def test_cli_le_box_mode_do_arquivo_de_escopo():
    src = (PROJECT_ROOT / "pentagent" / "cli.py").read_text(encoding="utf-8")
    assert "sf.box_mode" in src


def test_orchestrator_finaliza_o_modo_antes_de_salvar():
    src = (PROJECT_ROOT / "pentagent" / "orchestrator.py").read_text(
        encoding="utf-8")
    assert "self._finalize_box_mode()" in src
    assert "resolve_box_mode(self.cfg.box_mode" in src
