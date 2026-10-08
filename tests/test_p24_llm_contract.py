"""
Testes da Fase 14 / P2.4 - grau de liberdade do LLM por etapa + aperto de schema.

Problema tratado: cada papel LLM (supervisor, executor, verifier, synth) devolve
JSON que o controller precisa validar, mas esse contrato estava espalhado pelo
codigo e, em varios campos, era simplesmente "texto livre". Na pratica o modelo
podia devolver severidade "SEVERE!!", status "CONFIRMADISSIMO", chaves
inventadas, alvo fora do escopo ou texto gigante - e tudo isso entrava no estado
como se fosse valido.

Aqui esse contrato vira UM registro declarativo (`STAGE_FREEDOM`) e o JSON do
Synth passa por `tighten_finding`, que:
  * descarta chaves fora da allowlist (schema fechado) e relata;
  * forca severidade/status/fase nos enums, com default seguro e registro;
  * aplica cap de tamanho nos textos (que seguem delimitados no prompt - P1.4);
  * rejeita item que nao e objeto JSON (evita Finding "vazio" silencioso).

Decisoes de guardrail verificadas aqui:
  * o desvio NUNCA e silencioso: vira evento `schema_tightened` no audit.jsonl;
  * achado cujo `target` esta fora do escopo vira evento proprio (mesmo com o
    Guard continuando a ser a autoridade sobre execucao - P1.2/P1.3);
  * as notas de aperto carregam so rotulos/trechos curtos, nunca o texto cru do
    alvo (P1.4), e passam pelo `log` (redacao do P1.1);
  * o documento docs/GRAU-DE-LIBERDADE.md e gerado do MESMO registro - se o
    codigo mudar sem regenerar, este teste falha (doc nao pode mentir).

Risco residual documentado (nao testado como "correto", e sim como pendencia):
o Synth ainda pode declarar status="confirmado" sem passar pelo caminho de
evidencia do Verifier (P2.3). Rebaixar isso mudaria semantica de relatorio e de
testes existentes; fica registrado em docs/GRAU-DE-LIBERDADE.md como candidato a
entrar junto com o confidence score da P3.1.
"""
from __future__ import annotations

import importlib.util
import json
import threading
from pathlib import Path

import pytest

from pentagent.llm import MockClient
from pentagent.orchestrator import Orchestrator, RunConfig
from pentagent.safety.audit import AuditLog
from pentagent.safety.llm_contract import (
    ENUM_FECHADO,
    FINDING_KEYS,
    FINDING_MAX_LEN,
    LEVELS,
    PHASES_ENUM,
    SEVERITIES,
    STAGE_FREEDOM,
    STATUSES,
    coerce_phase,
    coerce_severity,
    coerce_status,
    freedom_report,
    target_in_scope,
    tighten_finding,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DOC_PATH = PROJECT_ROOT / "docs" / "GRAU-DE-LIBERDADE.md"


# --------------------------------------------------------------------------- #
# 1) Registro declarativo: cobertura e coerencia interna
def test_registry_cobre_as_quatro_etapas_llm():
    assert {"supervisor", "executor", "verifier", "synth"} <= set(STAGE_FREEDOM)


def test_registry_tem_campos_por_etapa():
    for stage, campos in STAGE_FREEDOM.items():
        assert campos, f"etapa {stage!r} sem campos declarados"
        for spec in campos:
            assert spec.stage == stage
            assert spec.field
            assert spec.enforcement, f"{stage}.{spec.field} sem enforcement"


def test_todo_nivel_declarado_existe_em_levels():
    for campos in STAGE_FREEDOM.values():
        for spec in campos:
            assert spec.level in LEVELS, f"nivel desconhecido: {spec.level}"


def test_campos_enum_do_synth_sao_os_que_o_controller_realmente_forca():
    por_campo = {s.field: s for s in STAGE_FREEDOM["synth"]}
    for campo in ("severity", "status", "phase"):
        assert por_campo[campo].level == ENUM_FECHADO
        assert por_campo[campo].fallback, f"{campo} sem default seguro"


def test_allowlist_do_synth_bate_com_os_campos_do_Finding():
    """Se o Finding ganhar campo novo sem entrar na allowlist, o Synth nao
    consegue preenche-lo (schema fechado) - queremos saber disso no teste."""
    from pentagent.memory import Finding

    campos_finding = {f.name for f in Finding.__dataclass_fields__.values()}
    do_contrato = {s.field for s in STAGE_FREEDOM["synth"]}
    assert set(FINDING_KEYS) == do_contrato
    # todo campo do Synth existe no Finding; o Finding pode ter campos extras
    # preenchidos por outros caminhos (evidencia, verification, id...).
    assert do_contrato <= campos_finding


# --------------------------------------------------------------------------- #
# 2) Documento derivado nao pode divergir do codigo
def test_documento_gerado_bate_com_o_registro_commitado():
    assert DOC_PATH.exists(), "rode: python -m pentagent.safety.llm_contract"
    commitado = DOC_PATH.read_text(encoding="utf-8").replace("\r\n", "\n")
    assert commitado == freedom_report().replace("\r\n", "\n")


def test_documento_contem_o_risco_residual_assumido():
    texto = (DOC_PATH.read_text(encoding="utf-8").replace("\r\n", "\n"))
    assert "Risco residual assumido" in texto
    assert 'status="confirmado"' in texto


# --------------------------------------------------------------------------- #
# 3) Coercao de enum (unidade)
def test_coerce_severity_aceita_variacao_de_caixa():
    assert coerce_severity("medium") == ("Medium", "")
    assert coerce_severity("CRITICAL") == ("Critical", "")


def test_coerce_severity_fora_do_enum_vira_Info_com_nota():
    valor, nota = coerce_severity("SEVERE!!")
    assert valor == "Info"
    assert "fora do enum" in nota
    assert valor in SEVERITIES


def test_coerce_severity_vazio_vira_default():
    valor, nota = coerce_severity("   ")
    assert valor == "Info"
    assert "default" in nota


def test_coerce_status_fora_do_enum_vira_candidato():
    valor, nota = coerce_status("CONFIRMADISSIMO")
    assert valor == "candidato"
    assert "fora do enum" in nota
    assert valor in STATUSES


def test_coerce_status_preserva_valores_validos():
    assert coerce_status("confirmado") == ("confirmado", "")
    assert coerce_status("FALSO_POSITIVO") == ("falso_positivo", "")


def test_coerce_phase_fora_do_enum_vira_recon():
    for ruim in ("exploracao", "phase-3", None, ""):
        valor, _ = coerce_phase(ruim)
        assert valor == "recon"
        assert valor in PHASES_ENUM


def test_coerce_enum_nunca_devolve_valor_fora_do_conjunto():
    """Invariante: nada que saia daqui pode estar fora do enum permitido."""
    for ruim in ("x", "SEVERE", "", None, 3, {"a": 1}):
        assert coerce_severity(ruim)[0] in SEVERITIES
        assert coerce_status(ruim)[0] in STATUSES
        assert coerce_phase(ruim)[0] in PHASES_ENUM


# --------------------------------------------------------------------------- #
# 4) tighten_finding (unidade)
def test_tighten_finding_descarta_chaves_desconhecidas_e_relata():
    dados, notas = tighten_finding({
        "title": "Achado", "severity": "High", "status": "candidato",
        "phase": "test", "poc": "/tmp/exploit.py", "backdoor": "yes"})
    assert "poc" not in dados and "backdoor" not in dados
    assert set(dados) == set(FINDING_KEYS)
    assert sum("chave desconhecida" in n for n in notas) == 2


def test_tighten_finding_coage_os_tres_enums_com_nota():
    dados, notas = tighten_finding({
        "title": "Achado", "severity": "SEVERE!!",
        "status": "CONFIRMADISSIMO", "phase": "phase-3"})
    assert dados["severity"] == "Info"
    assert dados["status"] == "candidato"
    assert dados["phase"] == "recon"
    assert sum("fora do enum" in n for n in notas) == 3


def test_tighten_finding_nao_gera_nota_quando_esta_no_contrato():
    dados, notas = tighten_finding({
        "title": "T", "severity": "Medium", "status": "candidato",
        "phase": "verify", "target": "http://127.0.0.1:1/x",
        "description": "d", "evidence": "e", "remediation": "r",
        "category": "c", "parameter": "p"})
    assert notas == []
    assert dados["severity"] == "Medium" and dados["status"] == "candidato"


def test_tighten_finding_aplica_caps_de_tamanho():
    dados, notas = tighten_finding({
        "title": "T" * (FINDING_MAX_LEN["title"] + 50),
        "evidence": "E" * (FINDING_MAX_LEN["evidence"] + 10),
        "description": "D" * (FINDING_MAX_LEN["description"] + 10)})
    assert len(dados["title"]) == FINDING_MAX_LEN["title"]
    assert len(dados["evidence"]) == FINDING_MAX_LEN["evidence"]
    assert len(dados["description"]) == FINDING_MAX_LEN["description"]
    assert sum("truncado" in n for n in notas) == 3


def test_tighten_finding_sem_titulo_recebe_placeholder():
    dados, _ = tighten_finding({"severity": "Low"})
    assert dados["title"] == "(sem titulo)"


def test_tighten_finding_rejeita_item_que_nao_e_objeto():
    dados, notas = tighten_finding(["nao", "e", "dict"])
    assert dados == {}
    assert notas and "nao e objeto" in notas[0]


def test_tighten_finding_trata_none_como_texto_vazio():
    dados, _ = tighten_finding({"title": None, "evidence": None, "status": None})
    assert dados["title"] == "(sem titulo)"
    assert dados["evidence"] == ""
    assert dados["status"] == "candidato"


# --------------------------------------------------------------------------- #
# 5) target_in_scope (best effort; Guard continua sendo a autoridade)
def test_target_in_scope_vazio_e_tolerado():
    assert target_in_scope("", ["http://lab.local"]) is True


def test_target_in_scope_reconhece_alvo_do_escopo():
    assert target_in_scope("http://127.0.0.1:1701/debug",
                           ["http://127.0.0.1:1701"]) is True


def test_target_in_scope_marca_alvo_estranho():
    assert target_in_scope("http://evil.example.com/x",
                           ["http://127.0.0.1:1701"]) is False


# --------------------------------------------------------------------------- #
# 6) Integracao: o orchestrator usa o contrato no caminho do Synth
@pytest.fixture(scope="module")
def lab_url():
    spec = importlib.util.spec_from_file_location(
        "labapp_p24", PROJECT_ROOT / "lab" / "app.py")
    assert spec and spec.loader
    labapp = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(labapp)
    labapp.seed_files()
    labapp.init_db()
    srv = labapp.ThreadingHTTPServer(("127.0.0.1", 0), labapp.LabHandler)
    srv.daemon_threads = True
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever,
                     kwargs={"poll_interval": 0.05}, daemon=True).start()
    yield f"http://127.0.0.1:{port}"
    srv.shutdown()
    srv.server_close()


def _playbook(base: str):
    """Synth devolve um item fora do contrato em TODOS os eixos que a P2.4 aperta:
    severidade/status/fase inventados, chave extra e alvo fora do escopo."""
    itens = [
        {
            "title": "Vazamento de informacao em /debug",
            "severity": "SEVERE!!",          # fora do enum -> Info
            "target": f"{base}/debug",
            "phase": "phase-3",              # fora do enum -> recon
            "description": "Endpoint de debug expoe versao e caminhos.",
            "evidence": "server=CorpLab/1.0.7 len=366",
            "remediation": "Desabilitar endpoint de debug.",
            "status": "CONFIRMADISSIMO",     # fora do enum -> candidato
            "poc": "/tmp/poc_nao_pedido.py", # chave desconhecida -> descartada
        },
        {
            "title": "Achado apontando para host nao autorizado",
            "severity": "High",
            "target": "http://evil.example.com/admin",
            "phase": "test",
            "description": "Alvo declarado fora do escopo do engajamento.",
            "evidence": "algo",
            "remediation": "n/a",
            "status": "candidato",
        },
    ]
    return [
        {"role": "supervisor", "response": json.dumps(
            {"action": "task", "phase": "recon", "objective": "enumerar endpoints"})},
        {"role": "executor", "response": json.dumps(
            {"tool": "http_probe", "command": f"http_probe {base}/debug",
             "rationale": "procurar endpoint de debug"})},
        {"role": "supervisor", "response": '{"action":"update_findings"}'},
        {"role": "synth", "response": json.dumps(itens)},
        {"role": "supervisor", "response": '{"action":"done"}'},
        {"role": "synth", "response": "[]"},
    ]


def _run(tmp_path, base, run_id):
    cfg = RunConfig(targets=[base], scope_entries=[base], provider="mock",
                    model="mock", mode="auto", max_steps=8, runs_dir=tmp_path,
                    run_id=run_id)
    orch = Orchestrator(cfg, llm=MockClient(playbook=_playbook(base)))
    return orch, orch.run()


def test_e2e_synth_fora_do_contrato_vira_default_seguro(lab_url, tmp_path):
    _, state = _run(tmp_path, lab_url, "p24-aperto")
    f = [x for x in state.findings if "debug" in x.title][0]
    assert f.severity == "Info", f.severity
    assert f.status == "candidato", f.status
    assert f.phase == "recon", f.phase
    assert not hasattr(f, "poc")


def test_e2e_aperto_e_registrado_na_auditoria(lab_url, tmp_path):
    orch, _ = _run(tmp_path, lab_url, "p24-evento")
    eventos = [e for e in AuditLog(orch.run_dir).read_all()
               if e.get("event") == "schema_tightened"]
    assert eventos, "aperto silencioso: sem evento schema_tightened"
    assert all(e["stage"] == "synth" for e in eventos)
    notas = " | ".join(n for e in eventos for n in e["notes"])
    assert "chave desconhecida" in notas
    assert "fora do enum" in notas
    assert all(e["notes_count"] >= 1 for e in eventos)
    assert all(e["occurrences"] >= 1 for e in eventos)


def test_e2e_alvo_fora_do_escopo_e_marcado(lab_url, tmp_path):
    orch, state = _run(tmp_path, lab_url, "p24-escopo")
    fora = [f for f in state.findings if "nao autorizado" in f.title]
    assert fora, "achado de alvo externo nao entrou no estado"
    eventos = [e for e in AuditLog(orch.run_dir).read_all()
               if e.get("event") == "finding_target_out_of_scope"]
    assert eventos, "achado de alvo externo sem evento de escopo"
    assert any("evil.example.com" in e["target"] for e in eventos)


def test_e2e_achado_no_contrato_nao_gera_evento_de_aperto(lab_url, tmp_path):
    """Contraprova: achado ja conforme NAO pode poluir a trilha com alerta."""
    base = lab_url
    itens = [{
        "title": "Achado limpo", "severity": "High", "target": f"{base}/debug",
        "phase": "test", "description": "d", "evidence": "e",
        "remediation": "r", "status": "candidato", "category": "info-leak",
        "parameter": "debug",
    }]
    play = [
        {"role": "supervisor", "response": json.dumps(
            {"action": "task", "phase": "test", "objective": "o"})},
        {"role": "executor", "response": json.dumps(
            {"tool": "http_probe", "command": f"http_probe {base}/debug",
             "rationale": "r"})},
        {"role": "supervisor", "response": '{"action":"update_findings"}'},
        {"role": "synth", "response": json.dumps(itens)},
        {"role": "supervisor", "response": '{"action":"done"}'},
        {"role": "synth", "response": "[]"},
    ]
    cfg = RunConfig(targets=[base], scope_entries=[base], provider="mock",
                    model="mock", mode="auto", max_steps=6, runs_dir=tmp_path,
                    run_id="p24-limpo")
    orch = Orchestrator(cfg, llm=MockClient(playbook=play))
    orch.run()
    eventos = [e for e in AuditLog(orch.run_dir).read_all()
               if e.get("event") in ("schema_tightened",
                                     "finding_target_out_of_scope")]
    assert eventos == [], f"evento indevido em achado conforme: {eventos}"


def test_e2e_relatorio_nao_quebra_com_valores_apertados(lab_url, tmp_path):
    from pentagent.reporting.report import generate_report

    orch, state = _run(tmp_path, lab_url, "p24-relatorio")
    destino = Path(generate_report(state, orch.run_dir))
    assert destino.exists()
    texto = destino.read_text(encoding="utf-8")
    assert "Info" in texto
    assert len(texto) > 100
