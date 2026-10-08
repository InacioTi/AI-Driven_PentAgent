"""
Testes da Fase 14 / P2.2 - evento `synth_parse_degraded` na trilha de auditoria.

Problema tratado: quando o SINTETIZADOR respondia algo que nao parseava, o
`parse_findings` devolvia `[]` em silencio. Resultado: "0 achados por falha de
extracao" ficava INDISTINGUIVEL de "0 achados legitimo" - um falso negativo
silencioso no relatorio.

Regra implementada: parsing degradado gera evento de auditoria explicito
(`synth_parse_degraded`) com motivo, tamanho da resposta, hash SHA-256 do texto
cru (para correlacao com o transcript.log, sem guardar o conteudo) e contador de
ocorrencias; a execucao NAO e interrompida e o escopo nunca muda por isso.

Decisoes de guardrail verificadas aqui:

  * array VAZIO valido NAO e degradacao (e a resposta legitima "nenhum achado");
  * degradacao parcial preserva os itens validos (nao descarta achado bom);
  * nada do texto cru do modelo entra no audit.jsonl (dado nao confiavel / P1.4);
  * o evento passa pelo AuditLog, logo a redacao do P1.1 continua valendo;
  * `parse_findings` mantem a assinatura/tolerancia antiga (compatibilidade).
"""
from __future__ import annotations

import hashlib

from pentagent.executor import (
    DEGRADED_REASONS,
    parse_findings,
    parse_findings_ex,
)
from pentagent.orchestrator import Orchestrator, RunConfig

VALIDO = (
    '[{"title": "XSS refletido", "severity": "High", "target": "app.local",'
    ' "description": "reflexo sem escape", "evidence": "<b>echo</b>",'
    ' "remediation": "escapar", "status": "candidato"}]'
)

HISTORICO_OK = {
    "step": 1, "phase": "recon", "command": "http_probe -u http://app.local",
    "status": "ok", "raw_output": "HTTP/1.1 200 OK",
}


# --------------------------------------------------------------------------- #
# Helpers
class FakeClient:
    provider = "mock"
    model = "mock"

    def __init__(self, resposta: str = "[]"):
        self.resposta = resposta
        self.calls = []

    def chat(self, system: str, user: str, max_tokens: int = 1600) -> str:
        self.calls.append({"system": system, "user": user})
        return self.resposta


def _orchestrator(tmp_path, sup_resposta: str, syn_resposta: str, **kw):
    """Orquestrador minimo (mock) em modo dry, com sintetizador controlado."""
    cfg = RunConfig(
        targets=["app.local"],
        scope_entries=["app.local"],
        run_id=kw.pop("run_id", "run-p22"),
        runs_dir=tmp_path,
        mode="dry",
        max_steps=kw.pop("max_steps", 1),
        **kw,
    )
    clientes = {
        "supervisor": FakeClient(sup_resposta),
        "synth": FakeClient(syn_resposta),
    }
    orch = Orchestrator(cfg, clients=clientes)
    # o sintetizador so roda com historico: injeta um passo observado
    orch.state.add_history(HISTORICO_OK["step"], HISTORICO_OK["phase"],
                           "reconhecimento inicial", HISTORICO_OK["command"],
                           HISTORICO_OK["status"], HISTORICO_OK["raw_output"])
    return orch


def _events(orch, event: str) -> list:
    return [e for e in orch.audit.read_all() if e.get("event") == event]


def _audit_text(orch) -> str:
    return (orch.run_dir / "audit.jsonl").read_text(encoding="utf-8")


# --------------------------------------------------------------------------- #
# 1) Parser com diagnostico (`parse_findings_ex`)
def test_array_valido_nao_e_degradado():
    rep = parse_findings_ex(VALIDO)
    assert rep.degraded is False and rep.reason == ""
    assert len(rep.findings) == 1 and rep.items_found == 1
    assert rep.items_descartados == 0
    assert rep.raw_chars == len(VALIDO)


def test_array_vazio_valido_nao_e_degradado():
    """`[]` e resposta legitima: o auditor nao pode confundir com falha."""
    rep = parse_findings_ex("[]")
    assert rep.degraded is False
    assert rep.findings == [] and rep.items_found == 0


def test_resposta_vazia_e_degradada():
    rep = parse_findings_ex("   \n  ")
    assert rep.degraded is True and rep.reason == "vazio"
    assert rep.findings == []


def test_prosa_sem_json_e_degradada():
    rep = parse_findings_ex("Desculpe, nao encontrei vulnerabilidades.")
    assert rep.degraded is True and rep.reason == "sem_json"
    assert rep.json_error


def test_array_truncado_e_degradado():
    truncado = VALIDO[:-2]  # remove '}]' final -> estrutura quebrada
    rep = parse_findings_ex(truncado)
    assert rep.degraded is True and rep.reason == "json_invalido"
    assert "truncad" in rep.json_error.lower()
    assert rep.raw_chars == len(truncado)


def test_json_invalido_dentro_do_array_reporta_erro_do_decoder():
    rep = parse_findings_ex('[{"title": "x",}]  ')
    assert rep.degraded is True and rep.reason == "json_invalido"
    assert rep.json_error and "pos" in rep.json_error


def test_objeto_com_chave_findings_e_aceito():
    rep = parse_findings_ex('{"findings": ' + VALIDO + "}")
    assert rep.degraded is False and len(rep.findings) == 1


def test_objeto_sem_chave_findings_e_tipo_inesperado():
    rep = parse_findings_ex('{"resultado": "nada"}')
    assert rep.degraded is True and rep.reason == "tipo_inesperado"
    assert "findings" in rep.json_error


def test_itens_invalidos_preservam_os_validos():
    """Degradacao PARCIAL: nunca descartar achado bom por causa de item ruim."""
    rep = parse_findings_ex(VALIDO[:-1] + ', "lixo", 42, null]')
    assert rep.degraded is True and rep.reason == "itens_invalidos"
    assert rep.items_found == 4 and rep.items_descartados == 3
    assert len(rep.findings) == 1
    assert rep.findings[0]["title"] == "XSS refletido"


def test_motivos_declarados_cobrem_os_casos():
    casos = {
        "vazio": "",
        "sem_json": "sem json algum",
        "json_invalido": '[{"a": 1',
        "tipo_inesperado": '{"x": 1}',
        "itens_invalidos": VALIDO[:-1] + ", 7]",
    }
    for esperado, texto in casos.items():
        rep = parse_findings_ex(texto)
        assert rep.degraded and rep.reason == esperado
        assert rep.reason in DEGRADED_REASONS


def test_parse_findings_legado_mantem_comportamento():
    """Compatibilidade: a API antiga devolve a mesma lista de antes."""
    assert parse_findings(VALIDO) == parse_findings_ex(VALIDO).findings
    assert parse_findings("nada aqui") == []
    assert parse_findings('{"findings": ' + VALIDO + "}") == \
        parse_findings_ex(VALIDO).findings
    # a tolerancia a cerca de codigo continua valendo (sem degradacao)
    com_fence = "```json\n" + VALIDO + "\n```"
    assert parse_findings_ex(com_fence).degraded is False
    assert len(parse_findings(com_fence)) == 1


# --------------------------------------------------------------------------- #
# 2) Evento de auditoria na sintese
def test_sintese_degradada_gera_evento(tmp_path):
    orch = _orchestrator(tmp_path, '{"action": "done"}', "resposta em prosa")
    orch.run()

    ev = _events(orch, "synth_parse_degraded")
    assert len(ev) == 1, "uma sintese degradada -> um evento"
    e = ev[0]
    assert e["reason"] == "sem_json"
    assert e["stage"] == "synth"
    assert e["occurrences"] == 1
    assert e["severity"] == "warning"
    assert e["raw_chars"] == len("resposta em prosa")
    assert e["ts"], "o evento precisa de timestamp"
    assert orch.state.findings == []


def test_json_valido_nao_polui_a_trilha(tmp_path):
    orch = _orchestrator(tmp_path, '{"action": "done"}', VALIDO)
    orch.run()

    assert _events(orch, "synth_parse_degraded") == []
    assert [f.title for f in orch.state.findings] == ["XSS refletido"]
    assert orch._synth_degraded == 0


def test_sintese_vazia_legitima_nao_gera_evento(tmp_path):
    """`[]` = o sintetizador afirmou \"nenhum achado\": nao e degradacao."""
    orch = _orchestrator(tmp_path, '{"action": "done"}', "[]")
    orch.run()

    assert _events(orch, "synth_parse_degraded") == []
    assert orch.state.findings == []


def test_hash_permite_correlacao_sem_guardar_o_texto_cru(tmp_path):
    """P1.4/P1.1: o audit fica com o SHA-256, nunca com o texto do modelo."""
    sujo = "sem JSON aqui --token VALORSUPERSECRETO123456 fim"
    orch = _orchestrator(tmp_path, '{"action": "done"}', sujo)
    orch.run()

    e = _events(orch, "synth_parse_degraded")[0]
    assert e["raw_sha256"] == hashlib.sha256(sujo.encode("utf-8")).hexdigest()
    assert len(e["raw_sha256"]) == 64
    assert "VALORSUPERSECRETO123456" not in _audit_text(orch)
    # a transcricao ecoa o texto cru, mas sempre redigido (P1.1)
    transcript = (orch.run_dir / "transcript.log").read_text(encoding="utf-8")
    assert "VALORSUPERSECRETO123456" not in transcript


def test_degradacoes_repetidas_incrementam_ocorrencias(tmp_path):
    """Supervisor pede update_findings: 2 sinteses ruins -> occurrences 1 e 2."""
    orch = _orchestrator(tmp_path, '{"action": "update_findings"}',
                         "lixo nao-JSON", max_steps=1)
    orch.run()

    ocorrencias = [e["occurrences"] for e in _events(orch, "synth_parse_degraded")]
    assert ocorrencias == [1, 2]
    assert orch._synth_degraded == 2

    fim = [e for e in orch.audit.read_all()
           if e.get("event") == "lifecycle" and e.get("msg") == "run finalizado"]
    assert fim and fim[-1]["synth_parse_degraded"] == 2
    assert fim[-1]["findings"] == 0


def test_degradacao_nao_amplia_escopo_nem_executa_comando(tmp_path):
    """Guardrail: falha de parsing e evento informativo, nunca efeito colateral."""
    orch = _orchestrator(tmp_path, '{"action": "done"}', "resposta sem JSON")
    escopo_antes = list(orch.state.scope)
    orch.run()

    assert list(orch.state.scope) == escopo_antes
    assert _events(orch, "scope_change") == []
    assert _events(orch, "executed") == []
    assert orch.state.steps_done == 0  # dry + supervisao declarou done
