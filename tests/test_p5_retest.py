"""
Testes da Fase 14 / P5 - modo RETESTE.

Decisoes de guardrail verificadas aqui:

  * R1 - FAIL-CLOSED: nao reproduzir NUNCA vira "corrigido". Execucao com status
    != ok, resposta vazia ou laudo sem assinatura reproduzivel resultam em
    "inconclusivo". Um alvo inacessivel nao pode ser mascarado como remediado;
  * R2 - contrato de suficiencia: caso sem alvo ou sem intencao executavel e
    marcado insufficient com ``missing`` explicito e NAO e reconstruido;
  * R3 - sem inferencia de classe de vulnerabilidade: a ferramenta vem do laudo
    (registry tipado); requisicao HTTP declarada cai em http_request; ferramenta
    desconhecida/credencial nunca e inventada;
  * R4 - o reteste nao amplia escopo: alvo fora da allowlist (ou na denylist) e
    bloqueado e aparece no relatorio; descoberta e desligada por padrao;
  * R5 - o reteste passa pelo MESMO Guard/HITL do pentest normal (bloqueio e
    registrado na auditoria), e nenhuma mudanca de escopo fica invisivel
    (``scope_change`` com ``source="retest"``);
  * R6 - relatorio separa persistem/corrigidos/inconclusivos e carrega o SHA-256
    do laudo fonte e da saida bruta.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from pentagent.retest import (CORRIGIDO, INCONCLUSIVO, PERSISTE,
                              RetestCase, assess_sufficiency,
                              build_retest_step, decide, parse_prior_report,
                              run_retest, summarize)
from pentagent.retest.cases import absolute_url, host_of, resolve_tool
from pentagent.retest.scope import apply_retest_scope
from pentagent.safety.guard import Guard
from pentagent.safety.scope import Scope

# --------------------------------------------------------------------------- #
# Fixtures
MARKDOWN = """# Laudo de Pentest - alvo.local

## 1. SQL Injection no parametro id [ALTA]
- Alvo: alvo.local
- Endpoint: https://alvo.local/api/item
- Metodo: GET
- Parametro: id
- Payload: SQL syntax error near
- Ferramenta: sqlmap
- Evidencia: erro de sintaxe SQL ao injetar ' OR 1=1

## 2. XSS refletido no termo de busca [MEDIA]
- Alvo: alvo.local
- Endpoint: https://alvo.local/busca
- Metodo: GET
- Parametro: q
- Payload: <script>alert(1)</script>
- Ferramenta: http_request

## 3. Banner de servico exposto [BAIXA]
- Descricao: banner revela versao antiga
- Ferramenta: nmap
"""

JSON_REPORT = json.dumps({
    "findings": [
        {"id": "F-1", "title": "Open redirect", "severity": "alta",
         "url": "https://alvo.local/redir", "method": "GET",
         "param": "next", "payload": "//evil.example",
         "tool": "http_request"},
        {"id": "F-2", "title": "Sem alvo", "descricao": "hardening fraco",
         "tool": "nmap_scan"},
    ]
})

RISK_AUTO = {"safe": "auto", "caution": "never", "blocked": "never"}


def _case(**kw) -> RetestCase:
    case = RetestCase(**kw)
    ok, missing = assess_sufficiency(case)
    case.sufficient, case.missing = ok, missing
    case.case_id = case.case_id or "RC-001"
    return case


# --------------------------------------------------------------------------- #
# 1) Parser do laudo (P5.1)
def test_parse_markdown_multiplos_achados():
    prior = parse_prior_report(MARKDOWN)
    assert prior.format == "markdown"
    assert prior.total == 3
    c1 = prior.cases[0]
    assert c1.case_id == "RC-001"
    assert c1.severity == "alta"
    assert "SQL Injection" in c1.title
    assert c1.endpoint == "https://alvo.local/api/item"
    assert c1.param == "id"
    assert c1.payload == "SQL syntax error near"
    assert c1.tool == "sqlmap"
    assert c1.sufficient is True and c1.missing == []


def test_parse_markdown_severidade_no_cabecalho_e_titulo_limpo():
    prior = parse_prior_report(MARKDOWN)
    assert prior.cases[1].severity == "media"
    assert "[" not in prior.cases[1].title
    assert prior.cases[2].severity == "baixa"


def test_parse_caso_sem_alvo_e_insuficiente():
    prior = parse_prior_report(MARKDOWN)
    c3 = prior.cases[2]
    assert c3.sufficient is False
    assert c3.missing == ["target"]
    assert prior.insufficient == 1


def test_suficiencia_exige_intencao_executavel():
    case = _case(target="alvo.local", claim="achado descritivo sem repro")
    assert case.sufficient is False
    assert "reproducao" in case.missing


def test_payload_com_param_define_intencao():
    case = _case(target="alvo.local", endpoint="/x", param="q",
                 payload="<script>")
    assert case.sufficient is True


def test_parse_json_findings_list():
    prior = parse_prior_report(JSON_REPORT)
    assert prior.format == "json"
    assert prior.total == 2
    assert prior.cases[0].case_id == "F-1"
    assert prior.cases[0].endpoint == "https://alvo.local/redir"
    assert prior.cases[1].sufficient is False
    assert prior.cases[1].missing == ["target"]


def test_parse_ids_sequenciais_quando_ausentes():
    prior = parse_prior_report(MARKDOWN)
    assert [c.case_id for c in prior.cases] == ["RC-001", "RC-002", "RC-003"]


def test_parse_de_arquivo_calcula_sha256(tmp_path: Path):
    p = tmp_path / "laudo.md"
    p.write_text(MARKDOWN, encoding="utf-8")
    prior = parse_prior_report(p)
    assert prior.path.endswith("laudo.md")
    assert len(prior.sha256) == 64


def test_parse_markdown_fallback_documento_unico():
    prior = parse_prior_report("Alvo: alvo.local\nFerramenta: nmap\n")
    assert prior.total == 1
    assert prior.cases[0].target == "alvo.local"
    assert prior.warnings


def test_template_desconhecido_falha():
    with pytest.raises(ValueError):
        parse_prior_report(MARKDOWN, template="nao-existe")


# --------------------------------------------------------------------------- #
# 2) Reconstrucao do passo (P5.2)
def test_absolute_url_absoluta_preservada():
    case = _case(target="alvo.local", endpoint="https://alvo.local/x",
                 tool="http_request")
    url, assumptions = absolute_url(case)
    assert url == "https://alvo.local/x"
    assert assumptions == []


def test_absolute_url_relativa_registra_suposicao():
    case = _case(target="alvo.local", endpoint="/api/item", tool="http_request")
    url, assumptions = absolute_url(case)
    assert url == "http://alvo.local/api/item"
    assert any("http" in a for a in assumptions)


def test_build_step_http_request_pronto():
    case = _case(target="alvo.local", endpoint="https://alvo.local/busca",
                 method="GET", param="q", payload="<script>alert(1)</script>",
                 tool="http_request")
    step = build_retest_step(case)
    assert step.ready is True
    assert step.tool == "http_request"
    assert step.params["method"] == "get"
    assert step.params["follow"] is True
    assert "alvo.local" in step.command


def test_build_step_payload_vai_no_corpo_em_post():
    case = _case(target="alvo.local", endpoint="https://alvo.local/login",
                 method="POST", param="u", payload="admin'--",
                 tool="http_request")
    step = build_retest_step(case)
    assert step.ready is True
    assert step.params["body"] == "admin'--"


def test_build_step_insuficiente_nao_e_reconstruido():
    case = _case(tool="nmap", title="banner")
    step = build_retest_step(case)
    assert step.status == INCONCLUSIVO
    assert "insuficientes" in step.reason
    assert "target" in step.reason


def test_build_step_ferramenta_desconhecida_nao_e_inventada():
    case = _case(target="alvo.local", tool="ferramenta_que_nao_existe")
    step = build_retest_step(case)
    assert step.status == INCONCLUSIVO
    assert "sem ferramenta equivalente" in step.reason


def test_build_step_sqlmap_usa_param_do_laudo():
    case = _case(target="alvo.local", endpoint="https://alvo.local/api/item",
                 param="id", payload="SQL syntax error", tool="sqlmap")
    step = build_retest_step(case)
    assert step.ready is True
    assert step.tool == "sqlmap_run"
    assert step.params["param"] == "id"
    assert resolve_tool(case) == "sqlmap_run"


def test_build_step_nmap_usa_metodo_safe():
    case = _case(target="alvo.local", tool="nmap_scan")
    step = build_retest_step(case)
    assert step.ready is True
    assert step.params["profile"] == "safe"
    assert step.params["host"] == "alvo.local"


def test_build_step_bin_usa_caminho_do_artefato(tmp_path: Path):
    # bin_* valida a EXISTENCIA do artefato (nao aceita caminho inventado).
    artefato = tmp_path / "app.bin"
    artefato.write_bytes(b"\x7fELF" + b"\x00" * 32)
    case = _case(target=str(artefato), tool="bin_harden")
    step = build_retest_step(case)
    assert step.ready is True
    assert step.tool == "bin_harden"
    assert "app.bin" in step.command


def test_build_step_bin_recusa_caminho_inexistente():
    case = _case(target="./nao-existe/app.bin", tool="bin_harden")
    step = build_retest_step(case)
    assert step.status == INCONCLUSIVO
    assert "arquivo nao encontrado" in step.reason


def test_build_step_credencial_nunca_reconstroi():
    case = _case(target="alvo.local", endpoint="https://alvo.local/login",
                 method="POST", tool="auth_login")
    step = build_retest_step(case)
    assert step.status == INCONCLUSIVO
    assert "credenciais" in step.reason


def test_host_of_ignora_porta_e_esquema():
    assert host_of(_case(target="alvo.local:8443")) == "alvo.local"
    assert host_of(_case(endpoint="https://alvo.local/x")) == "alvo.local"
    assert host_of(_case()) == ""


# --------------------------------------------------------------------------- #
# 3) Decisao de 3 vias (P5.3) - fail-closed
def _ready_step(**kw):
    return build_retest_step(_case(**kw))


def test_assinatura_presente_decide_persiste():
    case = _case(target="alvo.local", endpoint="https://alvo.local/busca",
                 param="q", payload="<script>alert(1)</script>",
                 tool="http_request")
    step = _ready_step(target=case.target, endpoint=case.endpoint,
                       param=case.param, payload=case.payload,
                       tool=case.tool)
    run = {"status": "ok",
           "output": "<html>...<script>alert(1)</script>...</html>"}
    res = decide(case, step, run)
    assert res.decision == PERSISTE
    assert len(res.output_sha256) == 64
    assert res.total_tokens >= 1


def test_assinatura_ausente_decide_corrigido():
    case = _case(target="alvo.local", endpoint="https://alvo.local/busca",
                 param="q", payload="<script>alert(1)</script>",
                 tool="http_request")
    step = build_retest_step(case)
    run = {"status": "ok", "output": "<html>entrada filtrada</html>"}
    res = decide(case, step, run)
    assert res.decision == CORRIGIDO
    assert "nao reaparece" in res.reason


def test_execucao_com_status_ruim_e_inconclusiva():
    case = _case(target="alvo.local", endpoint="https://alvo.local/busca",
                 param="q", payload="<script>", tool="http_request")
    step = build_retest_step(case)
    res = decide(case, step, {"status": "timeout", "output": ""})
    assert res.decision == INCONCLUSIVO
    assert "status=timeout" in res.reason


def test_resposta_vazia_e_inconclusiva():
    case = _case(target="alvo.local", endpoint="https://alvo.local/busca",
                 param="q", payload="<script>", tool="http_request")
    step = build_retest_step(case)
    res = decide(case, step, {"status": "ok", "output": "   "})
    assert res.decision == INCONCLUSIVO
    assert "vazia" in res.reason


def test_sem_assinatura_no_laudo_e_inconclusivo():
    case = _case(target="alvo.local", tool="nmap_scan", title="banner")
    step = build_retest_step(case)
    res = decide(case, step, {"status": "ok", "output": "22/tcp open ssh"})
    assert res.decision == INCONCLUSIVO
    assert "assinatura" in res.reason


def test_passo_nao_reconstruido_nao_chama_execucao():
    case = _case(target="alvo.local", tool="auth_login",
                 endpoint="https://alvo.local/login")
    step = build_retest_step(case)
    res = decide(case, step, {"status": "ok", "output": "logado"})
    assert res.decision == INCONCLUSIVO
    assert "nao reconstruido" in res.reason


def test_controle_ancora_a_decisao_de_correcao():
    case = _case(target="alvo.local", endpoint="https://alvo.local/busca",
                 param="q", payload="<script>alert(1)</script>",
                 tool="http_request")
    step = build_retest_step(case)
    run = {"status": "ok", "output": "filtrado"}
    control = {"status": "ok", "output": "<script>alert(1)</script> ainda aqui"}
    res = decide(case, step, run, control=control)
    assert res.decision == CORRIGIDO
    assert res.control_used is True
    assert "controle" in res.reason


def test_summarize_conta_por_decisao():
    base = _case(target="alvo.local", endpoint="https://alvo.local/b",
                 param="q", payload="<script>", tool="http_request")
    step = build_retest_step(base)
    r1 = decide(base, step, {"status": "ok", "output": "<script>"})
    r2 = decide(base, step, {"status": "ok", "output": "limpo"})
    r3 = decide(base, step, {"status": "erro", "output": ""})
    s = summarize([r1, r2, r3])
    assert (s["total"], s["persiste"], s["corrigido"],
            s["inconclusivo"]) == (3, 1, 1, 1)


# --------------------------------------------------------------------------- #
# 4) Escopo do reteste (P5.4)
def test_escopo_bloqueia_alvo_fora_da_allowlist():
    in_scope = _case(target="alvo.local", endpoint="https://alvo.local/a",
                     tool="http_request")
    out = _case(case_id="RC-002", target="outro.local",
                endpoint="https://outro.local/a", tool="http_request")
    sc = apply_retest_scope([in_scope, out], Scope(["alvo.local"]))
    assert sc.allowed_ids == ["RC-001"]
    assert sc.blocked_ids == ["RC-002"]
    assert "allowlist" in sc.blocked[0]["reason"]


def test_escopo_denylist_tem_precedencia():
    case = _case(target="prod.alvo.local", tool="http_request")
    sc = apply_retest_scope([case], Scope(["alvo.local"],
                                          deny_entries=["prod.alvo.local"]))
    assert sc.allowed == []
    assert "denylist" in sc.blocked[0]["reason"]


def test_caso_sem_alvo_bloqueado_por_padrao():
    case = _case(tool="nmap_scan", title="sem alvo")
    sc = apply_retest_scope([case], Scope(["alvo.local"]))
    assert sc.allowed == []
    assert "sem alvo" in sc.blocked[0]["reason"]


def test_allow_discovery_aceita_caso_sem_alvo():
    case = _case(tool="nmap_scan", title="sem alvo")
    sc = apply_retest_scope([case], Scope(["alvo.local"]), allow_discovery=True)
    assert sc.allowed_ids == ["RC-001"]
    assert sc.notes


def test_evento_de_auditoria_de_escopo_tem_source_retest():
    sc = apply_retest_scope([_case(target="alvo.local", tool="http_request")],
                            Scope(["alvo.local"]))
    ev = sc.audit_event()
    assert ev["source"] == "retest"
    assert ev["allowed"] == ["RC-001"]


# --------------------------------------------------------------------------- #
# 5) Runner (P5.5) + relatorio (P5.6)
def _fake_executor(outputs):
    def _run(command: str):
        for marker, out in outputs.items():
            if marker in command:
                return {"status": "ok", "output": out, "command": command}
        return {"status": "ok", "output": "", "command": command}
    return _run


CRED_AUTO = {"safe": "auto", "caution": "auto", "blocked": "never"}


def test_runner_ponta_a_ponta_grava_artefatos(tmp_path: Path):
    outputs = {
        "api/item": "SQL syntax error near 'OR 1=1'",
        "busca": "entrada filtrada, sem reflexao",
    }
    out = run_retest(MARKDOWN, tmp_path, scope=Scope(["alvo.local"]),
                     executor=_fake_executor(outputs),
                     guard=Guard(Scope(["alvo.local"])),
                     risk_policy=CRED_AUTO, started="2026-01-01T00:00:00")
    assert out.summary["total"] == 2          # o caso 3 fica insuficiente
    assert out.summary["persiste"] == 1
    assert out.summary["corrigido"] == 1
    assert Path(out.report_path).exists()
    assert Path(out.results_path).exists()
    data = json.loads(Path(out.results_path).read_text(encoding="utf-8"))
    assert data["schema"] == "pentagent.retest-run/1"
    assert data["prior"]["total"] == 3
    assert len(data["prior"]["sha256"]) == 64
    # caso insuficiente nunca e executado
    assert data["summary"]["not_retested"] == [{"case_id": "RC-003",
                                                "missing": ["target"]}]


def test_runner_auditoria_registra_reteste_e_escopo(tmp_path: Path):
    run_retest(MARKDOWN, tmp_path, scope=Scope(["alvo.local"]),
               executor=_fake_executor({"api/item": "SQL syntax error near"}),
               risk_policy=CRED_AUTO)
    events = [json.loads(line) for line in
              (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()]
    names = [e["event"] for e in events]
    msgs = [e.get("msg") for e in events if e["event"] == "lifecycle"]
    assert "retest_start" in msgs and "retest_end" in msgs
    assert "retest_case" in names
    scope_ev = [e for e in events if e["event"] == "scope_change"]
    assert scope_ev and scope_ev[0]["source"] == "retest"
    executed = [e for e in events if e["event"] == "executed"]
    assert executed and executed[0]["phase"] == "retest"


def test_runner_sem_executor_e_inconclusivo(tmp_path: Path):
    out = run_retest(MARKDOWN, tmp_path, scope=Scope(["alvo.local"]),
                     executor=None, risk_policy=RISK_AUTO)
    assert out.summary["inconclusivo"] == 2
    assert out.summary["persiste"] == 0
    assert out.summary["corrigido"] == 0
    assert all("executor" in r.reason for r in out.results)


def test_runner_caution_negada_pelo_hitl_vira_inconclusiva(tmp_path: Path):
    # sqlmap_run e 'caution': com policy caution=never o HITL nega e o achado
    # NAO pode ser reportado como corrigido.
    out = run_retest(MARKDOWN, tmp_path, scope=Scope(["alvo.local"]),
                     executor=_fake_executor({"api/item": "SQL syntax error"}),
                     guard=Guard(Scope(["alvo.local"])),
                     risk_policy=RISK_AUTO)
    denied = [r for r in out.results if "guard/HITL negou" in r.reason]
    assert denied and denied[0].decision == INCONCLUSIVO
    assert out.summary["corrigido"] == 0


def test_runner_guard_bloqueia_alvo_fora_da_allowlist(tmp_path: Path):
    # apply_retest_scope sem escopo deixa passar; o Guard e a ultima barreira.
    out = run_retest(JSON_REPORT, tmp_path, scope=None,
                     executor=_fake_executor({"/redir": "//evil.example"}),
                     guard=Guard(Scope(["outro.host"])),
                     risk_policy=RISK_AUTO)
    blocked = [r for r in out.results if "guard/HITL negou" in r.reason]
    assert blocked, "o Guard deveria ter bloqueado o alvo fora do escopo"
    assert all(r.decision == INCONCLUSIVO for r in blocked)


def test_runner_executor_que_falha_nao_vira_corrigido(tmp_path: Path):
    def _boom(command: str):
        raise RuntimeError("explosao controlada")
    out = run_retest(MARKDOWN, tmp_path, scope=Scope(["alvo.local"]),
                     executor=_boom, risk_policy=RISK_AUTO)
    assert out.summary["corrigido"] == 0
    assert out.summary["inconclusivo"] == 2


def test_relatorio_separa_decisoes_e_carrega_hashes(tmp_path: Path):
    out = run_retest(MARKDOWN, tmp_path, scope=Scope(["alvo.local"]),
                     executor=_fake_executor({
                         "api/item": "SQL syntax error near 'OR 1=1'",
                         "busca": "sem reflexao"}),
                     risk_policy=RISK_AUTO, started="2026-01-01T00:00:00",
                     finished="2026-01-01T00:05:00")
    md = Path(out.report_path).read_text(encoding="utf-8")
    assert "Achados que PERSISTEM" in md
    assert "Achados CORRIGIDOS" in md
    assert "Achados INCONCLUSIVOS" in md
    assert out.prior.sha256 in md
    assert "FAIL-CLOSED" in md
    assert "| Bloqueados por escopo |" in md
