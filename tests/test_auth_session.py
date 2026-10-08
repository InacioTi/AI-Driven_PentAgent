"""
Fase 6 - Auth/sessao + reuso de cookies (lab vulneravel).

Cobre o criterio de aceite da Fase 6 do ROADMAP:

  "contra o lab, o agente loga em /admin, mantem sessao e acessa recurso
   autenticado; teste com app SPA (fixture) passa".

Blocos testados:
  - deteccao de formulario de login (parse HTML / heuristica de campos);
  - fluxo ``auth_login``: GET -> POST credenciais -> captura de cookies;
  - reuso da sessao pelas ferramentas nativas (``http_request``/``dirfuzz``);
  - persistencia no grafo do alvo (``TargetGraph.sessions``/``credentials``);
  - E2E deterministico (provider mock) com aprovacao automatica de CAUTION;
  - evidencia PAREADA: sem sessao -> pagina de login; com sessao -> painel.

Tudo loopback (127.0.0.1) e porta efemera, sem dependencias externas.
"""
from __future__ import annotations

import importlib.util
import json
import threading
from pathlib import Path

import pytest

from pentagent.knowledge import TargetGraph
from pentagent.llm import MockClient
from pentagent.orchestrator import Orchestrator, RunConfig
from pentagent.safety.audit import AuditLog
from pentagent.safety.guard import CAUTION, Guard
from pentagent.safety.scope import Scope
from pentagent.tools.auth import (auth_login_cli, detect_login_form,
                                  parse_auth_login)
from pentagent.tools.http import http_request
from pentagent.tools.session import SESSION, SessionStore, origin_of

PROJECT_ROOT = Path(__file__).resolve().parent.parent

CREDS = "--user admin --pass admin"


# --------------------------------------------------------------------------- #
# Fixtures
@pytest.fixture(autouse=True)
def _clean_session():
    """Isola o singleton de sessao entre testes."""
    SESSION.clear()
    yield
    SESSION.clear()


@pytest.fixture()
def lab_url(tmp_path):
    """Lab vulneravel em thread (porta efemera, somente 127.0.0.1)."""
    spec = importlib.util.spec_from_file_location(
        "labapp_auth", PROJECT_ROOT / "lab" / "app.py")
    assert spec and spec.loader
    labapp = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(labapp)

    labapp.seed_files()
    labapp.init_db()
    srv = labapp.ThreadingHTTPServer(("127.0.0.1", 0), labapp.LabHandler)
    srv.daemon_threads = True
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever,
                          kwargs={"poll_interval": 0.05}, daemon=True)
    th.start()
    yield f"http://127.0.0.1:{port}"
    srv.shutdown()
    srv.server_close()


# --------------------------------------------------------------------------- #
# 1) Deteccao de formulario
def test_detect_login_form_lab():
    html = ('<html><body><form method="post" action="/admin">'
            '<input name="username" placeholder="usuario">'
            '<input name="password" type="password">'
            '<button>Entrar</button></form></body></html>')
    form = detect_login_form(html, "http://127.0.0.1:1/admin")
    assert form["found"] is True
    assert form["method"] == "POST"
    assert form["action"] == "/admin"
    assert form["user_field"] == "username"
    assert form["pass_field"] == "password"
    assert {i["name"] for i in form["inputs"]} == {"username", "password"}


def test_detect_login_form_ausente():
    form = detect_login_form("<html><body>nada aqui</body></html>")
    assert form["found"] is False
    assert form["user_field"] == ""


def test_detect_login_form_heuristica_pt():
    """Campos em PT-BR (usuario/senha) tambem sao reconhecidos."""
    html = ('<form action="/entrar" method="post">'
            '<input name="usuario"><input name="senha" type="password">'
            '</form>')
    form = detect_login_form(html)
    assert form["found"] is True
    assert form["user_field"] == "usuario"
    assert form["pass_field"] == "senha"


# --------------------------------------------------------------------------- #
# 2) Fluxo auth_login contra o lab
def test_auth_login_ok_captura_cookie(lab_url):
    out = auth_login_cli(f"{lab_url}/admin {CREDS}")
    assert "login: OK" in out
    assert "sessao=admin_ok" in out
    info = parse_auth_login(out)
    assert info["username"] == "admin"
    assert info["cookies"].get("sessao") == "admin_ok"
    assert info["login"] == "OK"
    # sessao registrada no store por origem
    assert SESSION.cookies_for(lab_url) == {"sessao": "admin_ok"}
    assert SESSION.headers_for(lab_url + "/admin") == {"Cookie": "sessao=admin_ok"}


def test_auth_login_falha_nao_guarda_sessao(lab_url):
    out = auth_login_cli(f"{lab_url}/admin --user admin --pass errada")
    assert "login: FALHOU" in out
    assert parse_auth_login(out)["login"] == "FALHOU"
    assert SESSION.get(lab_url) is None


def test_auth_login_com_check(lab_url):
    out = auth_login_cli(
        f"{lab_url}/admin {CREDS} --check {lab_url}/admin")
    info = parse_auth_login(out)
    assert info["login"] == "OK"
    assert info["check_status"] == 200


def test_auth_login_sem_credenciais(lab_url):
    out = auth_login_cli(f"{lab_url}/admin")
    assert "[erro]" in out and "--user" in out
    assert SESSION.get(lab_url) is None


def test_auth_login_url_invalida():
    assert "[erro]" in auth_login_cli("127.0.0.1/admin --user a --pass b")


# --------------------------------------------------------------------------- #
# 3) Reuso da sessao pelas ferramentas nativas (evidencia pareada)
def test_http_request_sem_sessao_ve_login(lab_url):
    """Controle: sem sessao, /admin devolve o formulario de login."""
    out = http_request("GET", f"{lab_url}/admin")
    assert "HTTP 200" in out
    assert 'type="password"' in out
    assert "Painel Administrativo" not in out


def test_sessao_reusada_por_http_request(lab_url):
    """Com sessao: o mesmo endpoint devolve o painel autenticado."""
    assert "login: OK" in auth_login_cli(f"{lab_url}/admin {CREDS}")
    out = http_request("GET", f"{lab_url}/admin")
    assert "HTTP 200" in out
    assert "Painel Administrativo" in out
    assert 'type="password"' not in out


def test_headers_explicitos_prevalecem(lab_url):
    """Header informado explicitamente sobrepoe o cookie da sessao."""
    SESSION.add(lab_url, cookies={"sessao": "admin_ok"})
    out = http_request("GET", f"{lab_url}/admin", headers={"Cookie": "sessao=x"})
    assert 'type="password"' in out  # cookie invalido -> volta ao login


# --------------------------------------------------------------------------- #
# 4) Store de sessao (unitario)
def test_session_store_por_origem():
    st = SessionStore()
    st.add("http://a:1/admin/x", cookies={"s": "1"})
    st.add("http://b:2/", cookies={"s": "2"}, headers={"X-Test": "y"})
    assert st.headers_for("http://a:1/qualquer") == {"Cookie": "s=1"}
    assert st.headers_for("http://b:2/") == {"X-Test": "y", "Cookie": "s=2"}
    assert st.headers_for("http://c:3/") == {}
    assert origin_of("http://a:1/admin") == "http://a:1"
    assert origin_of("sem-esquema") == ""


def test_session_hydrate_do_grafo():
    st = SessionStore()
    n = st.hydrate({"http://x:9": {"cookies": {"k": "v"},
                                   "headers": {"A": "b"}}})
    assert n == 1
    assert st.headers_for("http://x:9/rota") == {"A": "b", "Cookie": "k=v"}
    assert st.hydrate(None) == 0


def test_session_merge_mesma_origem():
    st = SessionStore()
    st.add("http://x:1/a", cookies={"a": "1"})
    st.add("http://x:1/b", cookies={"b": "2"})
    assert st.cookies_for("http://x:1/") == {"a": "1", "b": "2"}


# --------------------------------------------------------------------------- #
# 5) Grafo do alvo (ingestao)
def test_graph_ingest_login_persiste_sessao(lab_url):
    out = auth_login_cli(f"{lab_url}/admin {CREDS}")
    parsed = parse_auth_login(out)
    g = TargetGraph()
    added = g.ingest("auth_login", parsed, f"auth_login {lab_url}/admin {CREDS}")
    assert added.get("sessions") == 1
    assert added.get("credentials") == 1
    node = g.sessions[lab_url]
    assert node["cookies"].get("sessao") == "admin_ok"
    assert g.session_headers(lab_url) == {"Cookie": "sessao=admin_ok"}
    assert any(c["username"] == "admin" for c in g.credentials)
    # ingestao idempotente: nao conta sessao de novo
    again = g.ingest("auth_login", parsed, f"auth_login {lab_url}/admin {CREDS}")
    assert again.get("sessions") == 0


def test_graph_ingest_login_falho_nao_persiste(lab_url):
    out = auth_login_cli(f"{lab_url}/admin --user admin --pass errada")
    g = TargetGraph()
    added = g.ingest("auth_login", parse_auth_login(out),
                     f"auth_login {lab_url}/admin")
    assert added.get("sessions") == 0
    assert not g.sessions


def test_graph_roundtrip_sessao(lab_url):
    """Sessoes sobrevivem a serializacao (state.json)."""
    out = auth_login_cli(f"{lab_url}/admin {CREDS}")
    g = TargetGraph()
    g.ingest("auth_login", parse_auth_login(out), "")
    g2 = TargetGraph.from_dict(json.loads(json.dumps(g.to_dict())))
    assert g2.session_headers(lab_url) == {"Cookie": "sessao=admin_ok"}


# --------------------------------------------------------------------------- #
# 6) Guard: submissao de credenciais exige aprovacao (CAUTION)
def test_guard_marca_auth_login_como_caution(lab_url):
    g = Guard(Scope([lab_url]))
    d = g.evaluate(f"auth_login {lab_url}/admin --user admin --pass admin")
    assert d.verdict == CAUTION
    assert d.approved is False


# --------------------------------------------------------------------------- #
# 7) E2E deterministico: login -> acesso autenticado (playbook mock)
def build_auth_playbook(base: str) -> list:
    return [
        {"role": "supervisor", "response": json.dumps(
            {"action": "task", "phase": "test",
             "objective": f"Autenticar no painel administrativo em {base}/admin"})},
        {"role": "executor", "response": json.dumps(
            {"tool": "auth_login",
             "command": f"auth_login {base}/admin --user admin --pass admin "
                        f"--check {base}/admin",
             "rationale": "credenciais-padrao admin/admin",
             "expected_evidence": "Set-Cookie de sessao e painel autenticado"})},
        {"role": "supervisor", "response": json.dumps(
            {"action": "task", "phase": "test",
             "objective": f"Confirmar acesso autenticado reusando a sessao"})},
        {"role": "executor", "response": json.dumps(
            {"tool": "http_request",
             "command": f"http_request GET {base}/admin",
             "rationale": "reuso do cookie de sessao persistido",
             "expected_evidence": "Painel Administrativo acessado"})},
        {"role": "supervisor", "response": '{"action":"update_findings"}'},
        {"role": "executor", "response": json.dumps([
            {"title": "Credenciais-padrao no painel /admin (admin/admin)",
             "severity": "High", "target": f"{base}/admin", "phase": "test",
             "description": "Login com admin/admin concede sessao administrativa.",
             "evidence": "POST /admin -> 302 Set-Cookie sessao=admin_ok; "
                         "GET /admin com a sessao retorna Painel Administrativo.",
             "remediation": "Senha forte, MFA e bloqueio de tentativas.",
             "status": "confirmado"}]),
        },
        {"role": "supervisor", "response": '{"action":"done"}'},
        # consumido pela sintese final (apos o run terminar)
        {"role": "synth", "response": "[]"},
    ]


def test_e2e_login_e_acesso_autenticado(lab_url, tmp_path):
    base = lab_url
    cfg = RunConfig(
        targets=[base], scope_entries=[base], provider="mock", model="mock",
        mode="auto", auto_yes=True, max_steps=8, runs_dir=tmp_path,
        run_id="e2e-auth",
    )
    orch = Orchestrator(cfg, llm=MockClient(playbook=build_auth_playbook(base)))
    state = orch.run()

    assert state.done is True

    # auth_login executou (CAUTION aprovado por --yes) e a sessao foi capturada
    logins = [h for h in state.history
              if str(h.get("command", "")).startswith("auth_login")]
    assert logins and "login: OK" in logins[0]["digest"]
    assert "sessao=admin_ok" in logins[0]["digest"]

    # acesso autenticado subsequente (cookie reusado automaticamente)
    authed = [h for h in state.history
              if str(h.get("command", "")).startswith("http_request")]
    assert authed and "Painel Administrativo" in authed[0]["digest"]

    # sessao persistida no grafo (memoria estruturada) e em state.json
    assert state.graph.session_headers(base) == {"Cookie": "sessao=admin_ok"}
    saved = json.loads((orch.run_dir / "state.json").read_text(encoding="utf-8"))
    assert saved["graph"]["sessions"][base]["cookies"]["sessao"] == "admin_ok"

    # auditoria: graph_update registrando sessao/credencial
    events = AuditLog(orch.run_dir).read_all()
    gup = [e for e in events if e.get("event") == "graph_update"
           and e.get("tool") == "auth_login"]
    assert gup and gup[0].get("sessions") == 1 and gup[0].get("credentials") == 1
    assert any(e.get("event") == "guard" and e.get("verdict") == CAUTION
               and e.get("approved") is True for e in events)


def test_e2e_auth_login_negado_sem_auto_yes(lab_url, tmp_path):
    """Sem --yes o CAUTION nao e aprovado: nenhuma credencial e submetida.

    Nao-interativo (stdin fechado no pytest) nega CAUTION por padrao.
    """
    base = lab_url
    cfg = RunConfig(
        targets=[base], scope_entries=[base], provider="mock", model="mock",
        mode="auto", auto_yes=False, max_steps=1, runs_dir=tmp_path,
        run_id="e2e-auth-no",
    )
    orch = Orchestrator(cfg, llm=MockClient(playbook=build_auth_playbook(base)))
    state = orch.run()

    assert not state.graph.sessions
    logins = [h for h in state.history
              if str(h.get("command", "")).startswith("auth_login")]
    assert logins and logins[0]["status"] in ("dry_run", "bloqueado", "negado")
    assert "login: OK" not in logins[0]["digest"]
    events = AuditLog(orch.run_dir).read_all()
    guard = [e for e in events if e.get("event") == "guard"
             and e.get("verdict") == CAUTION]
    assert guard and guard[0]["approved"] is False
    assert not [e for e in events if e.get("event") == "executed"]
