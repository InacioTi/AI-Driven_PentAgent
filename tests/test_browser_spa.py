"""
Fase 6 - Navegador opcional + backend de SPA (fixture no lab).

Cobre o segundo criterio de aceite da Fase 6 do ROADMAP:

  "teste com app SPA (fixture) passa" -- o lab agora expoe /app (casca HTML +
   /static/app.js), POST /api/login (JSON -> Set-Cookie) e GET /api/data
   (exige o cookie de sessao).

Estrategia:
  - o backend 'static' (fallback DETERMINISTICO, sem Chromium) baixa a casca e
    extrai as rotas de API embutidas no JavaScript;
  - ``browser_login`` (static) cai no endpoint JSON de login e captura o cookie
    de sessao; ``http_request`` reusa a sessao e acessa /api/data;
  - o backend 'playwright' e OPCIONAL: quando ausente, o agente DEGRADA para
    'static' e informa no resultado (nunca falha silenciosamente).

Blocos testados:
  1. extracao de rotas de API (unitaria);
  2. render estatico + ``browser`` (CLI/parse);
  3. ``browser_login`` (static): sucesso, falha, credenciais ausentes;
  4. reuso da sessao por ``http_request`` + CONTROLE sem sessao (401);
  5. guard: ``browser`` = SAFE, ``browser_login`` = CAUTION;
  6. grafo do alvo: rotas viram endpoints, login vira sessao/credencial;
  7. E2E deterministico (provider mock) com aprovacao automatica de CAUTION.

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
from pentagent.safety.guard import CAUTION, SAFE, Guard
from pentagent.safety.scope import Scope
from pentagent.tools.browser import (backend_note, browser_cli, browser_login_cli,
                                     extract_api_routes, parse_browser,
                                     parse_browser_login, playwright_available,
                                     resolve_backend, static_render)
from pentagent.tools.http import http_request
from pentagent.tools.session import SESSION

PROJECT_ROOT = Path(__file__).resolve().parent.parent


# --------------------------------------------------------------------------- #
# Fixtures
@pytest.fixture(autouse=True)
def _static_backend(monkeypatch):
    """Backend 'static' deterministico + store de sessao limpo por teste.

    (O Playwright e opcional; forcar 'static' mantem os testes reprodutiveis em
    qualquer host, inclusive VPS sem Chromium.)
    """
    monkeypatch.setenv("PENTAGENT_BROWSER", "static")
    SESSION.clear()
    yield
    SESSION.clear()


@pytest.fixture()
def lab_url(tmp_path):
    """Lab vulneravel em thread (porta efemera, somente 127.0.0.1)."""
    spec = importlib.util.spec_from_file_location(
        "labapp_spa", PROJECT_ROOT / "lab" / "app.py")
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
# 1) Extracao de rotas de API (unitaria)
def test_extract_api_routes_js():
    js = """
    const API_LOGIN = '/api/login';
    fetch('/api/data', {credentials: 'include'});
    axios.get('/rest/users');
    xhr.open('POST', 'https://outro.site/externo');
    window.location = '/dashboard';
    """
    routes = extract_api_routes(js, "http://alvo:1/app")
    assert "http://alvo:1/api/login" in routes
    assert "http://alvo:1/api/data" in routes
    assert "http://alvo:1/rest/users" in routes
    # chamadas para terceiros sao ignoradas (mesma-origem apenas)
    assert all("outro.site" not in r for r in routes)


def test_extract_api_routes_dedup():
    js = "fetch('/api/x'); fetch('/api/x');"
    assert extract_api_routes(js, "http://a:1/").count("http://a:1/api/x") == 1


# --------------------------------------------------------------------------- #
# 2) Render estatico + ferramenta 'browser'
def test_static_render_extrai_rotas_do_lab(lab_url):
    data = static_render(f"{lab_url}/app")
    assert data["status"] == 200
    assert data["title"] == "CorpApp SPA"
    assert any(r.endswith("/api/login") for r in data["routes"])
    assert any(r.endswith("/api/data") for r in data["routes"])


def test_browser_cli_saida_estavel(lab_url):
    out = browser_cli(f"{lab_url}/app")
    assert f"browser: url={lab_url}/app backend=static" in out
    assert "status: HTTP 200" in out
    assert "titulo: CorpApp SPA" in out
    assert "/api/login" in out and "/api/data" in out


def test_parse_browser(lab_url):
    parsed = parse_browser(browser_cli(f"{lab_url}/app"))
    assert parsed["url"] == f"{lab_url}/app"
    assert parsed["backend"] == "static"
    assert parsed["status"] == 200
    assert parsed["title"] == "CorpApp SPA"
    assert any(r.endswith("/api/login") for r in parsed["routes"])


def test_browser_url_sem_esquema():
    assert "[erro] URL sem esquema" in browser_cli("alvo.com/app")


# --------------------------------------------------------------------------- #
# 3) browser_login (backend static)
def test_browser_login_static_api_ok(lab_url):
    out = browser_login_cli(f"{lab_url}/app --user admin --pass admin")
    assert "login: OK" in out
    assert "sessao=admin_ok" in out
    assert "backend=static" in out
    assert "modo=static-api" in out
    # sessao registrada no store para reuso
    assert SESSION.cookies_for(lab_url).get("sessao") == "admin_ok"


def test_browser_login_check_acesso_autenticado(lab_url):
    out = browser_login_cli(
        f"{lab_url}/app --user admin --pass admin --check {lab_url}/api/data")
    assert "login: OK" in out
    assert f"check: {lab_url}/api/data -> HTTP 200" in out
    parsed = parse_browser_login(out)
    assert parsed["login"] == "OK"
    assert parsed["status"] == 200


def test_browser_login_credenciais_erradas(lab_url):
    out = browser_login_cli(f"{lab_url}/app --user admin --pass errada")
    assert "login: FALHOU" in out
    assert SESSION.cookies_for(lab_url) == {}


def test_browser_login_sem_credenciais(lab_url):
    out = browser_login_cli(f"{lab_url}/app --user admin")
    assert "informe --user e --pass" in out


def test_parse_browser_login(lab_url):
    out = browser_login_cli(
        f"{lab_url}/app --user admin --pass admin --check {lab_url}/api/data")
    parsed = parse_browser_login(out)
    assert parsed["url"] == f"{lab_url}/app"
    assert parsed["username"] == "admin"
    assert parsed["cookies"].get("sessao") == "admin_ok"
    assert parsed["login"] == "OK"


# --------------------------------------------------------------------------- #
# 4) Reuso da sessao + CONTROLE (sem sessao -> 401)
def test_api_data_sem_sessao_401(lab_url):
    """CONTROLE: sem login, /api/data responde 401 (nao autenticado)."""
    out = http_request("GET", f"{lab_url}/api/data")
    assert "HTTP 401" in out
    assert "spa-api-autenticada" not in out


def test_api_data_com_sessao_reusada(lab_url):
    """APOS login, o cookie da sessao e injetado e /api/data responde 200."""
    assert "login: OK" in browser_login_cli(f"{lab_url}/app --user admin --pass admin")
    out = http_request("GET", f"{lab_url}/api/data")
    assert "HTTP 200" in out
    assert "FLAG-LAB{spa-api-autenticada}" in out


# --------------------------------------------------------------------------- #
# 5) Guard: browser = SAFE; browser_login = CAUTION
def test_guard_browser_e_safe(lab_url):
    g = Guard(Scope([lab_url]))
    d = g.evaluate(f"browser {lab_url}/app")
    assert d.verdict == SAFE
    assert d.approved is False


def test_guard_browser_login_e_caution(lab_url):
    g = Guard(Scope([lab_url]))
    d = g.evaluate(f"browser_login {lab_url}/app --user admin --pass admin")
    assert d.verdict == CAUTION
    assert d.approved is False


# --------------------------------------------------------------------------- #
# 6) Grafo do alvo (ingestao)
def test_graph_ingest_browser_rotas(lab_url):
    parsed = parse_browser(browser_cli(f"{lab_url}/app"))
    g = TargetGraph()
    added = g.ingest("browser", parsed, f"browser {lab_url}/app")
    assert added["endpoints"] >= 2
    assert any(u.endswith("/api/login") for u in g.endpoints)


def test_graph_ingest_browser_login_sessao(lab_url):
    out = browser_login_cli(f"{lab_url}/app --user admin --pass admin")
    parsed = parse_browser_login(out)
    g = TargetGraph()
    added = g.ingest("browser_login", parsed, f"browser_login {lab_url}/app")
    assert added["sessions"] == 1
    assert added["credentials"] == 1
    assert g.session_headers(lab_url) == {"Cookie": "sessao=admin_ok"}
    # idempotente
    again = g.ingest("browser_login", parsed, "")
    assert again["sessions"] == 0


# --------------------------------------------------------------------------- #
# 7) Backend opcional (playwright) - degradacao explicita
def test_backend_degradacao_quando_playwright_ausente(monkeypatch):
    monkeypatch.setenv("PENTAGENT_BROWSER", "playwright")
    if playwright_available():
        pytest.skip("playwright instalado: backend real disponivel")
    assert resolve_backend() == "static"
    note = backend_note()
    assert "playwright nao instalado" in note
    assert "playwright install" in note


def test_resolve_backend_auto():
    # 'static' forcado pela fixture autouse
    assert resolve_backend() == "static"


# --------------------------------------------------------------------------- #
# 8) E2E deterministico: recon SPA -> login na API -> recurso autenticado
def build_spa_playbook(base: str) -> list:
    return [
        {"role": "supervisor", "response": json.dumps(
            {"action": "task", "phase": "recon",
             "objective": f"Renderizar a SPA e descobrir as rotas de API em {base}/app"})},
        {"role": "executor", "response": json.dumps(
            {"tool": "browser", "command": f"browser {base}/app",
             "rationale": "SPA: extrair rotas de API do JavaScript",
             "expected_evidence": "rotas /api/login e /api/data"})},
        {"role": "supervisor", "response": json.dumps(
            {"action": "task", "phase": "test",
             "objective": f"Autenticar no endpoint JSON da SPA em {base}/api/login"})},
        {"role": "executor", "response": json.dumps(
            {"tool": "browser_login",
             "command": (f"browser_login {base}/app --user admin --pass admin "
                         f"--check {base}/api/data"),
             "rationale": "credenciais-padrao admin/admin na API de login",
             "expected_evidence": "Set-Cookie de sessao e /api/data acessivel"})},
        {"role": "supervisor", "response": json.dumps(
            {"action": "task", "phase": "test",
             "objective": "Acessar o recurso autenticado reusando a sessao"})},
        {"role": "executor", "response": json.dumps(
            {"tool": "http_request",
             "command": f"http_request GET {base}/api/data",
             "rationale": "reuso do cookie de sessao persistido",
             "expected_evidence": "JSON autenticado com a flag"})},
        {"role": "supervisor", "response": '{"action":"update_findings"}'},
        {"role": "executor", "response": json.dumps([
            {"title": "API da SPA acessivel com credenciais-padrao (admin/admin)",
             "severity": "High", "target": f"{base}/api/login", "phase": "test",
             "description": "POST /api/login com admin/admin concede sessao via "
                            "Set-Cookie; /api/data fica acessivel.",
             "evidence": "browser_login static-api -> login: OK, cookie "
                         "sessao=admin_ok; GET /api/data com sessao retorna 200 "
                         "com FLAG-LAB{spa-api-autenticada} (sem sessao: 401).",
             "remediation": "Senha forte, MFA, rate-limit e tokens de curta duracao.",
             "status": "confirmado"}]),
        },
        {"role": "supervisor", "response": '{"action":"done"}'},
        # consumido pela sintese final (apos o run terminar)
        {"role": "synth", "response": "[]"},
    ]


def test_e2e_spa_recon_login_e_recurso_autenticado(lab_url, tmp_path):
    base = lab_url
    cfg = RunConfig(
        targets=[base], scope_entries=[base], provider="mock", model="mock",
        mode="auto", auto_yes=True, max_steps=8, runs_dir=tmp_path,
        run_id="e2e-spa",
    )
    orch = Orchestrator(cfg, llm=MockClient(playbook=build_spa_playbook(base)))
    state = orch.run()
    assert state.done is True

    # 1) recon: browser rodou e as rotas foram citadas
    browsed = [h for h in state.history
               if str(h.get("command", "")).startswith("browser ")]
    assert browsed and "/api/login" in browsed[0]["digest"]

    # 2) login na API da SPA (CAUTION aprovado por --yes)
    logins = [h for h in state.history
              if str(h.get("command", "")).startswith("browser_login")]
    assert logins and "login: OK" in logins[0]["digest"]
    assert "sessao=admin_ok" in logins[0]["digest"]

    # 3) recurso autenticado reusando a sessao
    authed = [h for h in state.history
              if str(h.get("command", "")).startswith("http_request")]
    assert authed and "FLAG-LAB{spa-api-autenticada}" in authed[0]["digest"]

    # 4) memoria estruturada: sessao + endpoints persistidos
    assert state.graph.session_headers(base) == {"Cookie": "sessao=admin_ok"}
    assert any(u.endswith("/api/login") for u in state.graph.endpoints)
    saved = json.loads((orch.run_dir / "state.json").read_text(encoding="utf-8"))
    assert saved["graph"]["sessions"][base]["cookies"]["sessao"] == "admin_ok"

    # 5) auditoria: graph_update de browser (endpoints) e browser_login (sessao)
    events = AuditLog(orch.run_dir).read_all()
    gup = {e.get("tool"): e for e in events if e.get("event") == "graph_update"}
    assert gup.get("browser", {}).get("endpoints", 0) >= 1
    assert gup.get("browser_login", {}).get("sessions") == 1
    assert any(e.get("event") == "guard" and e.get("verdict") == CAUTION
               and e.get("approved") is True for e in events)


def test_e2e_browser_login_negado_sem_auto_yes(lab_url, tmp_path):
    """Sem --yes, CAUTION nao e aprovado: nenhuma credencial e submetida."""
    base = lab_url
    cfg = RunConfig(
        targets=[base], scope_entries=[base], provider="mock", model="mock",
        mode="auto", auto_yes=False, max_steps=4, runs_dir=tmp_path,
        run_id="e2e-spa-no",
    )
    orch = Orchestrator(cfg, llm=MockClient(playbook=build_spa_playbook(base)))
    state = orch.run()

    assert not state.graph.sessions
    logins = [h for h in state.history
              if str(h.get("command", "")).startswith("browser_login")]
    assert logins and logins[0]["status"] in ("dry_run", "bloqueado", "negado")
    assert "login: OK" not in logins[0]["digest"]
    events = AuditLog(orch.run_dir).read_all()
    guard = [e for e in events if e.get("event") == "guard"
             and e.get("verdict") == CAUTION]
    assert guard and guard[0]["approved"] is False
    assert not [e for e in events if e.get("event") == "executed"
                and str(e.get("tool", "")).startswith("browser_login")]
