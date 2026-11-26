"""
Fase 25 - viewer web com lancamento de run (`--launch-ui`).

E a UNICA rota do viewer que inicia uma acao ofensiva NOVA (`pentagent
run`), em vez de so ler ou aprovar algo que o agente ja pediu - por isso e
o ponto mais parecido com o padrao que tornou o ARTEX perigoso (FBI
FLASH-20261113-001). Cobre as mitigacoes deliberadas:

  1. `--launch-ui` exige `--password` SEMPRE, mesmo em bind loopback;
  2. liga `--hitl-ui` automaticamente - nenhum CAUTION e auto-aprovado;
  3. nunca aceita `--yes`/auto-aprovacao vindo do formulario;
  4. alvo/tipo/escopo viram `--flag=valor` (forma com `=`) - um valor
     comecando com `-` nunca vira uma flag adicional do CLI;
  5. com `launch_enabled=False` (o padrao), as duas rotas continuam
     fechadas (403) e o viewer segue 100% read-only como sempre foi.
"""
from __future__ import annotations

import threading
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import pytest

from pentagent.reporting.viewer import (ViewerError, _build_launch_argv,
                                        build_server, launch_run)


@pytest.fixture()
def runs_dir(tmp_path: Path) -> Path:
    rd = tmp_path / "runs"
    rd.mkdir()
    return rd


@pytest.fixture()
def server_launch(runs_dir: Path, monkeypatch):
    chamadas = []

    class _FakeProc:
        pid = 4242

    def _fake_popen(argv, **kwargs):
        chamadas.append({"argv": argv, "kwargs": kwargs})
        return _FakeProc()

    monkeypatch.setattr("pentagent.reporting.viewer.subprocess.Popen", _fake_popen)

    srv, host = build_server(runs_dir=runs_dir, host="127.0.0.1", port=0,
                             username="op", password="s3gredo",
                             launch_enabled=True)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        yield f"http://127.0.0.1:{port}", runs_dir, chamadas
    finally:
        srv.shutdown()
        srv.server_close()


def _get(url: str, headers=None):
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def _post(url: str, fields: dict, headers=None):
    data = urllib.parse.urlencode(fields, doseq=True).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST",
                                 headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode("utf-8", "replace"), r.geturl()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace"), getattr(e, "url", None)


def _basic(user: str, pw: str) -> dict:
    import base64
    tok = base64.b64encode(f"{user}:{pw}".encode()).decode()
    return {"Authorization": f"Basic {tok}"}


# --------------------------------------------------------------------------- #
# build_server - exigencias de seguranca na configuracao
def test_build_server_launch_sem_password_falha_mesmo_em_loopback(runs_dir):
    with pytest.raises(ViewerError, match="--launch-ui"):
        build_server(runs_dir=runs_dir, host="127.0.0.1", port=0,
                     launch_enabled=True)


def test_build_server_launch_liga_hitl_automaticamente(runs_dir):
    srv, _ = build_server(runs_dir=runs_dir, host="127.0.0.1", port=0,
                          username="op", password="t", launch_enabled=True)
    try:
        assert srv.RequestHandlerClass.hitl_enabled is True
        assert srv.RequestHandlerClass.launch_enabled is True
    finally:
        srv.server_close()


def test_build_server_sem_launch_nao_exige_password_em_loopback(runs_dir):
    srv, _ = build_server(runs_dir=runs_dir, host="127.0.0.1", port=0)
    try:
        assert srv.RequestHandlerClass.launch_enabled is False
        assert srv.RequestHandlerClass.hitl_enabled is False
    finally:
        srv.server_close()


# --------------------------------------------------------------------------- #
# _build_launch_argv - mitigacao de injecao de argumento
def test_build_launch_argv_usa_forma_com_igual_para_todo_valor_do_operador():
    argv, err = _build_launch_argv(
        {"targets": ["https://alvo.local"], "type": ["web"],
         "scope": ["alvo.local"], "engagement": ["eng-1"]},
        "run-x")
    assert err is None
    assert "--target=https://alvo.local" in argv
    assert "--type=web" in argv
    assert "--scope=alvo.local" in argv
    assert "--engagement=eng-1" in argv
    assert "--run-id=run-x" in argv


def test_build_launch_argv_alvo_comecando_com_dash_nao_vira_flag():
    argv, err = _build_launch_argv({"targets": ["--yes"]}, "run-x")
    assert err is None
    # o valor malicioso entra INTEIRO depois do "=" - nunca como argv
    # separado que o argparse pudesse reinterpretar como --yes do CLI.
    assert "--target=--yes" in argv
    assert "--yes" not in argv


def test_build_launch_argv_nunca_inclui_yes():
    argv, err = _build_launch_argv(
        {"targets": ["https://alvo.local"], "yes": ["on"]}, "run-x")
    assert err is None
    assert "--yes" not in argv
    assert "--hitl-ui" in argv
    assert "--mode=interactive" in argv


def test_build_launch_argv_sem_alvo_retorna_erro():
    argv, err = _build_launch_argv({"targets": [""]}, "run-x")
    assert argv is None
    assert "alvo" in err


def test_build_launch_argv_max_steps_invalido_retorna_erro():
    argv, err = _build_launch_argv(
        {"targets": ["a"], "max_steps": ["nao-e-numero"]}, "run-x")
    assert argv is None
    assert "max_steps" in err


def test_build_launch_argv_max_steps_fora_do_intervalo_retorna_erro():
    argv, err = _build_launch_argv(
        {"targets": ["a"], "max_steps": ["999"]}, "run-x")
    assert argv is None
    assert "max_steps" in err


# --------------------------------------------------------------------------- #
# launch_run - dispara subprocesso (Popen mockado - nunca spawna de verdade)
def test_launch_run_spawna_subprocesso_sem_yes(runs_dir, monkeypatch):
    chamadas = []

    class _FakeProc:
        pid = 1

    def _fake_popen(argv, **kwargs):
        chamadas.append(argv)
        return _FakeProc()

    monkeypatch.setattr("pentagent.reporting.viewer.subprocess.Popen", _fake_popen)
    run_id, err = launch_run({"targets": ["https://alvo.local"]}, runs_dir)
    assert err is None
    assert run_id
    assert len(chamadas) == 1
    assert "--yes" not in chamadas[0]
    assert "--hitl-ui" in chamadas[0]
    assert any(a.startswith("--run-id=") for a in chamadas[0])


def test_launch_run_grava_log_proprio_do_processo(runs_dir, monkeypatch):
    monkeypatch.setattr("pentagent.reporting.viewer.subprocess.Popen",
                        lambda *a, **k: type("P", (), {"pid": 1})())
    run_id, err = launch_run({"targets": ["https://alvo.local"],
                              "run_id": ["meu-run"]}, runs_dir)
    assert err is None
    assert run_id == "meu-run"
    assert (runs_dir / "meu-run.launch.log").exists()


# --------------------------------------------------------------------------- #
# HTTP - rotas desligadas por padrao (launch_enabled=False)
def test_get_launch_403_quando_desabilitado(runs_dir):
    srv, host = build_server(runs_dir=runs_dir, host="127.0.0.1", port=0)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        code, _ = _get(f"http://127.0.0.1:{port}/launch")
        assert code == 403
    finally:
        srv.shutdown()
        srv.server_close()


def test_post_api_launch_403_quando_desabilitado(runs_dir):
    srv, host = build_server(runs_dir=runs_dir, host="127.0.0.1", port=0)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        code, _, _ = _post(f"http://127.0.0.1:{port}/api/launch",
                           {"targets": "https://alvo.local"})
        assert code == 403
    finally:
        srv.shutdown()
        srv.server_close()


# --------------------------------------------------------------------------- #
# HTTP - rotas habilitadas (launch_enabled=True, login obrigatorio)
def test_get_launch_form_quando_habilitado(server_launch):
    base, _, _ = server_launch
    code, body = _get(f"{base}/launch", headers=_basic("op", "s3gredo"))
    assert code == 200
    assert "novo run" in body.lower() or "<form" in body.lower()


def test_sessao_cookie_e_suficiente_para_form_de_launch(server_launch):
    # Fase 53: o formulario nunca mais embute credencial na URL de acao -
    # a autorizacao do POST vem so do cookie de sessao criado em /login.
    # Isso elimina de raiz o bug que a Fase 25 corrigia manualmente (token
    # que nao chegava no <form action>).
    import http.cookiejar
    import urllib.request as ur
    base, _, chamadas = server_launch
    jar = http.cookiejar.CookieJar()
    opener = ur.build_opener(ur.HTTPCookieProcessor(jar))
    data = urllib.parse.urlencode(
        {"username": "op", "password": "s3gredo", "next": "/launch"}).encode()
    opener.open(ur.Request(f"{base}/login", data=data, method="POST"), timeout=10)
    assert {c.name for c in jar} == {"pentagent_session"}

    r = opener.open(f"{base}/launch", timeout=10)
    body = r.read().decode("utf-8", "replace")
    assert r.status == 200
    assert "action='/api/launch'" in body  # nunca mais ?token= na action

    post_data = urllib.parse.urlencode(
        {"targets": "https://alvo.local", "type": "web"}).encode()
    try:
        r2 = opener.open(ur.Request(f"{base}/api/launch", data=post_data,
                                    method="POST"), timeout=10)
        status = r2.status
    except urllib.error.HTTPError as e:
        # Popen mockado - o run nao existe de verdade em disco, entao o
        # redirect 303 (seguido automaticamente) cai num /run/<id> 404; o
        # que importa aqui e que o POST foi AUTORIZADO (nao deu 401) so
        # com o cookie de sessao, sem nenhum token na action do form.
        status = e.code
    assert status == 404
    assert len(chamadas) == 1


def test_password_protege_launch(server_launch):
    base, _, _ = server_launch
    # GET de pagina HTML sem login -> redirect pra /login (nunca 401 cru)
    code, body = _get(f"{base}/launch")
    assert code == 200
    assert "Entrar" in body
    # POST na API sem login -> 401 (cliente programatico)
    code2, _, _ = _post(f"{base}/api/launch", {"targets": "https://x"})
    assert code2 == 401


def test_post_api_launch_sucesso_spawna_e_redireciona(server_launch):
    base, _, chamadas = server_launch
    code, _, final_url = _post(
        f"{base}/api/launch",
        {"targets": "https://alvo.local", "type": "web"},
        headers=_basic("op", "s3gredo"))
    # urllib ja seguiu o redirect 303 para /run/<id>; como o Popen esta
    # mockado, nenhum run de verdade foi escrito em disco, entao a pagina
    # do run responde 404 - o que importa aqui e que o REDIRECT apontou
    # para o run-id certo e o subprocesso foi chamado do jeito certo.
    assert code == 404
    assert final_url is not None
    assert "/run/web-" in final_url
    assert len(chamadas) == 1
    argv = chamadas[0]["argv"]
    assert "--yes" not in argv
    assert "--hitl-ui" in argv
    assert any(a == "--type=web" for a in argv)


def test_post_api_launch_sem_alvo_retorna_400_com_form(server_launch):
    base, _, chamadas = server_launch
    code, body, _ = _post(f"{base}/api/launch", {"targets": ""},
                          headers=_basic("op", "s3gredo"))
    assert code == 400
    assert "alvo" in body.lower()
    assert not chamadas
