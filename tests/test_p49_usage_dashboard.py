"""Testes da Fase 49 - dashboard de consumo/creditos da OpenRouter (`/usage`)
no viewer web.

Cobre:
  * `fetch_openrouter_usage` - sucesso, 401, status inesperado, JSON invalido,
    formato de payload inesperado, excecao de rede, chave vazia.
  * `render_usage_page` - sem chave salva, provider != openrouter, erro no
    fetch, sucesso com tabela de metricas; garante que a chave crua nunca
    aparece no HTML renderizado.
  * Rotas HTTP `/usage` (GET) via servidor real: 403 com launch_enabled=False,
    200 com login valido (Fase 53: Basic Auth nos testes), e que o viewer
    nunca chama a rede de verdade (a chamada HTTP e sempre mockada).
"""
import base64
import threading
import urllib.error
import urllib.parse
import urllib.request
from unittest.mock import patch

from pentagent.reporting import viewer


def _get(url: str, headers=None):
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def _basic(user: str, pw: str) -> dict:
    tok = base64.b64encode(f"{user}:{pw}".encode()).decode()
    return {"Authorization": f"Basic {tok}"}


# --------------------------------------------------------------------- #
# fetch_openrouter_usage
# --------------------------------------------------------------------- #

class _FakeResp:
    def __init__(self, status_code, json_data=None, json_ok=True):
        self.status_code = status_code
        self._json = json_data
        self._json_ok = json_ok

    def json(self):
        if not self._json_ok:
            raise ValueError("invalid json")
        return self._json


class _FakeClient:
    def __init__(self, resp, capture=None):
        self._resp = resp
        self._capture = capture

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def get(self, url, headers=None):
        if self._capture is not None:
            self._capture["url"] = url
            self._capture["headers"] = headers
        return self._resp


def test_fetch_sem_chave_nao_faz_chamada_de_rede():
    with patch.object(viewer, "HttpClient") as m:
        r = viewer.fetch_openrouter_usage("")
    assert r == {"ok": False, "error": "nenhuma chave informada"}
    m.assert_not_called()


def test_fetch_chave_so_espacos_e_tratada_como_vazia():
    with patch.object(viewer, "HttpClient") as m:
        r = viewer.fetch_openrouter_usage("   ")
    assert r["ok"] is False
    m.assert_not_called()


def test_fetch_sucesso_retorna_data():
    data = {
        "label": "sk-or-...abcd",
        "usage": 1.5,
        "usage_daily": 0.2,
        "usage_weekly": 1.0,
        "usage_monthly": 1.5,
        "limit": 10.0,
        "limit_remaining": 8.5,
        "is_free_tier": False,
    }
    captured = {}
    with patch.object(
        viewer, "HttpClient",
        lambda timeout=10.0: _FakeClient(_FakeResp(200, {"data": data}), captured),
    ):
        r = viewer.fetch_openrouter_usage("sk-or-minha-chave")
    assert r == {"ok": True, "data": data}
    # header de autorizacao correto, chave nunca vai na URL
    assert captured["headers"]["Authorization"] == "Bearer sk-or-minha-chave"
    assert "sk-or-minha-chave" not in captured["url"]
    assert captured["url"] == viewer._OPENROUTER_KEY_URL


def test_fetch_401_vira_erro_sem_vazar_chave():
    with patch.object(
        viewer, "HttpClient",
        lambda timeout=10.0: _FakeClient(_FakeResp(401)),
    ):
        r = viewer.fetch_openrouter_usage("sk-or-secreta")
    assert r["ok"] is False
    assert "401" in r["error"]
    assert "sk-or-secreta" not in r["error"]


def test_fetch_status_inesperado_vira_erro():
    with patch.object(
        viewer, "HttpClient",
        lambda timeout=10.0: _FakeClient(_FakeResp(500)),
    ):
        r = viewer.fetch_openrouter_usage("sk-or-x")
    assert r["ok"] is False
    assert "500" in r["error"]


def test_fetch_json_invalido_vira_erro():
    with patch.object(
        viewer, "HttpClient",
        lambda timeout=10.0: _FakeClient(_FakeResp(200, json_ok=False)),
    ):
        r = viewer.fetch_openrouter_usage("sk-or-x")
    assert r["ok"] is False
    assert "JSON" in r["error"]


def test_fetch_payload_sem_campo_data_vira_erro():
    with patch.object(
        viewer, "HttpClient",
        lambda timeout=10.0: _FakeClient(_FakeResp(200, {"nope": True})),
    ):
        r = viewer.fetch_openrouter_usage("sk-or-x")
    assert r["ok"] is False
    assert "inesperado" in r["error"]


def test_fetch_excecao_de_rede_nunca_propaga_nem_vaza_chave():
    class _RaisingClient:
        def __enter__(self):
            raise viewer.HttpClientError("conexao recusada")

        def __exit__(self, *exc):
            return False

    with patch.object(viewer, "HttpClient", lambda timeout=10.0: _RaisingClient()):
        r = viewer.fetch_openrouter_usage("sk-or-super-secreta")
    assert r["ok"] is False
    assert "HttpClientError" in r["error"]
    assert "sk-or-super-secreta" not in r["error"]


# --------------------------------------------------------------------- #
# render_usage_page
# --------------------------------------------------------------------- #

def test_render_sem_chave_salva_orienta_configuracoes():
    html = viewer.render_usage_page({}, None)
    assert "Nenhuma chave salva" in html
    assert "/settings" in html


def test_render_provider_diferente_de_openrouter_orienta_configuracoes():
    html = viewer.render_usage_page({"provider": "ollama", "api_key": "chave-x"}, None)
    assert "so sabe consultar consumo da OpenRouter" in html
    assert "ollama" in html
    assert "chave-x" not in html


def test_render_erro_no_fetch_mostra_mensagem_sem_chave_crua():
    html = viewer.render_usage_page(
        {"provider": "openrouter", "api_key": "sk-or-secreta"},
        {"ok": False, "error": "timeout ao conectar"},
    )
    assert "Nao foi possivel" in html
    assert "timeout ao conectar" in html
    assert "sk-or-secreta" not in html


def test_render_sucesso_mostra_tabela_e_nao_vaza_chave_crua():
    data = {
        "label": "sk-or-...wxyz",
        "usage": 2.5,
        "usage_daily": 0.3,
        "usage_weekly": 1.1,
        "usage_monthly": 2.5,
        "limit": None,
        "limit_remaining": None,
        "is_free_tier": True,
    }
    html = viewer.render_usage_page(
        {"provider": "openrouter", "api_key": "sk-or-chave-crua-nunca-aparece"},
        {"ok": True, "data": data},
    )
    assert "Consumo (OpenRouter)" in html
    assert "sk-or-...wxyz" in html
    assert "sem limite definido" in html
    assert "US$ 2.5000" in html
    assert "sk-or-chave-crua-nunca-aparece" not in html


def test_render_sucesso_formata_valores_none_como_travessao():
    data = {"label": "sk", "usage": None, "usage_daily": None, "usage_weekly": None,
            "usage_monthly": None, "limit": 5.0, "limit_remaining": None,
            "is_free_tier": False}
    html = viewer.render_usage_page(
        {"provider": "openrouter", "api_key": "x"}, {"ok": True, "data": data}
    )
    assert "<td>-</td>" in html


# --------------------------------------------------------------------- #
# Rotas HTTP /usage (servidor real)
# --------------------------------------------------------------------- #

def _start_server(tmp_path, launch_enabled=True, password="tok-p49"):
    srv, host = viewer.build_server(runs_dir=tmp_path, host="127.0.0.1", port=0,
                                    username="admin", password=password,
                                    launch_enabled=launch_enabled)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    return srv, th, f"http://127.0.0.1:{port}"


def _stop_server(srv, th):
    srv.shutdown()
    srv.server_close()
    th.join(timeout=2)


def test_usage_route_403_quando_launch_desabilitado(tmp_path):
    srv, th, base = _start_server(tmp_path, launch_enabled=False, password="")
    try:
        status, _ = _get(f"{base}/usage")
        assert status == 403
    finally:
        _stop_server(srv, th)


def test_usage_route_200_com_login_sem_chave_salva(tmp_path):
    srv, th, base = _start_server(tmp_path, launch_enabled=True, password="tok-p49")
    try:
        status, body = _get(f"{base}/usage", headers=_basic("admin", "tok-p49"))
        assert status == 200
        assert "Nenhuma chave salva" in body
    finally:
        _stop_server(srv, th)


def test_usage_route_nunca_chama_rede_de_verdade_mesmo_com_chave_openrouter_salva(tmp_path):
    # Salva settings com provider openrouter + chave, mas garante (via
    # monkeypatch) que qualquer tentativa de chamada de rede real falharia o
    # teste - a rota so deve usar o fetch_openrouter_usage mockado.
    viewer.save_settings(
        {"provider": "openrouter", "model": "", "base_url": "", "api_key": "sk-or-fake"},
        tmp_path,
    )
    srv, th, base = _start_server(tmp_path, launch_enabled=True, password="tok-p49")
    try:
        with patch.object(
            viewer, "fetch_openrouter_usage",
            return_value={"ok": True, "data": {
                "label": "sk-or-...fake", "usage": 0.5, "usage_daily": 0.0,
                "usage_weekly": 0.0, "usage_monthly": 0.5, "limit": None,
                "limit_remaining": None, "is_free_tier": True,
            }},
        ) as mocked:
            status, body = _get(f"{base}/usage", headers=_basic("admin", "tok-p49"))
        assert status == 200
        assert "sk-or-...fake" in body
        assert "sk-or-fake" not in body
        mocked.assert_called_once_with("sk-or-fake")
    finally:
        _stop_server(srv, th)


def test_usage_route_com_provider_nao_openrouter_nao_chama_fetch(tmp_path):
    viewer.save_settings(
        {"provider": "ollama", "model": "", "base_url": "", "api_key": "chave-ollama"},
        tmp_path,
    )
    srv, th, base = _start_server(tmp_path, launch_enabled=True, password="tok-p49")
    try:
        with patch.object(viewer, "fetch_openrouter_usage") as mocked:
            status, body = _get(f"{base}/usage", headers=_basic("admin", "tok-p49"))
        assert status == 200
        assert "so sabe consultar consumo da OpenRouter" in body
        mocked.assert_not_called()
    finally:
        _stop_server(srv, th)


def test_sidebar_nav_tem_link_para_usage():
    html = viewer.render_usage_page({}, None)
    assert "<a href='/usage'>Consumo</a>" in html
