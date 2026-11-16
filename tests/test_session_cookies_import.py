"""Fase 22: importacao de sessao autenticada (--session-cookies)."""
from __future__ import annotations

import json

import pytest

from pentagent.tools.session import (
    SessionStore,
    load_session_cookies,
    _origin_from_domain,
)


def test_origin_from_domain_remove_ponto_inicial():
    assert _origin_from_domain(".virgocrm.com.br") == "https://virgocrm.com.br"
    assert _origin_from_domain("virgocrm.com.br", secure=False) == "http://virgocrm.com.br"


def test_origin_from_domain_vazio_retorna_vazio():
    assert _origin_from_domain("") == ""


def test_load_formato_nativo(tmp_path):
    f = tmp_path / "sessoes.json"
    f.write_text(json.dumps({
        "https://www.virgocrm.com.br": {
            "cookies": {"PHPSESSID": "abc123"},
            "headers": {"X-Custom": "1"},
        }
    }), encoding="utf-8")
    out = load_session_cookies(str(f))
    assert "https://www.virgocrm.com.br" in out
    node = out["https://www.virgocrm.com.br"]
    assert node["cookies"] == {"PHPSESSID": "abc123"}
    assert node["headers"] == {"X-Custom": "1"}
    assert node["source"] == "session-cookies-file"


def test_load_formato_flat_agrupa_por_origem(tmp_path):
    f = tmp_path / "cookies.json"
    f.write_text(json.dumps([
        {"domain": ".virgocrm.com.br", "name": "PHPSESSID", "value": "abc123",
         "secure": True},
        {"domain": ".virgocrm.com.br", "name": "csrftoken", "value": "xyz",
         "secure": True},
        {"domain": "outro.com", "name": "sess", "value": "zzz", "secure": False},
    ]), encoding="utf-8")
    out = load_session_cookies(str(f))
    assert out["https://virgocrm.com.br"]["cookies"] == {
        "PHPSESSID": "abc123", "csrftoken": "xyz"}
    assert out["http://outro.com"]["cookies"] == {"sess": "zzz"}


def test_load_formato_flat_ignora_item_invalido(tmp_path):
    f = tmp_path / "cookies.json"
    f.write_text(json.dumps([
        {"domain": "ok.com", "name": "a", "value": "1"},
        {"domain": "ok.com"},  # sem name/value - ignorado
        {"name": "b", "value": "2"},  # sem domain - ignorado
    ]), encoding="utf-8")
    out = load_session_cookies(str(f))
    assert list(out.keys()) == ["https://ok.com"]
    assert out["https://ok.com"]["cookies"] == {"a": "1"}


def test_load_arquivo_inexistente_levanta_valueerror(tmp_path):
    with pytest.raises(ValueError):
        load_session_cookies(str(tmp_path / "nao-existe.json"))


def test_load_json_invalido_levanta_valueerror(tmp_path):
    f = tmp_path / "ruim.json"
    f.write_text("{nao e json", encoding="utf-8")
    with pytest.raises(ValueError):
        load_session_cookies(str(f))


def test_load_formato_nao_reconhecido_levanta_valueerror(tmp_path):
    f = tmp_path / "numero.json"
    f.write_text("42", encoding="utf-8")
    with pytest.raises(ValueError):
        load_session_cookies(str(f))


def test_hidrata_sessionstore_com_resultado_do_loader(tmp_path):
    f = tmp_path / "sessoes.json"
    f.write_text(json.dumps({
        "https://www.virgocrm.com.br": {"cookies": {"PHPSESSID": "abc123"}}
    }), encoding="utf-8")
    parsed = load_session_cookies(str(f))
    store = SessionStore()
    n = store.hydrate(parsed)
    assert n == 1
    assert store.headers_for("https://www.virgocrm.com.br/login") == {
        "Cookie": "PHPSESSID=abc123"}
