"""Fase 48 - pagina de configuracao persistida (`/settings`) no viewer web.

Segue direto da Fase 47 (seletor de provider/modelo/chave no formulario
`/launch`, so valido POR RUN): aqui o operador pode salvar DEFAULTS que
pre-preenchem esse formulario, pra nao precisar redigitar provider/modelo/
chave toda vez que for medir eficacia com um modelo diferente.

Pontos de seguranca centrais testados aqui:

  1. A chave salva fica num arquivo com permissao 0600 (so o dono do
     processo le), fora do controle de versao.
  2. A chave salva NUNCA e devolvida ao navegador em texto puro - nem na
     pagina de configuracoes, nem pre-preenchida no formulario de lancar
     run - so uma versao MASCARADA (`_mask_secret`) aparece, e so na
     propria pagina de configuracoes.
  3. As rotas (`/settings` e `/api/settings`) tem o MESMO opt-in e token
     que `/launch`/`/api/launch` ja exigiam (Fase 25) - nada de uma porta
     de escrita nova com protecao mais fraca que as existentes.
  4. `launch_run` so usa o default salvo quando o formulario de lancar
     run deixa o campo em branco - o que o operador digitar na hora
     sempre vence.
"""
from __future__ import annotations

import json
import stat
import threading
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import pytest

from pentagent.reporting.viewer import (apply_settings_form,
                                        build_server, launch_run,
                                        load_settings, render_launch_form,
                                        render_settings_form, save_settings,
                                        _mask_secret, _settings_path)


@pytest.fixture()
def runs_dir(tmp_path: Path) -> Path:
    rd = tmp_path / "runs"
    rd.mkdir()
    return rd


# --------------------------------------------------------------------------- #
# _mask_secret
# --------------------------------------------------------------------- #
def test_mask_secret_mostra_so_os_ultimos_4_caracteres():
    valor = "sk-or-abcdef1234"
    assert _mask_secret(valor) == "*" * (len(valor) - 4) + "1234"


def test_mask_secret_valor_curto_fica_todo_mascarado():
    assert _mask_secret("ab") == "**"
    assert _mask_secret("") == ""


# --------------------------------------------------------------------------- #
# load_settings / save_settings - persistencia e permissao
# --------------------------------------------------------------------- #
def test_load_settings_sem_arquivo_retorna_dict_vazio(runs_dir):
    assert load_settings(runs_dir) == {}


def test_load_settings_arquivo_corrompido_retorna_dict_vazio(runs_dir):
    _settings_path(runs_dir).write_text("{isso nao e json valido", encoding="utf-8")
    assert load_settings(runs_dir) == {}


def test_load_settings_arquivo_nao_e_objeto_json_retorna_dict_vazio(runs_dir):
    _settings_path(runs_dir).write_text("[1, 2, 3]", encoding="utf-8")
    assert load_settings(runs_dir) == {}


def test_save_settings_grava_com_permissao_0600(runs_dir):
    save_settings({"provider": "openrouter", "model": "m", "base_url": "",
                   "api_key": "sk-or-x"}, runs_dir)
    path = _settings_path(runs_dir)
    mode = stat.S_IMODE(path.stat().st_mode)
    assert mode == 0o600


def test_save_settings_depois_load_settings_faz_round_trip(runs_dir):
    save_settings({"provider": "openrouter",
                   "model": "deepseek/deepseek-v4.1-flash-1017",
                   "base_url": "https://x.local/v1",
                   "api_key": "sk-or-abc"}, runs_dir)
    saved = load_settings(runs_dir)
    assert saved == {
        "provider": "openrouter",
        "model": "deepseek/deepseek-v4.1-flash-1017",
        "base_url": "https://x.local/v1",
        "api_key": "sk-or-abc",
    }


def test_save_settings_ignora_chaves_desconhecidas(runs_dir):
    save_settings({"provider": "openrouter", "chave_estranha": "nao devia ir"}, runs_dir)
    raw = json.loads(_settings_path(runs_dir).read_text(encoding="utf-8"))
    assert "chave_estranha" not in raw


def test_settings_path_fica_dentro_do_runs_dir(runs_dir):
    assert _settings_path(runs_dir).parent == Path(runs_dir)
    assert _settings_path(runs_dir).name == ".viewer_settings.json"


# --------------------------------------------------------------------------- #
# apply_settings_form - chave em branco preserva a atual; checkbox limpa
# --------------------------------------------------------------------- #
def test_apply_settings_form_sem_chave_no_form_preserva_a_salva(runs_dir):
    save_settings({"provider": "ollama", "api_key": "chave-antiga"}, runs_dir)
    novo = apply_settings_form({"provider": ["openrouter"], "model": ["m2"]}, runs_dir)
    assert novo["api_key"] == "chave-antiga"
    assert novo["provider"] == "openrouter"
    assert novo["model"] == "m2"


def test_apply_settings_form_com_chave_nova_substitui(runs_dir):
    save_settings({"provider": "ollama", "api_key": "chave-antiga"}, runs_dir)
    novo = apply_settings_form({"provider": ["openrouter"], "api_key": ["chave-nova"]}, runs_dir)
    assert novo["api_key"] == "chave-nova"


def test_apply_settings_form_clear_api_key_remove_mesmo_com_chave_nova_ausente(runs_dir):
    save_settings({"provider": "ollama", "api_key": "chave-antiga"}, runs_dir)
    novo = apply_settings_form({"provider": ["ollama"], "clear_api_key": ["1"]}, runs_dir)
    assert novo["api_key"] == ""


def test_apply_settings_form_sem_nada_salvo_antes_funciona(runs_dir):
    novo = apply_settings_form({"provider": ["openrouter"], "model": ["m"]}, runs_dir)
    assert novo == {"provider": "openrouter", "model": "m", "base_url": "", "api_key": ""}


# --------------------------------------------------------------------------- #
# render_settings_form - mascara, nunca a chave crua
# --------------------------------------------------------------------- #
def test_render_settings_form_sem_chave_salva_avisa_que_nao_ha_chave():
    html = render_settings_form({})
    assert "nenhuma chave salva" in html.lower()


def test_render_settings_form_com_chave_mostra_so_a_mascara():
    html = render_settings_form({"provider": "openrouter", "api_key": "sk-or-segredo-xyz1"})
    assert "sk-or-segredo-xyz1" not in html
    assert _mask_secret("sk-or-segredo-xyz1") in html


def test_render_settings_form_campo_de_chave_e_password_e_comeca_vazio():
    html = render_settings_form({"api_key": "sk-or-ja-salva"})
    assert "type='password'" in html
    assert "name='api_key'" in html
    # o <input> da chave NOVA nunca vem com value= preenchido com a
    # chave ja salva - so o texto mascarado acima dele indica que existe.
    assert "value='sk-or-ja-salva'" not in html


def test_render_settings_form_pre_seleciona_provider_salvo():
    html = render_settings_form({"provider": "openrouter"})
    assert "value='openrouter' selected" in html


def test_render_settings_form_tem_checkbox_de_remover_chave():
    html = render_settings_form({})
    assert "name='clear_api_key'" in html


# --------------------------------------------------------------------------- #
# render_launch_form(defaults=...) - pre-preenche, mas NUNCA a chave
# --------------------------------------------------------------------- #
def test_render_launch_form_com_defaults_preenche_provider_e_modelo():
    html = render_launch_form(defaults={
        "provider": "openrouter",
        "model": "deepseek/deepseek-v4.1-flash-1017",
        "base_url": "https://x.local/v1",
        "api_key": "sk-or-nao-deveria-aparecer",
    })
    assert "value='openrouter' selected" in html
    assert "value='deepseek/deepseek-v4.1-flash-1017'" in html
    assert "value='https://x.local/v1'" in html


def test_render_launch_form_nunca_preenche_o_campo_de_chave_mesmo_com_default():
    html = render_launch_form(defaults={"api_key": "sk-or-nao-deveria-aparecer"})
    assert "sk-or-nao-deveria-aparecer" not in html


def test_render_launch_form_sem_defaults_mantem_comportamento_da_fase_47():
    html = render_launch_form()
    assert "value='ollama' selected" in html


def test_render_launch_form_linka_para_settings():
    html = render_launch_form()
    assert "href='/settings'" in html


# --------------------------------------------------------------------------- #
# launch_run - fallback para settings salvas; form sempre tem prioridade
# --------------------------------------------------------------------- #
def test_launch_run_usa_defaults_salvos_quando_form_nao_especifica(runs_dir, monkeypatch):
    chamadas = {}

    def _fake_popen(argv, **kwargs):
        chamadas["argv"] = argv
        chamadas["env"] = kwargs.get("env")
        return type("P", (), {"pid": 1})()

    monkeypatch.setattr("pentagent.reporting.viewer.subprocess.Popen", _fake_popen)
    save_settings({"provider": "openrouter",
                   "model": "deepseek/deepseek-v4.1-flash-1017",
                   "base_url": "", "api_key": "sk-or-salva"}, runs_dir)

    run_id, err = launch_run({"targets": ["http://alvo.local"]}, runs_dir)
    assert err is None
    assert "--provider=openrouter" in chamadas["argv"]
    assert "--model=deepseek/deepseek-v4.1-flash-1017" in chamadas["argv"]
    assert chamadas["env"]["OPENROUTER_API_KEY"] == "sk-or-salva"
    assert not any("sk-or-salva" in a for a in chamadas["argv"])


def test_launch_run_form_sobrescreve_defaults_salvos(runs_dir, monkeypatch):
    chamadas = {}

    def _fake_popen(argv, **kwargs):
        chamadas["argv"] = argv
        chamadas["env"] = kwargs.get("env")
        return type("P", (), {"pid": 1})()

    monkeypatch.setattr("pentagent.reporting.viewer.subprocess.Popen", _fake_popen)
    save_settings({"provider": "openrouter", "model": "modelo-salvo",
                   "api_key": "chave-salva"}, runs_dir)

    run_id, err = launch_run(
        {"targets": ["http://alvo.local"], "provider": ["groq"],
         "model": ["modelo-do-form"], "api_key": ["chave-do-form"]},
        runs_dir)
    assert err is None
    assert "--provider=groq" in chamadas["argv"]
    assert "--model=modelo-do-form" in chamadas["argv"]
    assert chamadas["env"]["GROQ_API_KEY"] == "chave-do-form"
    assert "OPENROUTER_API_KEY" not in chamadas["env"] or \
        chamadas["env"].get("OPENROUTER_API_KEY") != "chave-salva"


def test_launch_run_sem_nada_salvo_comporta_como_fase_47(runs_dir, monkeypatch):
    chamadas = {}

    def _fake_popen(argv, **kwargs):
        chamadas["argv"] = argv
        return type("P", (), {"pid": 1})()

    monkeypatch.setattr("pentagent.reporting.viewer.subprocess.Popen", _fake_popen)
    run_id, err = launch_run({"targets": ["http://alvo.local"]}, runs_dir)
    assert err is None
    assert not any(a.startswith("--provider=") for a in chamadas["argv"])
    assert not any(a.startswith("--model=") for a in chamadas["argv"])


# --------------------------------------------------------------------------- #
# HTTP - /settings e /api/settings seguem o MESMO opt-in de /launch; a
# autorizacao agora e login usuario/senha (Fase 53), Basic Auth nos testes.
# --------------------------------------------------------------------- #
def _get(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def _basic(user: str, pw: str) -> dict:
    import base64
    tok = base64.b64encode(f"{user}:{pw}".encode()).decode()
    return {"Authorization": f"Basic {tok}"}


def _post(url, fields, headers=None):
    data = urllib.parse.urlencode(fields, doseq=True).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST", headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode("utf-8", "replace"), r.geturl()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace"), getattr(e, "url", None)


@pytest.fixture()
def server_settings(runs_dir, monkeypatch):
    monkeypatch.setattr("pentagent.reporting.viewer.subprocess.Popen",
                        lambda *a, **k: type("P", (), {"pid": 1})())
    srv, host = build_server(runs_dir=runs_dir, host="127.0.0.1", port=0,
                             username="op", password="s3gredo",
                             launch_enabled=True)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        yield f"http://127.0.0.1:{port}", runs_dir
    finally:
        srv.shutdown()
        srv.server_close()


def test_get_settings_403_quando_launch_desabilitado(runs_dir):
    srv, host = build_server(runs_dir=runs_dir, host="127.0.0.1", port=0)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        code, _ = _get(f"http://127.0.0.1:{port}/settings")
        assert code == 403
    finally:
        srv.shutdown()
        srv.server_close()


def test_post_api_settings_403_quando_launch_desabilitado(runs_dir):
    srv, host = build_server(runs_dir=runs_dir, host="127.0.0.1", port=0)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        code, _, _ = _post(f"http://127.0.0.1:{port}/api/settings", {"provider": "ollama"})
        assert code == 403
    finally:
        srv.shutdown()
        srv.server_close()


def test_get_settings_exige_login(server_settings):
    base, _ = server_settings
    # GET de pagina HTML sem sessao -> redirect 303 pra /login (Fase 53);
    # urlopen segue o redirect, entao o corpo final e a pagina de login.
    code, body = _get(f"{base}/settings")
    assert code == 200
    assert "Entrar" in body


def test_post_api_settings_exige_login(server_settings):
    base, _ = server_settings
    code, _, _ = _post(f"{base}/api/settings", {"provider": "ollama"})
    assert code == 401


def test_get_settings_com_basic_auth_mostra_pagina(server_settings):
    base, _ = server_settings
    code, body = _get(f"{base}/settings", headers=_basic("op", "s3gredo"))
    assert code == 200
    assert "configura" in body.lower()


def test_post_api_settings_salva_e_redireciona(server_settings):
    base, runs_dir = server_settings
    code, _, final_url = _post(
        f"{base}/api/settings",
        {"provider": "openrouter", "model": "deepseek/deepseek-v4.1-flash-1017",
         "api_key": "sk-or-via-http"},
        headers=_basic("op", "s3gredo"))
    assert code == 200  # urllib ja seguiu o redirect 303
    assert "/settings" in final_url
    saved = load_settings(runs_dir)
    assert saved["provider"] == "openrouter"
    assert saved["api_key"] == "sk-or-via-http"


def test_chave_salva_nunca_aparece_crua_na_resposta_http_de_settings(server_settings):
    base, _ = server_settings
    _post(f"{base}/api/settings",
          {"provider": "openrouter", "api_key": "sk-or-nao-pode-vazar-no-corpo"},
          headers=_basic("op", "s3gredo"))
    code, body = _get(f"{base}/settings", headers=_basic("op", "s3gredo"))
    assert code == 200
    assert "sk-or-nao-pode-vazar-no-corpo" not in body
    assert _mask_secret("sk-or-nao-pode-vazar-no-corpo") in body


def test_build_server_launch_liga_tambem_habilita_settings_mesmo_flag(runs_dir):
    # /settings nao introduz um flag novo - reusa launch_enabled, entao
    # nao tem como ligar launch sem settings ou vice-versa.
    srv, _ = build_server(runs_dir=runs_dir, host="127.0.0.1", port=0,
                          username="op", password="t", launch_enabled=True)
    try:
        assert srv.RequestHandlerClass.launch_enabled is True
    finally:
        srv.server_close()
