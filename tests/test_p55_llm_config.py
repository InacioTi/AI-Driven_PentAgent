"""Testes da Fase 55 - pagina `/llm` (config de LLM/provider por papel) no
viewer web.

Cobre:
  * `render_llm_config` - mostra todos os papeis (`pentagent.config.ROLES`),
    origem da resolucao (env var > roles.yaml > default de /settings),
    deteccao de chave (variavel de ambiente OU chave salva em /settings
    pro MESMO provider - nunca a chave em si) e presenca na tabela de
    precos;
  * rota HTTP `/llm` - 200 sem exigir `--launch-ui` (mesma classe de
    seguranca de `/dashboard`, C11);
  * link "LLM" na sidebar de qualquer pagina.
"""
import threading
import urllib.error
import urllib.request

from pentagent.reporting import viewer
from pentagent.reporting.viewer import render_dashboard, render_llm_config


def _get(url: str):
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def test_mostra_todos_os_papeis(tmp_path):
    html = render_llm_config(tmp_path)
    for role in ("supervisor", "executor", "synth", "verifier", "reporter"):
        assert role in html


def test_origem_default_quando_nada_configurado(tmp_path, monkeypatch):
    for role in ("supervisor", "executor", "synth", "verifier", "reporter"):
        monkeypatch.delenv(f"PENTAGENT_PROVIDER_{role.upper()}", raising=False)
        monkeypatch.delenv(f"PENTAGENT_MODEL_{role.upper()}", raising=False)
    html = render_llm_config(tmp_path)
    assert html.count("default (/settings)") == 5


def test_origem_variavel_de_ambiente_tem_precedencia(tmp_path, monkeypatch):
    monkeypatch.setenv("PENTAGENT_PROVIDER_VERIFIER", "openrouter")
    monkeypatch.setenv("PENTAGENT_MODEL_VERIFIER", "deepseek/deepseek-v4.1-flash-1017")
    html = render_llm_config(tmp_path)
    assert "openrouter" in html
    assert "deepseek/deepseek-v4.1-flash-1017" in html
    assert "variavel de ambiente" in html


def test_chave_detectada_via_variavel_de_ambiente(tmp_path, monkeypatch):
    monkeypatch.setenv("PENTAGENT_PROVIDER_SUPERVISOR", "openrouter")
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-fake-nao-aparece")
    html = render_llm_config(tmp_path)
    assert "sk-or-fake-nao-aparece" not in html
    assert "detectada" in html
    assert html.count("nao detectada") < 5  # pelo menos um papel detectou


def test_chave_detectada_via_settings_salvo(tmp_path):
    viewer.save_settings(
        {"provider": "openrouter", "model": "", "base_url": "",
         "api_key": "sk-or-outra-fake-nao-aparece"}, tmp_path)
    html = render_llm_config(tmp_path)
    assert "sk-or-outra-fake-nao-aparece" not in html
    # default_provider agora e openrouter (salvo) - papeis sem override
    # proprio resolvem pra openrouter e devem mostrar chave detectada
    assert "openrouter" in html
    assert "detectada" in html


def test_sem_nenhuma_chave_mostra_nao_detectada(tmp_path, monkeypatch):
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    html = render_llm_config(tmp_path)
    assert html.count("nao detectada") == 5


def test_preco_tabelado_para_provider_local(tmp_path):
    html = render_llm_config(tmp_path)
    # default e ollama (sem settings salvo) - tem entrada de preco zero
    assert "tabelado" in html


def test_preco_nao_tabelado_para_modelo_desconhecido(tmp_path):
    viewer.save_settings(
        {"provider": "openrouter", "model": "um-modelo-que-nao-existe-xyz",
         "base_url": "", "api_key": ""}, tmp_path)
    html = render_llm_config(tmp_path)
    assert "nao tabelado" in html


def test_pagina_nunca_vaza_chave_crua(tmp_path):
    viewer.save_settings(
        {"provider": "anthropic", "model": "claude-sonnet-5",
         "base_url": "", "api_key": "sk-ant-super-secreta"}, tmp_path)
    html = render_llm_config(tmp_path)
    assert "sk-ant-super-secreta" not in html


# --------------------------------------------------------------------- #
# Rota HTTP
# --------------------------------------------------------------------- #

def test_rota_llm_200_sem_launch_ui(tmp_path):
    srv, host = viewer.build_server(runs_dir=tmp_path, host="127.0.0.1", port=0)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        code, body = _get(f"http://127.0.0.1:{port}/llm")
        assert code == 200
        assert "supervisor" in body
    finally:
        srv.shutdown()
        srv.server_close()


# --------------------------------------------------------------------- #
# sidebar
# --------------------------------------------------------------------- #

def test_sidebar_tem_link_llm_em_qualquer_pagina(tmp_path):
    html = render_dashboard(tmp_path)
    assert "<a href='/llm'>LLM</a>" in html


def test_sidebar_tem_link_llm_na_propria_pagina(tmp_path):
    html = render_llm_config(tmp_path)
    assert "<a href='/llm'>LLM</a>" in html
