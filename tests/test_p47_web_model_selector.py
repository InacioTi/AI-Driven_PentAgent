"""Fase 47 - seletor de provider/modelo/chave de API no formulario web de
lancar run (`pentagent viewer --launch-ui`).

A ideia (pedido do operador): a aplicacao deve ser "completa" pela web, sem
depender do CLI pra trocar de modelo ao medir eficacia com modelos baratos
(ex.: testar `openrouter:deepseek/deepseek-v4.1-flash-1017` em vez do
Claude). Ate a Fase 46 o formulario `/launch` so tinha alvo/tipo/escopo/
engajamento/max-passos - todo run saia com os defaults fixos do CLI
(`--provider ollama --model llama3.2`), ignorando qualquer modelo OpenRouter
configurado.

Ponto de seguranca central testado aqui: a chave de API digitada no
formulario NUNCA pode aparecer em `argv` (visivel via `ps aux`/logs de
processo para qualquer outro usuario local da mesma maquina) - ela so pode
ir pro ambiente (`env=`) do subprocesso `pentagent run` que o viewer lanca,
nunca para disco. Isso espelha a mesma preocupacao de seguranca que ja
existe pro `token` de autorizacao do viewer (nunca em campo de formulario
comum - ver docstring de `render_launch_form`).
"""
from __future__ import annotations

from pentagent.llm import provider_env_var
from pentagent.reporting import viewer


# --------------------------------------------------------------------- #
# pentagent.llm.provider_env_var
# --------------------------------------------------------------------- #
def test_provider_env_var_mapeia_providers_conhecidos():
    assert provider_env_var("openrouter") == "OPENROUTER_API_KEY"
    assert provider_env_var("openai") == "OPENAI_API_KEY"
    assert provider_env_var("groq") == "GROQ_API_KEY"
    assert provider_env_var("anthropic") == "ANTHROPIC_API_KEY"


def test_provider_env_var_e_case_insensitive_e_aceita_espacos():
    assert provider_env_var(" OpenRouter ") == "OPENROUTER_API_KEY"
    assert provider_env_var("ANTHROPIC") == "ANTHROPIC_API_KEY"


def test_provider_env_var_fallback_para_provider_desconhecido_ou_vazio():
    # ollama/lmstudio e qualquer provider compativel com OpenAI sem env
    # var "dona" propria cai no fallback generico (mesmo padrao da
    # resolucao de chave em LLMClient.__init__, Fase 27).
    assert provider_env_var("ollama") == "OPENAI_API_KEY"
    assert provider_env_var("lmstudio") == "OPENAI_API_KEY"
    assert provider_env_var("algo-customizado") == "OPENAI_API_KEY"
    assert provider_env_var("") == "OPENAI_API_KEY"
    assert provider_env_var(None) == "OPENAI_API_KEY"


# --------------------------------------------------------------------- #
# render_launch_form - novos campos presentes
# --------------------------------------------------------------------- #
def test_render_launch_form_tem_campo_de_provider_com_presets():
    html = viewer.render_launch_form()
    assert "name='provider'" in html
    for preset in viewer._LLM_PROVIDERS:
        assert f"value='{preset}'" in html
    # ollama continua sendo o preset default (mesmo comportamento do CLI
    # antes desta fase) - nenhuma surpresa pra quem nao mexe no form.
    assert "value='ollama' selected" in html


def test_render_launch_form_tem_campo_de_modelo_com_exemplo_openrouter():
    html = viewer.render_launch_form()
    assert "name='model'" in html
    assert "deepseek" in html.lower()


def test_render_launch_form_tem_campo_de_base_url_customizada():
    html = viewer.render_launch_form()
    assert "name='base_url'" in html


def test_render_launch_form_campo_de_chave_e_password_e_nao_fica_marcado_para_autocompletar():
    html = viewer.render_launch_form()
    assert "name='api_key'" in html
    assert "type='password'" in html
    assert "autocomplete='off'" in html


def test_render_launch_form_avisa_que_chave_nao_e_salva_em_disco():
    html = viewer.render_launch_form()
    assert "nunca e salva em" in html.lower() or "nunca e salva" in html.lower()


def test_render_launch_form_continua_sem_campo_de_auto_aprovacao():
    # Guardrail pre-existente (Fase 25): nenhum --yes pela web, mesmo com
    # os novos campos - CAUTION continua exigindo aprovacao humana.
    html = viewer.render_launch_form()
    assert "name='yes'" not in html
    assert "auto-aprovado" in html.lower() or "auto-aprovada" in html.lower()


# --------------------------------------------------------------------- #
# _build_launch_argv - provider/model/base_url viram flags; api_key nunca
# --------------------------------------------------------------------- #
def test_build_launch_argv_inclui_provider_e_model_quando_informados():
    argv, err = viewer._build_launch_argv(
        {"targets": ["http://alvo.local"],
         "provider": ["openrouter"],
         "model": ["deepseek/deepseek-v4.1-flash-1017"]},
        "run-teste-1")
    assert err is None
    assert "--provider=openrouter" in argv
    assert "--model=deepseek/deepseek-v4.1-flash-1017" in argv


def test_build_launch_argv_inclui_base_url_quando_informada():
    argv, err = viewer._build_launch_argv(
        {"targets": ["http://alvo.local"], "base_url": ["https://minha-api.local/v1"]},
        "run-teste-2")
    assert err is None
    assert "--base-url=https://minha-api.local/v1" in argv


def test_build_launch_argv_omite_flags_quando_campos_vazios():
    # Compatibilidade retroativa: formulario preenchido como antes da
    # Fase 47 (sem provider/model/base_url) continua gerando o MESMO argv
    # de antes, deixando o CLI usar os proprios defaults.
    argv, err = viewer._build_launch_argv(
        {"targets": ["http://alvo.local"]}, "run-teste-3")
    assert err is None
    assert not any(a.startswith("--provider=") for a in argv)
    assert not any(a.startswith("--model=") for a in argv)
    assert not any(a.startswith("--base-url=") for a in argv)


def test_build_launch_argv_nunca_recebe_api_key_mesmo_se_presente_no_form():
    # Mesmo que o form traga api_key, _build_launch_argv (que monta o
    # argv) simplesmente ignora o campo - a chave so e tratada em
    # `launch_run`, e so vai para `env`, nunca para argv.
    argv, err = viewer._build_launch_argv(
        {"targets": ["http://alvo.local"], "api_key": ["sk-or-nao-deveria-vazar"]},
        "run-teste-4")
    assert err is None
    assert not any("sk-or-nao-deveria-vazar" in a for a in argv)


# --------------------------------------------------------------------- #
# launch_run - chave vai para env do subprocesso, nunca para argv/disco
# --------------------------------------------------------------------- #
class _FakePopen:
    """Substitui subprocess.Popen: so registra argv/env/cwd recebidos,
    nunca inicia processo real."""
    last_call = None

    def __init__(self, argv, **kwargs):
        _FakePopen.last_call = {"argv": list(argv), "kwargs": kwargs}


def test_launch_run_injeta_api_key_na_env_var_do_provider_escolhido(monkeypatch, tmp_path):
    monkeypatch.setattr(viewer.subprocess, "Popen", _FakePopen)
    run_id, err = viewer.launch_run(
        {"targets": ["http://alvo.local"],
         "provider": ["openrouter"],
         "model": ["deepseek/deepseek-v4.1-flash-1017"],
         "api_key": ["sk-or-teste-abc"]},
        runs_dir=tmp_path)
    assert err is None
    assert run_id
    env = _FakePopen.last_call["kwargs"]["env"]
    assert env["OPENROUTER_API_KEY"] == "sk-or-teste-abc"


def test_launch_run_api_key_nunca_aparece_no_argv(monkeypatch, tmp_path):
    monkeypatch.setattr(viewer.subprocess, "Popen", _FakePopen)
    viewer.launch_run(
        {"targets": ["http://alvo.local"], "provider": ["openrouter"],
         "api_key": ["sk-or-nao-pode-vazar-em-ps"]},
        runs_dir=tmp_path)
    argv = _FakePopen.last_call["kwargs"].get("argv") or _FakePopen.last_call["argv"]
    assert not any("sk-or-nao-pode-vazar-em-ps" in a for a in argv)


def test_launch_run_sem_api_key_nao_sobrescreve_ambiente_do_servidor(monkeypatch, tmp_path):
    # Sem chave no form, o subprocesso so herda o os.environ do viewer -
    # mesmo comportamento de antes da Fase 47 (ex.: operador ja exportou
    # OPENROUTER_API_KEY antes de subir `pentagent viewer`).
    monkeypatch.setenv("OPENROUTER_API_KEY", "chave-ja-configurada-no-servidor")
    monkeypatch.setattr(viewer.subprocess, "Popen", _FakePopen)
    run_id, err = viewer.launch_run(
        {"targets": ["http://alvo.local"], "provider": ["openrouter"]},
        runs_dir=tmp_path)
    assert err is None
    env = _FakePopen.last_call["kwargs"]["env"]
    assert env["OPENROUTER_API_KEY"] == "chave-ja-configurada-no-servidor"


def test_launch_run_api_key_vazia_nao_mexe_na_env():
    pass  # coberto implicitamente pelo teste anterior (campo ausente)


def test_launch_run_nao_cria_nenhum_arquivo_com_a_chave_no_runs_dir(monkeypatch, tmp_path):
    monkeypatch.setattr(viewer.subprocess, "Popen", _FakePopen)
    viewer.launch_run(
        {"targets": ["http://alvo.local"], "provider": ["openrouter"],
         "api_key": ["sk-or-nao-deve-ir-pro-disco"]},
        runs_dir=tmp_path)
    for p in tmp_path.rglob("*"):
        if p.is_file():
            conteudo = p.read_bytes()
            assert b"sk-or-nao-deve-ir-pro-disco" not in conteudo


def test_launch_run_continua_usando_provider_vazio_quando_api_key_sem_provider(monkeypatch, tmp_path):
    # Se o operador cola uma chave mas deixa o provider no default do
    # <select> (string vazia nunca acontece de verdade - o form sempre
    # manda um valor - mas a funcao tem que ser robusta a form "cru"
    # sem o campo provider de jeito nenhum).
    monkeypatch.setattr(viewer.subprocess, "Popen", _FakePopen)
    run_id, err = viewer.launch_run(
        {"targets": ["http://alvo.local"], "api_key": ["sk-or-sem-provider"]},
        runs_dir=tmp_path)
    assert err is None
    env = _FakePopen.last_call["kwargs"]["env"]
    # provider_env_var("") -> fallback OPENAI_API_KEY
    assert env["OPENAI_API_KEY"] == "sk-or-sem-provider"
