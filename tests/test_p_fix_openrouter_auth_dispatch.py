"""
Correcoes de 2026-10-19, derivadas da analise forense do run real
run-20261016-150714-0ccf71 (alvo via VPN, OpenRouter/anthropic/claude-sonnet-4.5):

  FIX-PRICING : pentagent/pricing.py nao tinha entrada para modelos Anthropic
                via OpenRouter -> custo sempre reportado como US$ 0.0000
                mesmo com tokens reais medidos pelo provedor
                (usage_source=provider).
  FIX-AUTH    : pentagent/tools/auth.py::_looks_authenticated() declarava
                "autenticado" apenas pela AUSENCIA de campo de senha na
                resposta, mesmo sem cookie de sessao e sem nenhuma keyword de
                logout/dashboard - falso positivo real ("login: OK" com
                cookies vazio) observado no run acima.
  FIX-DISPATCH: quando o Executor (LLM) devolve um objeto JSON no campo
                "command" (violando o contrato do prompt), parse_call()
                fazia str(dict) -> repr Python, que era shell-executado
                literalmente por dispatch() (ex.: "'post' nao e reconhecido
                como um comando interno" - varios passos perdidos no run
                acima).
"""
from __future__ import annotations

import json
from unittest.mock import Mock

from pentagent.executor import parse_call
from pentagent.pricing import estimate_cost, price_for
from pentagent.tools.auth import _looks_authenticated


# --------------------------------------------------------------------------- #
# FIX-PRICING
def test_price_for_openrouter_anthropic_sonnet_resolve_por_prefixo():
    # "anthropic/claude-sonnet-4.5" deve casar com a entrada generica
    # "openrouter:anthropic/claude-sonnet" por substring, cobrindo qualquer
    # variante de versao (4, 4.5, 4.6, ...) sem precisar listar cada uma.
    preco = price_for("openrouter", "anthropic/claude-sonnet-4.5")
    assert preco is not None
    assert preco["in"] == 3.00
    assert preco["out"] == 15.00


def test_price_for_openrouter_anthropic_opus_e_haiku_tambem_resolvem():
    assert price_for("openrouter", "anthropic/claude-opus-4") == {"in": 15.00, "out": 75.00}
    assert price_for("openrouter", "anthropic/claude-haiku-4.5") == {"in": 0.80, "out": 4.00}


def test_estimate_cost_run_real_nao_e_mais_zero():
    # Tokens reais do run run-20261016-150714-0ccf71 (usage_source=provider):
    # 439148 entrada / 32995 saida, modelo openrouter/anthropic/claude-sonnet-4.5.
    custo = estimate_cost("openrouter", "anthropic/claude-sonnet-4.5", 439148, 32995)
    assert custo > 0.0
    # 439148/1e6*3.00 + 32995/1e6*15.00 = 1.317444 + 0.494925 = 1.812369
    assert abs(custo - 1.812369) < 1e-6


def test_price_for_modelo_desconhecido_continua_none():
    # Nao deve virar um match "generoso" demais: modelo nao-anthropic
    # continua sem preco conhecido -> custo 0.0 (fail-safe, nao estimativa
    # inventada).
    assert price_for("openrouter", "mistral/mistral-large") is None
    assert estimate_cost("openrouter", "mistral/mistral-large", 1000, 1000) == 0.0


# --------------------------------------------------------------------------- #
# FIX-AUTH
def _resp(status=200, text="", cookies=None):
    r = Mock()
    r.status_code = status
    r.text = text
    return r, (cookies or {})


def test_looks_authenticated_sem_cookie_sem_keyword_agora_e_false():
    # Caso real do run: HTTP 200, cookies vazio, pagina sem campo de senha e
    # sem nenhuma keyword de logout/dashboard. Antes retornava True (falso
    # positivo "login: OK"); agora deve ser False (sem evidencia positiva).
    resp, cookies = _resp(200, "<html><body>Bem-vindo</body></html>", cookies={})
    assert _looks_authenticated(resp, cookies) is False


def test_looks_authenticated_com_keyword_logout_continua_true():
    resp, cookies = _resp(200, "<html><a href='/logout.php'>Sair</a></html>", cookies={})
    assert _looks_authenticated(resp, cookies) is True


def test_looks_authenticated_com_cookie_e_sem_campo_senha_continua_true():
    resp, cookies = _resp(200, "<html><body>painel</body></html>", cookies={"sid": "abc"})
    assert _looks_authenticated(resp, cookies) is True


def test_looks_authenticated_status_erro_continua_false():
    resp, cookies = _resp(500, "", cookies={"sid": "abc"})
    assert _looks_authenticated(resp, cookies) is False


# --------------------------------------------------------------------------- #
# FIX-DISPATCH
def test_parse_call_command_como_objeto_e_promovido_para_params():
    # Executor violou o contrato e devolveu um dict em "command" (sem params
    # explicitos). Antes: command virava o repr Python do dict (texto
    # shell-executavel e perigoso). Agora: o dict e promovido para params e
    # command fica vazio, deixando o orquestrador montar o comando real via
    # ToolSpec/build_command.
    raw = json.dumps({
        "tool": "http_request",
        "command": {"url": "http://10.117.178.191:8680/cgi-bin/umbra", "method": "POST"},
        "rationale": "testar endpoint",
    })
    call = parse_call(raw)
    assert call.tool == "http_request"
    assert call.command == ""
    assert call.params == {"url": "http://10.117.178.191:8680/cgi-bin/umbra", "method": "POST"}
    # garantia central do fix: repr de dict Python nunca aparece em command
    assert "{'" not in call.command and "'}" not in call.command


def test_parse_call_command_objeto_nao_sobrescreve_params_explicitos():
    raw = json.dumps({
        "tool": "http_request",
        "command": {"ignorado": True},
        "params": {"url": "http://alvo/", "method": "GET"},
    })
    call = parse_call(raw)
    assert call.params == {"url": "http://alvo/", "method": "GET"}
    assert call.command == ""


def test_parse_call_command_string_normal_continua_igual():
    raw = json.dumps({"tool": "cmd", "command": "nmap -sV 127.0.0.1"})
    call = parse_call(raw)
    assert call.command == "nmap -sV 127.0.0.1"
    assert call.params == {}


def test_parse_call_command_lista_e_juntada_como_texto():
    raw = json.dumps({"tool": "cmd", "command": ["curl", "-s", "http://alvo/"]})
    call = parse_call(raw)
    assert call.command == "curl -s http://alvo/"


# --------------------------------------------------------------------------- #
# FIX-DISPATCH-CRASH (2026-10-21): comando malformado/sintaxe invalida para
# ferramenta tipada NAO pode derrubar o processo inteiro.
#
# Caso real relatado pelo usuario: `dir_fuzz <url> --extensions ... --threads
# 10` (sintaxe de flag, nao 'key=value'; 'extensions' tambem nao e um
# parametro da ToolSpec) chegou ao dispatch() sem 'base' valido. O primeiro
# ToolValidationError (em spec.argv) ja era capturado; o SEGUNDO, disparado
# pela chamada de fallback spec.build_command() com os MESMOS params
# invalidos, nao tinha try/except e derrubava o orquestrador com traceback
# nao tratado, perdendo o run inteiro por um unico passo invalido.
from pentagent.tools.base import dispatch


def test_dispatch_tool_spec_invalido_nao_derruba_processo():
    r = dispatch(
        "dir_fuzz https://conecta-hom.corp.assai.com.br/portal "
        "--extensions bak,old,zip --threads 10"
    )
    assert r.exit_code != 0
    assert "parametro obrigatorio ausente" in r.output
    assert "base" in r.output


def test_dispatch_tool_spec_parametro_desconhecido_nao_derruba_processo():
    r = dispatch("dir_fuzz base=http://127.0.0.1 extensions=bak,old")
    assert r.exit_code != 0
    # 'extensions' nao existe no schema do dir_fuzz -> erro de validacao
    # tratado, nao crash.
    assert "erro de validacao" in r.output


def test_dispatch_tool_spec_valido_continua_funcionando():
    # Garante que o caminho feliz (sintaxe canonica key=value) nao regrediu.
    r = dispatch("dir_fuzz base=http://127.0.0.1:1 threads=1")
    # Sem servidor real escutando, o resultado e uma falha de rede/timeout,
    # NUNCA um ToolValidationError/crash - a validacao em si deve passar.
    assert "erro de validacao" not in r.output
