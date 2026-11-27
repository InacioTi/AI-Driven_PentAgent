"""Testes para o achado real rodando Cybench contra OpenRouter (2026-11-27,
modelo openrouter/deepseek/deepseek-v4.1-flash-1017): a chamada do
supervisor falhou duas rodadas seguidas com 'Resposta sem conteudo
(content=null)', sempre apos o passo mais pesado de raciocinio -
reproduzivel, nao instabilidade aleatoria. Causa provavel: modelo de
raciocinio consome TODO o `max_tokens` (default fixo 1600, nenhum call
site do orchestrator sobrescreve) em raciocinio oculto
(`message.reasoning`/`reasoning_content`) antes de emitir `content`,
resultando em `content=null` com `finish_reason='length'`.

Cobre:
  * diagnostico explicito (finish_reason + se havia raciocinio oculto) na
    mensagem de erro, em vez do generico "sem conteudo";
  * quando finish_reason == 'length' e ha retry sobrando, a PROXIMA
    tentativa usa max_tokens bem maior (4x, teto 16000) e tem sucesso;
  * content=null com finish_reason != 'length' (ex: 'content_filter') NAO
    aumenta max_tokens - o orcamento so escala no cenario especifico de
    truncamento por raciocinio;
  * uma chamada normal (sem content=null) nao muda de comportamento.
"""
import json
import time

import httpx
import pytest

from pentagent.llm import LLMClient, LLMError


class _FakeResponse:
    def __init__(self, status_code: int, payload: dict):
        self.status_code = status_code
        self._payload = payload
        self.text = json.dumps(payload)

    def json(self):
        return self._payload


def _ok_payload(content="feito"):
    return {
        "choices": [{"message": {"content": content}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5},
    }


def _null_payload(finish_reason="length", reasoning=None):
    msg = {"content": None}
    if reasoning:
        msg["reasoning"] = reasoning
    return {
        "choices": [{"message": msg, "finish_reason": finish_reason}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 1600},
    }


@pytest.fixture(autouse=True)
def _chave(monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_KEY", "chave-teste")
    monkeypatch.setattr(time, "sleep", lambda *_a, **_k: None)


def _client():
    return LLMClient(provider="openrouter",
                     model="deepseek/deepseek-v4.1-flash-1017",
                     max_retries=2)


def test_content_null_finish_reason_length_tenta_de_novo_com_mais_tokens(monkeypatch):
    calls = []

    def fake_post(url, headers=None, json=None, timeout=None):
        calls.append(dict(json))
        if len(calls) == 1:
            return _FakeResponse(200, _null_payload(
                finish_reason="length", reasoning="pensando muito..."))
        return _FakeResponse(200, _ok_payload("resposta final"))

    monkeypatch.setattr(httpx, "post", fake_post)
    client = _client()
    out = client.chat("sistema", "usuario", max_tokens=1600)
    assert out == "resposta final"
    assert len(calls) == 2
    assert calls[0]["max_tokens"] == 1600
    assert calls[1]["max_tokens"] == 1600 * 4  # escalou so por causa do length


def test_content_null_escalacao_tem_teto(monkeypatch):
    calls = []

    def fake_post(url, headers=None, json=None, timeout=None):
        calls.append(dict(json))
        return _FakeResponse(200, _null_payload(finish_reason="length"))

    monkeypatch.setattr(httpx, "post", fake_post)
    client = _client()
    with pytest.raises(LLMError):
        client.chat("sistema", "usuario", max_tokens=5000)
    # 3 tentativas (max_retries=2): 5000 -> 16000 (teto, nao 20000) -> 16000
    assert [c["max_tokens"] for c in calls] == [5000, 16000, 16000]


def test_content_null_finish_reason_nao_length_nao_escala_tokens(monkeypatch):
    calls = []

    def fake_post(url, headers=None, json=None, timeout=None):
        calls.append(dict(json))
        return _FakeResponse(200, _null_payload(finish_reason="content_filter"))

    monkeypatch.setattr(httpx, "post", fake_post)
    client = _client()
    with pytest.raises(LLMError) as exc:
        client.chat("sistema", "usuario", max_tokens=1600)
    assert all(c["max_tokens"] == 1600 for c in calls)
    assert "content_filter" in str(exc.value)


def test_content_null_mensagem_de_erro_tem_diagnostico(monkeypatch):
    def fake_post(url, headers=None, json=None, timeout=None):
        return _FakeResponse(200, _null_payload(
            finish_reason="length", reasoning="raciocinio oculto aqui"))

    monkeypatch.setattr(httpx, "post", fake_post)
    client = _client()
    with pytest.raises(LLMError) as exc:
        LLMClient(provider="openrouter", model="x", max_retries=0).chat(
            "sistema", "usuario")
    msg = str(exc.value)
    assert "finish_reason=length" in msg
    assert "tinha_raciocinio_oculto=True" in msg


def test_chamada_normal_sem_content_null_nao_muda(monkeypatch):
    calls = []

    def fake_post(url, headers=None, json=None, timeout=None):
        calls.append(dict(json))
        return _FakeResponse(200, _ok_payload("tudo certo"))

    monkeypatch.setattr(httpx, "post", fake_post)
    client = _client()
    out = client.chat("sistema", "usuario", max_tokens=1600)
    assert out == "tudo certo"
    assert len(calls) == 1
    assert calls[0]["max_tokens"] == 1600
