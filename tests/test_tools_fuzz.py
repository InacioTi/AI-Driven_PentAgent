"""
Testes da Fase 24-B - fuzzer deterministico de parametros para injecao
(SQLi/XSS/SSTI) via inject_fuzz.

Cobre:
  - deteccao por assinatura (SQLi: erro de banco; XSS: reflexo sem
    escaping; SSTI: avaliacao heuristica de template), sem rede real
    (httpx.Client simulado, como o padrao ja usado para dirfuzz);
  - build/parse do ToolSpec inject_fuzz (url/param/category/payload_file);
  - alias de comando -> ToolSpec e ruido (loud);
  - Guard: inject_fuzz e CAUTION;
  - payload externo (--payload-file) reusa a MESMA infraestrutura de
    wordlists da Fase 13 (PENTAGENT_WORDLISTS_DIR);
  - ausencia de parametro (sem --param e sem query string) falha com erro
    claro, sem request nenhuma.
"""
from __future__ import annotations

import pytest

from pentagent.safety.guard import CAUTION, Guard
from pentagent.safety.scope import Scope
from pentagent.tools import fuzz as fuzz_mod
from pentagent.tools.base import parse_tool_call
from pentagent.tools.fuzz import inject_fuzz_cli, parse_inject_fuzz
from pentagent.tools.spec import ToolValidationError, build_command, get_spec, noise_of


class _FakeResponse:
    def __init__(self, status_code: int, text: str):
        self.status_code = status_code
        self.text = text


class _FakeClient:
    """httpx.Client simulado: decodifica o valor do parametro fuzzado (como
    um app real faria) e decide a resposta a partir dele - simula um alvo
    vulneravel que ecoa a entrada SEM sanitizacao."""

    def __init__(self, *_a, **_k):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *_a):
        return False

    def get(self, url, **_k):
        from urllib.parse import parse_qs, urlparse
        parsed = urlparse(url)
        if parsed.path == "/estatico":
            # endpoint deliberadamente SEGURO: sanitiza/ignora qualquer
            # entrada, nunca reflete nem gera erro - usado para provar
            # ausencia de falso positivo.
            return _FakeResponse(200, "<html>ok, nada encontrado</html>")
        qs = parse_qs(parsed.query, keep_blank_values=True)
        val = next((v[0] for v in qs.values() if v), "")
        if "'" in val:
            return _FakeResponse(500, "You have an error in your SQL syntax near '''")
        if "<script>" in val or "<svg" in val or "<img" in val:
            # reflete o payload DECODIFICADO cru na pagina (XSS refletido)
            return _FakeResponse(200, f"<html>busca: {val}</html>")
        if "7*7" in val:
            return _FakeResponse(200, "<html>resultado: 49</html>")
        return _FakeResponse(200, "<html>ok, nada encontrado</html>")


@pytest.fixture(autouse=True)
def _fake_httpx(monkeypatch):
    monkeypatch.setattr(fuzz_mod.httpx, "Client", _FakeClient)


# --------------------------------------------------------------------------- #
# Deteccao por assinatura
def test_inject_fuzz_detecta_sqli():
    out = inject_fuzz_cli("http://alvo/item?id=1 --category sqli")
    assert "[SQLI][param=id]" in out
    assert "assinatura de erro SQL" in out


def test_inject_fuzz_detecta_xss():
    out = inject_fuzz_cli("http://alvo/busca?id=1 --category xss")
    assert "[XSS][param=id]" in out
    assert "refletido sem escaping" in out


def test_inject_fuzz_detecta_ssti_heuristico():
    out = inject_fuzz_cli("http://alvo/calc?id=1 --category ssti")
    assert "[SSTI][param=id]" in out
    assert "possivel avaliacao de template" in out


def test_inject_fuzz_sem_indicio():
    out = inject_fuzz_cli("http://alvo/estatico?pagina=1 --category sqli,xss,ssti")
    assert "nenhum indicio encontrado" in out


def test_inject_fuzz_nota_heuristica_sempre_presente():
    out = inject_fuzz_cli("http://alvo/item?id=1 --category sqli")
    assert "SEMPRE revisar manualmente" in out


# --------------------------------------------------------------------------- #
# Parametros/erros
def test_inject_fuzz_sem_parametro_falha_sem_request(monkeypatch):
    def _boom(*_a, **_k):
        raise AssertionError("nao deveria fazer nenhuma requisicao")
    monkeypatch.setattr(fuzz_mod.httpx, "Client", _boom)
    out = inject_fuzz_cli("http://alvo/sem-query")
    assert out.startswith("[erro] nenhum parametro")


def test_inject_fuzz_param_explicito_mesmo_sem_query():
    out = inject_fuzz_cli("http://alvo/busca --param termo --category xss")
    assert "[XSS][param=termo]" in out or "nenhum indicio" in out


def test_inject_fuzz_categoria_invalida():
    out = inject_fuzz_cli("http://alvo/item?id=1 --category besteira")
    assert out.startswith("[erro] categoria desconhecida")


def test_inject_fuzz_max_payloads_limita_total():
    out = inject_fuzz_cli("http://alvo/estatico?id=1 --category sqli --max-payloads 2")
    assert "payloads_testados=2" in out


def test_inject_fuzz_sem_url_falha():
    out = inject_fuzz_cli("")
    assert out.startswith("[erro] uso:")


def test_inject_fuzz_url_sem_esquema_falha():
    out = inject_fuzz_cli("alvo/item?id=1")
    assert out.startswith("[erro] URL sem esquema")


# --------------------------------------------------------------------------- #
# Payload externo (SecLists-style), reusando PENTAGENT_WORDLISTS_DIR
def test_inject_fuzz_payload_file_externo(tmp_path, monkeypatch):
    payloads = tmp_path / "sqli-custom.txt"
    payloads.write_text("# comentario\n' OR 'x'='x\n\nadmin\n", encoding="utf-8")
    monkeypatch.delenv("PENTAGENT_WORDLISTS_DIR", raising=False)
    out = inject_fuzz_cli(
        f'http://alvo/item?id=1 --category custom --payload-file "{payloads}"')
    assert "payloads_testados=2" in out  # 2 linhas validas (comentario/vazia ignorados)
    assert "[CUSTOM][param=id]" in out  # payload com aspas simples dispara SQLi


def test_inject_fuzz_payload_file_ausente_retorna_erro():
    out = inject_fuzz_cli(
        "http://alvo/item?id=1 --category custom --payload-file nao_existe_999.txt")
    assert out.startswith("[erro] payload-file:")


def test_inject_fuzz_custom_sem_payload_file_falha():
    out = inject_fuzz_cli("http://alvo/item?id=1 --category custom")
    assert "exige --payload-file" in out


# --------------------------------------------------------------------------- #
# Parser
def test_parse_inject_fuzz_extrai_achados():
    out = inject_fuzz_cli("http://alvo/item?id=1 --category sqli")
    parsed = parse_inject_fuzz(out)
    assert parsed["ok"] is True
    assert parsed["count"] >= 1
    assert parsed["findings"][0]["category"] == "sqli"
    assert parsed["findings"][0]["param"] == "id"


def test_parse_inject_fuzz_sem_achados():
    out = inject_fuzz_cli("http://alvo/estatico?pagina=1 --category sqli")
    parsed = parse_inject_fuzz(out)
    assert parsed["ok"] is False and parsed["count"] == 0


# --------------------------------------------------------------------------- #
# ToolSpec / alias / ruido / Guard
def test_build_inject_fuzz_completo():
    cmd = build_command("inject_fuzz", {
        "url": "http://alvo/item?id=1", "param": "id", "category": "sqli,xss"})
    assert cmd == "inject_fuzz http://alvo/item?id=1 --param id --category sqli,xss"


def test_build_inject_fuzz_rejeita_param_com_injecao():
    with pytest.raises(ToolValidationError):
        build_command("inject_fuzz",
                      {"url": "http://alvo/item?id=1", "param": "id; rm -rf /"})


def test_inject_fuzz_risk_caution_noise_loud():
    spec = get_spec("inject_fuzz")
    assert spec.risk == "caution" and spec.noise == "loud"
    assert noise_of("inject_fuzz") == "loud"


def test_alias_fuzz():
    assert get_spec("fuzz").name == "inject_fuzz"
    assert get_spec("inject_fuzz").name == "inject_fuzz"


def test_inject_fuzz_e_nativo():
    tool, rest = parse_tool_call('inject_fuzz http://alvo/item?id=1 --category sqli')
    assert tool == "inject_fuzz"
    import pentagent.tools.base as base_mod
    assert tool in base_mod.NATIVE_TOOLS
    assert rest.startswith("http://alvo")


def test_guard_inject_fuzz_e_caution():
    guard = Guard(Scope(["alvo"]))
    decision = guard.evaluate("inject_fuzz http://alvo/item?id=1 --category sqli")
    assert decision.verdict == CAUTION, decision.reason
