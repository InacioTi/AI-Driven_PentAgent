"""
Testes da Fase 13 - ferramentas de mercado (dirsearch/feroxbuster) + wordlists.

Cobre:
  - resolve_wordlist/load_wordlist (PENTAGENT_WORDLISTS_DIR, caminho direto,
    arquivo ausente, injecao de shell e fuga da pasta autorizada);
  - build/parse dos ToolSpecs dirsearch_run e feroxbuster_run (e do dir_fuzz
    com wordlist externa);
  - diff de escopo: o caminho da wordlist NAO conta como dominio (falso
    "fora do escopo"), mas a URL real do comando continua sendo validada;
  - Guard: as ferramentas de enumeracao de conteudo sao SAFE;
  - alias de comando -> ToolSpec e ruido das ferramentas;
  - dispatch nativo do dirfuzz somando a wordlist externa (httpx simulado).
"""
from __future__ import annotations

import os

import pytest

from pentagent.safety.guard import SAFE, Guard
from pentagent.safety.scope import Scope
from pentagent.tools import base as base_mod
from pentagent.tools import http as http_mod
from pentagent.tools.base import parse_tool_call
from pentagent.tools.spec import (
    ToolValidationError,
    build_command,
    get_spec,
    load_wordlist,
    noise_of,
    parse_dirsearch,
    parse_feroxbuster,
    resolve_wordlist,
)


@pytest.fixture
def wordlist_dir(tmp_path):
    """Pasta de wordlists com um arquivo no formato SecLists (comentarios)."""
    d = tmp_path / "seclists"
    d.mkdir()
    wl = d / "common.txt"
    wl.write_text(
        "# SecLists - Discovery/Web-Content/common.txt\n"
        "admin\n"
        "\n"
        "backup.zip\n"
        "  /api/v1  \n"
        "achou.txt\n",
        encoding="utf-8",
    )
    return d, wl


# --------------------------------------------------------------------------- #
# Resolucao e leitura de wordlists
def test_resolve_wordlist_por_nome_no_env(wordlist_dir, monkeypatch):
    d, wl = wordlist_dir
    monkeypatch.setenv("PENTAGENT_WORDLISTS_DIR", str(d))
    resolved = resolve_wordlist("common.txt")
    assert os.path.isfile(resolved)
    assert os.path.basename(resolved) == "common.txt"


def test_resolve_wordlist_por_caminho_direto(wordlist_dir, monkeypatch):
    _d, wl = wordlist_dir
    monkeypatch.delenv("PENTAGENT_WORDLISTS_DIR", raising=False)
    resolved = resolve_wordlist(str(wl))
    assert os.path.isfile(resolved)
    assert os.path.basename(resolved) == "common.txt"


def test_resolve_wordlist_ausente_falha(monkeypatch):
    monkeypatch.delenv("PENTAGENT_WORDLISTS_DIR", raising=False)
    with pytest.raises(ToolValidationError):
        resolve_wordlist("nao_existe_123.txt")


def test_resolve_wordlist_rejeita_metacaracteres(wordlist_dir, monkeypatch):
    d, _wl = wordlist_dir
    monkeypatch.setenv("PENTAGENT_WORDLISTS_DIR", str(d))
    for payload in ("common.txt; rm -rf /", "common.txt|whoami",
                    "common.txt`id`", "common.txt$(id)", "common.txt>out"):
        with pytest.raises(ToolValidationError):
            resolve_wordlist(payload)


def test_resolve_wordlist_nao_escapa_da_pasta_autorizada(tmp_path, monkeypatch):
    d = tmp_path / "seclists"
    d.mkdir()
    (d / "common.txt").write_text("admin\n", encoding="utf-8")
    fora = tmp_path / "fora.txt"
    fora.write_text("segredo\n", encoding="utf-8")
    monkeypatch.setenv("PENTAGENT_WORDLISTS_DIR", str(d))
    with pytest.raises(ToolValidationError):
        resolve_wordlist(str(fora))


def test_load_wordlist_ignora_vazias_e_comentarios(wordlist_dir, monkeypatch):
    _d, wl = wordlist_dir
    monkeypatch.delenv("PENTAGENT_WORDLISTS_DIR", raising=False)
    entries = load_wordlist(str(wl))
    assert entries == ["admin", "backup.zip", "/api/v1", "achou.txt"]


def test_load_wordlist_ausente_falha():
    with pytest.raises(ToolValidationError):
        load_wordlist("nao_existe_456.txt")


# --------------------------------------------------------------------------- #
# Build dos comandos
def test_build_dir_fuzz_com_wordlist(wordlist_dir, monkeypatch):
    _d, wl = wordlist_dir
    monkeypatch.delenv("PENTAGENT_WORDLISTS_DIR", raising=False)
    cmd = build_command("dir_fuzz", {"base": "http://alvo", "wordlist": str(wl)})
    assert cmd.startswith("dirfuzz http://alvo ")
    assert "--threads 12" in cmd and " --wordlist " in cmd
    assert resolve_wordlist(str(wl)) in cmd


def test_build_dirsearch_run_completo(wordlist_dir, monkeypatch):
    _d, wl = wordlist_dir
    monkeypatch.delenv("PENTAGENT_WORDLISTS_DIR", raising=False)
    cmd = build_command("dirsearch_run", {
        "url": "http://alvo", "wordlist": str(wl),
        "extensions": "php,html", "threads": 15})
    assert cmd.startswith('dirsearch -u "http://alvo" --format=plain --no-color -q')
    assert f'-w "{resolve_wordlist(str(wl))}"' in cmd
    assert " -e php,html" in cmd
    assert cmd.endswith("-t 15")


def test_build_feroxbuster_run_completo(wordlist_dir, monkeypatch):
    _d, wl = wordlist_dir
    monkeypatch.delenv("PENTAGENT_WORDLISTS_DIR", raising=False)
    cmd = build_command("feroxbuster_run", {
        "url": "http://alvo", "wordlist": str(wl), "threads": 10})
    assert cmd.startswith('feroxbuster -u "http://alvo" --no-state --quiet')
    assert f'-w "{resolve_wordlist(str(wl))}"' in cmd
    assert cmd.endswith("-t 10")


def test_build_dirsearch_run_sem_wordlist():
    cmd = build_command("dirsearch_run", {"url": "http://alvo"})
    assert " -w " not in cmd


def test_build_dirsearch_rejeita_wordlist_com_injecao():
    with pytest.raises(ToolValidationError):
        build_command("dirsearch_run",
                      {"url": "http://alvo", "wordlist": "common.txt; id"})


def test_build_dirsearch_rejeita_threads_acima_do_teto():
    with pytest.raises(ToolValidationError):
        build_command("dirsearch_run", {"url": "http://alvo", "threads": 999})


def test_dirsearch_risk_safe_noise_moderate():
    spec = get_spec("dirsearch_run")
    assert spec.risk == "safe" and spec.noise == "moderate"
    assert get_spec("feroxbuster_run").risk == "safe"


# --------------------------------------------------------------------------- #
# Parsers
DIRSEARCH_OUT = """Target: http://127.0.0.1:8008/

[10:00:00] Starting:
[10:00:01] 200 -  1KB  - /admin/
[10:00:01] 301 -  185B - /download  ->  /download/
[10:00:02] 403 -  276B - /.htaccess
[10:00:05] 404 -   12B - /wp-admin/
"""

FEROXBUSTER_OUT = """200      GET       12l      34w      567c http://127.0.0.1:8008/admin/
301      GET        9l      28w      322c http://127.0.0.1:8008/download => http://127.0.0.1:8008/download/
403      GET        7l      18w      199c http://127.0.0.1:8008/.git/config
"""


def test_parse_dirsearch_extrai_achados():
    parsed = parse_dirsearch(DIRSEARCH_OUT)
    assert parsed["ok"] is True and parsed["count"] == 4
    paths = [f["path"] for f in parsed["found"]]
    assert "/admin/" in paths and "/.htaccess" in paths
    assert parsed["found"][0]["status"] == 200
    redir = next(f for f in parsed["found"] if f["path"] == "/download")
    assert redir["redirect"] == "/download/"


def test_parse_dirsearch_saida_vazia():
    parsed = parse_dirsearch("[10:00:00] Starting:\nnenhum resultado\n")
    assert parsed["count"] == 0 and parsed["ok"] is False


def test_parse_feroxbuster_extrai_achados():
    parsed = parse_feroxbuster(FEROXBUSTER_OUT)
    assert parsed["ok"] is True and parsed["count"] == 3
    assert parsed["found"][0]["url"] == "http://127.0.0.1:8008/admin/"
    redir = next(f for f in parsed["found"] if f["url"].endswith("/download"))
    assert redir["redirect"] == "http://127.0.0.1:8008/download/"


def test_parse_feroxbuster_saida_vazia():
    assert parse_feroxbuster("")["count"] == 0


# --------------------------------------------------------------------------- #
# Escopo: wordlist nao e alvo de rede
def test_scope_wordlist_nao_e_lida_como_dominio():
    sc = Scope(["example.com"])
    ok, motivo = sc.check_command(
        'dirsearch -u "http://example.com" -w "/opt/seclists/common.txt" -t 20')
    assert ok, motivo


def test_scope_dirfuzz_com_wordlist_de_caminho_local():
    sc = Scope(["127.0.0.1"])
    ok, motivo = sc.check_command(
        'dirfuzz http://127.0.0.1:8008 --wordlist "C:/tools/seclists/common.txt"')
    assert ok, motivo


def test_scope_ainda_bloqueia_alvo_fora_do_escopo():
    sc = Scope(["example.com"])
    ok, motivo = sc.check_command(
        'dirsearch -u "http://evil.com" -w "/opt/seclists/common.txt"')
    assert not ok and "evil.com" in motivo


def test_scope_denylist_tem_precedencia_em_ferramenta_de_conteudo():
    sc = Scope(["example.com"], deny_entries=["example.com"])
    ok, motivo = sc.check_command(
        'feroxbuster -u "http://example.com" -w "common.txt"')
    assert not ok and "NAO autorizado" in motivo


# --------------------------------------------------------------------------- #
# Guard
def test_guard_dirsearch_safe():
    guard = Guard(Scope(["example.com"]))
    decision = guard.evaluate(
        'dirsearch -u "http://example.com" -w "common.txt" -t 20')
    assert decision.verdict == SAFE, decision.reason


def test_guard_feroxbuster_safe_com_wordlist_absoluta():
    guard = Guard(Scope(["example.com"]))
    decision = guard.evaluate(
        'feroxbuster -u "http://example.com" -w "/opt/lists/common.txt" -t 25')
    assert decision.verdict == SAFE, decision.reason


# --------------------------------------------------------------------------- #
# Alias / ruido / dispatch
def test_alias_dirsearch_e_feroxbuster():
    assert get_spec("dirsearch").name == "dirsearch_run"
    assert get_spec("feroxbuster").name == "feroxbuster_run"
    assert get_spec("dirsearch_run").name == "dirsearch_run"


def test_noise_das_ferramentas_de_conteudo():
    assert noise_of("dirsearch -u http://alvo") == "moderate"
    assert noise_of("feroxbuster_run") == "moderate"


def test_dirsearch_nao_e_nativo_e_cai_no_shell():
    tool, rest = parse_tool_call('dirsearch -u "http://alvo"')
    assert tool == "dirsearch"
    assert tool not in base_mod.NATIVE_TOOLS
    assert tool not in base_mod.TYPED_TOOLS  # executado via run_shell
    assert rest.startswith("dirsearch")


def test_run_dirfuzz_repassa_e_extrai_wordlist(monkeypatch):
    capturado = {}

    def fake_dirfuzz(base_url, timeout=8.0, threads=12, extra_paths=None,
                     wordlist=None):
        capturado.update(base=base_url, threads=threads, wordlist=wordlist)
        return "ok"

    monkeypatch.setattr(base_mod, "dirfuzz", fake_dirfuzz)
    out = base_mod._run_dirfuzz(
        'http://alvo --threads 5 --wordlist "C:/lists/common.txt"')
    assert out == "ok"
    assert capturado == {"base": "http://alvo", "threads": 5,
                         "wordlist": "C:/lists/common.txt"}


# --------------------------------------------------------------------------- #
# dirfuzz nativo somando wordlist externa (httpx simulado, sem rede)
class _FakeResponse:
    def __init__(self, status_code: int):
        self.status_code = status_code
        self.content = b"x" * 10
        self.text = "ok"
        self.headers: dict = {}


class _FakeClient:
    def __init__(self, *_a, **_k):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *_a):
        return False

    def get(self, url, **_k):
        return _FakeResponse(200 if url.endswith("/achou.txt") else 404)


def test_dirfuzz_nativo_soma_wordlist_externa(monkeypatch, wordlist_dir):
    _d, wl = wordlist_dir
    monkeypatch.setattr(http_mod.httpx, "Client", _FakeClient)
    out = http_mod.dirfuzz("http://127.0.0.1:8008", wordlist=str(wl))
    assert "/achou.txt" in out
    assert "caminhos testados" in out


def test_dirfuzz_wordlist_invalida_retorna_erro(monkeypatch):
    monkeypatch.setattr(http_mod.httpx, "Client", _FakeClient)
    out = http_mod.dirfuzz("http://127.0.0.1:8008",
                           wordlist="nao_existe_789.txt")
    assert out.startswith("[erro] wordlist:")
