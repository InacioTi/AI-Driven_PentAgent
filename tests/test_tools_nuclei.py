"""
Testes da Fase 24-A - scanner de vulnerabilidades conhecidas (Nuclei).

Cobre:
  - build/build_argv do ToolSpec nuclei_run (url, tags, severity, rate_limit);
  - parser tolerante da saida -jsonl (uma vulnerabilidade = uma linha JSON);
  - alias de comando -> ToolSpec e ruido (loud);
  - Guard: nuclei_run (e o binario "nuclei" via shell cru) sao CAUTION;
  - nao e ferramenta nativa (cai no shell, como sqlmap/dirsearch).
"""
from __future__ import annotations

import pytest

from pentagent.safety.guard import CAUTION, Guard
from pentagent.safety.scope import Scope
from pentagent.tools import base as base_mod
from pentagent.tools.base import parse_tool_call
from pentagent.tools.spec import (
    ToolValidationError,
    build_command,
    get_spec,
    noise_of,
    parse_nuclei_run,
)


# --------------------------------------------------------------------------- #
# Build
def test_build_nuclei_run_minimo():
    cmd = build_command("nuclei_run", {"url": "http://alvo"})
    # rate_limit tem default=150 (nuclei -rl), entao mesmo o uso minimo o inclui.
    # -H "User-Agent: ..." substitui o default "Go-http-client/1.1" do Go
    # (task: evitar assinatura trivial de ferramenta) - ver
    # pentagent/tools/useragent.py.
    assert cmd.startswith('nuclei -u "http://alvo" -jsonl -silent -H "User-Agent: ')
    assert cmd.endswith(' -rl 150')


def test_build_nuclei_run_completo():
    cmd = build_command("nuclei_run", {
        "url": "http://alvo", "tags": "cve,exposed-panels",
        "severity": "medium,high,critical", "rate_limit": 50})
    assert cmd.startswith('nuclei -u "http://alvo" -jsonl -silent')
    assert " -tags cve,exposed-panels" in cmd
    assert " -severity medium,high,critical" in cmd
    assert cmd.endswith(" -rl 50")


def test_build_nuclei_run_sem_url_falha():
    with pytest.raises(ToolValidationError):
        build_command("nuclei_run", {})


def test_build_nuclei_run_rejeita_tags_com_injecao():
    with pytest.raises(ToolValidationError):
        build_command("nuclei_run", {"url": "http://alvo",
                                     "tags": "cve; rm -rf /"})


def test_build_nuclei_run_rejeita_rate_limit_acima_do_teto():
    with pytest.raises(ToolValidationError):
        build_command("nuclei_run", {"url": "http://alvo", "rate_limit": 5000})


def test_argv_nuclei_run():
    spec = get_spec("nuclei_run")
    argv = spec.argv({"url": "http://alvo", "tags": "cve", "rate_limit": 10})
    # -H "User-Agent: ..." substitui o default "Go-http-client/1.1" do Go.
    assert argv[:5] == ["nuclei", "-u", "http://alvo", "-jsonl", "-silent"]
    assert argv[5] == "-H" and argv[6].startswith("User-Agent: ")
    assert argv[7:] == ["-tags", "cve", "-rl", "10"]


# --------------------------------------------------------------------------- #
# Risco / ruido
def test_nuclei_risk_caution_noise_loud():
    spec = get_spec("nuclei_run")
    assert spec.risk == "caution"
    assert spec.noise == "loud"
    assert noise_of("nuclei_run") == "loud"


def test_alias_nuclei():
    assert get_spec("nuclei").name == "nuclei_run"
    assert get_spec("nuclei_run").name == "nuclei_run"


def test_nuclei_nao_e_nativo_e_cai_no_shell():
    tool, rest = parse_tool_call('nuclei -u "http://alvo" -jsonl -silent')
    assert tool == "nuclei"
    assert tool not in base_mod.NATIVE_TOOLS
    assert tool not in base_mod.TYPED_TOOLS  # executado via run_shell
    assert rest.startswith("nuclei")


# --------------------------------------------------------------------------- #
# Guard
def test_guard_nuclei_run_e_caution():
    guard = Guard(Scope(["example.com"]))
    decision = guard.evaluate('nuclei -u "http://example.com" -jsonl -silent')
    assert decision.verdict == CAUTION, decision.reason


def test_guard_nuclei_caution_mesmo_via_cmd_cru():
    guard = Guard(Scope(["example.com"]))
    decision = guard.evaluate('cmd nuclei -u http://example.com -t cve/')
    assert decision.verdict == CAUTION, decision.reason


# --------------------------------------------------------------------------- #
# Parser
NUCLEI_JSONL_OUT = (
    '{"template-id":"CVE-2021-44228-log4j","info":{"name":"Log4j RCE",'
    '"severity":"critical"},"host":"http://127.0.0.1:8008",'
    '"matched-at":"http://127.0.0.1:8008/"}\n'
    '{"template-id":"exposed-panel-phpmyadmin","info":{"name":"phpMyAdmin '
    'Panel","severity":"low"},"matched-at":"http://127.0.0.1:8008/pma/"}\n'
    '[INF] algum log que escapou do -silent, nao e JSON\n'
)


def test_parse_nuclei_run_extrai_achados():
    parsed = parse_nuclei_run(NUCLEI_JSONL_OUT)
    assert parsed["ok"] is True and parsed["count"] == 2
    ids = [f["template_id"] for f in parsed["found"]]
    assert "CVE-2021-44228-log4j" in ids
    crit = next(f for f in parsed["found"] if f["template_id"] == "CVE-2021-44228-log4j")
    assert crit["severity"] == "critical"
    assert crit["matched_at"] == "http://127.0.0.1:8008/"


def test_parse_nuclei_run_saida_vazia():
    assert parse_nuclei_run("")["count"] == 0
    assert parse_nuclei_run("")["ok"] is False


def test_parse_nuclei_run_tolera_linha_invalida():
    parsed = parse_nuclei_run('nao e json\n{"template-id":"x","matched-at":"http://a"}\n')
    assert parsed["count"] == 1
    assert parsed["found"][0]["template_id"] == "x"
