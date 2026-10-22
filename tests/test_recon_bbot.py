"""
Fase 19 - Recon multi-fonte via bbot (bbot_run).

Cobre:
  - bbot_run_cli: binario ausente, parse de output.ndjson (multiplos tipos,
    linhas malformadas toleradas), timeout, erro de subprocess, codigo de
    saida != 0;
  - parse_bbot_run: parser estruturado do relatorio;
  - ToolSpec/build_command: validacao de parametros e comando canonico;
  - Guard: bbot_run e CAUTION por padrao (qualquer target), mesmo sem
    nenhum modulo "obviamente agressivo" selecionado - decisao
    conservadora documentada em pentagent/safety/guard.py;
  - Scope: precedencia sobre CAUTION - alvo fora do escopo e BLOCKED antes
    de qualquer consideracao de risco;
  - timeout estendido: dispatch() usa um teto de 600s para bbot_run (em vez
    do teto generico de 60s dos demais nativos), mas nunca excede o que o
    operador pediu;
  - dispatch()/run_native(): roteamento ate bbot_run_cli;
  - engagements.profiles: bbot_run aparece no recon de web/infra/cloud/identity.

Tudo mockado (bbot nao esta instalado neste ambiente - sem rede, sem
subprocess real).
"""
from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from pentagent.engagements.profiles import PROFILES
from pentagent.safety.guard import BLOCKED, CAUTION, Guard
from pentagent.safety.scope import Scope
from pentagent.tools import recon
from pentagent.tools.base import NATIVE_TOOLS, dispatch
from pentagent.tools.spec import ToolValidationError, build_command, get_spec


def _write_ndjson(tmp_path, events):
    scan_dir = tmp_path / "scan1"
    scan_dir.mkdir()
    with open(scan_dir / "output.ndjson", "w") as f:
        for ev in events:
            f.write(json.dumps(ev) + "\n")
        f.write("linha invalida nao-json\n")  # tolerada, nunca derruba o parse
    return tmp_path


def _run_with_fake_bbot(tmp_path, events, returncode=0, stderr=""):
    _write_ndjson(tmp_path, events)
    with patch.object(recon.shutil, "which", return_value="/usr/bin/bbot"), \
         patch.object(recon.tempfile, "TemporaryDirectory") as mock_tmp, \
         patch.object(recon.subprocess, "run") as mock_run:
        mock_tmp.return_value.__enter__.return_value = str(tmp_path)
        mock_run.return_value = MagicMock(returncode=returncode, stdout="",
                                          stderr=stderr)
        return recon.bbot_run_cli("example.com --flags subdomain-enum "
                                  "--modules shodan,intelx"), mock_run


# --------------------------------------------------------------------------- #
def test_bbot_run_cli_binario_ausente():
    with patch.object(recon.shutil, "which", return_value=None):
        out = recon.bbot_run_cli("example.com")
    assert out.startswith("[erro] binario 'bbot' nao encontrado")
    assert "nunca le/grava/loga essas chaves" in out


def test_bbot_run_cli_sem_argumentos():
    out = recon.bbot_run_cli("")
    assert out.startswith("[erro] uso:")


def test_bbot_run_cli_parseia_eventos_e_argv(tmp_path):
    events = [
        {"type": "DNS_NAME", "data": {"host": "sub1.example.com"}},
        {"type": "DNS_NAME", "data": {"host": "sub2.example.com"}},
        {"type": "OPEN_TCP_PORT", "data": {"host": "sub1.example.com:443"}},
    ]
    out, mock_run = _run_with_fake_bbot(tmp_path, events)
    assert "eventos_brutos=3" in out
    assert "[DNS_NAME] 2 achado(s): sub1.example.com, sub2.example.com" in out
    assert "[OPEN_TCP_PORT] 1 achado(s): sub1.example.com:443" in out
    assert "SUGESTAO para revisao humana" in out
    argv = mock_run.call_args.args[0]
    assert argv[:3] == ["/usr/bin/bbot", "-t", "example.com"]
    assert "-f" in argv and "subdomain-enum" in argv
    assert "-m" in argv and "shodan" in argv and "intelx" in argv


def test_bbot_run_cli_sem_eventos(tmp_path):
    out, _ = _run_with_fake_bbot(tmp_path, [])
    assert "eventos_brutos=0" in out
    assert "nenhum evento capturado" in out


def test_bbot_run_cli_codigo_saida_diferente_de_zero(tmp_path):
    out, _ = _run_with_fake_bbot(tmp_path, [], returncode=1,
                                 stderr="erro: modulo shodan sem api key\n")
    assert "aviso: bbot saiu com codigo 1" in out
    assert "erro: modulo shodan sem api key" in out


def test_bbot_run_cli_timeout(tmp_path):
    import subprocess as sp
    with patch.object(recon.shutil, "which", return_value="/usr/bin/bbot"), \
         patch.object(recon.subprocess, "run",
                      side_effect=sp.TimeoutExpired(cmd="bbot", timeout=5)):
        out = recon.bbot_run_cli("example.com", timeout=5)
    assert out == "[erro] bbot_run: timeout apos 5s"


def test_bbot_run_cli_erro_subprocess():
    with patch.object(recon.shutil, "which", return_value="/usr/bin/bbot"), \
         patch.object(recon.subprocess, "run",
                      side_effect=OSError("binario corrompido")):
        out = recon.bbot_run_cli("example.com")
    assert out.startswith("[erro nativo] bbot_run: OSError")


def test_read_bbot_events_tolera_linha_malformada(tmp_path):
    _write_ndjson(tmp_path, [{"type": "DNS_NAME", "data": {"host": "x.com"}}])
    events = recon._read_bbot_events(Path(tmp_path))
    assert len(events) == 1
    assert events[0]["type"] == "DNS_NAME"


# --------------------------------------------------------------------------- #
# parse_bbot_run
def test_parse_bbot_run(tmp_path):
    events = [
        {"type": "DNS_NAME", "data": {"host": "sub1.example.com"}},
        {"type": "DNS_NAME", "data": {"host": "sub2.example.com"}},
    ]
    out, _ = _run_with_fake_bbot(tmp_path, events)
    parsed = recon.parse_bbot_run(out)
    assert parsed["target"] == "example.com"
    assert parsed["raw_event_count"] == 2
    assert parsed["by_type"]["DNS_NAME"] == ["sub1.example.com", "sub2.example.com"]
    assert parsed["exit_code_warning"] is False


def test_parse_bbot_run_com_aviso(tmp_path):
    out, _ = _run_with_fake_bbot(tmp_path, [], returncode=1, stderr="falhou\n")
    parsed = recon.parse_bbot_run(out)
    assert parsed["exit_code_warning"] is True


# --------------------------------------------------------------------------- #
# ToolSpec / build_command / aliases
def test_tool_spec_registrado():
    spec = get_spec("bbot_run")
    assert spec is not None
    assert spec.risk == "caution"


def test_build_command():
    cmd = build_command("bbot", {"target": "example.com",
                                 "flags": "subdomain-enum",
                                 "modules": "shodan,intelx"})
    assert cmd == ("bbot_run example.com --flags subdomain-enum "
                   "--modules shodan,intelx")


def test_build_command_minimo():
    cmd = build_command("bbot_run", {"target": "example.com"})
    assert cmd == "bbot_run example.com"


def test_build_command_target_invalido_rejeitado():
    with pytest.raises(ToolValidationError):
        build_command("bbot", {"target": "alvo com espaco"})


def test_alias_bbot_resolve():
    assert get_spec("bbot") is get_spec("bbot_run")


# --------------------------------------------------------------------------- #
# Guard / Scope
def test_guard_caution_mesmo_sem_modulos_agressivos():
    g = Guard(Scope(["example.com"]))
    d = g.evaluate("bbot_run example.com --flags passive")
    assert d.verdict == CAUTION


def test_guard_blocked_tem_precedencia_sobre_caution():
    g = Guard(Scope(["outro.com"]))
    d = g.evaluate("bbot_run example.com")
    assert d.verdict == BLOCKED
    assert "escopo" in d.reason


def test_scope_permite_quando_target_na_allowlist():
    sc = Scope(["example.com"])
    ok, motivo = sc.check_command("bbot_run example.com --flags subdomain-enum")
    assert ok, motivo


def test_scope_cobre_cidr():
    sc = Scope(["10.0.0.0/24"])
    ok, motivo = sc.check_command("bbot_run 10.0.0.5")
    assert ok, motivo
    ok2, motivo2 = sc.check_command("bbot_run 10.0.1.5")
    assert not ok2


# --------------------------------------------------------------------------- #
# dispatch() / timeout estendido
def test_dispatch_roteia_para_bbot_run_cli():
    assert "bbot_run" in NATIVE_TOOLS
    with patch("pentagent.tools.base.bbot_run_cli",
              return_value="bbot_run: target=example.com eventos_brutos=0") as m:
        res = dispatch("bbot_run example.com", timeout=90)
    assert res.exit_code == 0
    assert "example.com" in res.output
    m.assert_called_once_with("example.com", timeout=90)


def test_dispatch_bbot_run_teto_600s_nao_60s():
    with patch("pentagent.tools.base.bbot_run_cli", return_value="") as m:
        dispatch("bbot_run example.com", timeout=5000)
    assert m.call_args.kwargs["timeout"] == 600


def test_dispatch_outros_nativos_continuam_com_teto_60s():
    with patch("pentagent.tools.base.http_probe", return_value="ok") as m:
        dispatch("http_probe http://x", timeout=5000)
    assert m.call_args.kwargs["timeout"] == 60


# --------------------------------------------------------------------------- #
# engagements.profiles: bbot_run no recon de web/infra/cloud/identity
@pytest.mark.parametrize("type_id", ["web", "infra", "cloud", "identity"])
def test_bbot_run_no_recon_dos_tipos_de_pentest(type_id):
    eng = PROFILES[type_id]
    recon_items = eng.by_phase("recon")
    assert any("bbot_run" in i.tools for i in recon_items)
    item = next(i for i in recon_items if "bbot_run" in i.tools)
    assert item.risk == "caution"
    assert item.gate is True
