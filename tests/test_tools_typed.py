"""
Testes da camada de ferramentas TIPADAS (Fase 3).

Cobrem:
  - montagem correta do comando a partir do schema (build_command);
  - rejeicao de argumentos fora do schema (ToolValidationError);
  - parsing estruturado da saida (nmap XML, http_probe);
  - integracao no orquestrador: chamada tipada valida executa; invalida e
    registrada como falha SEM executar (nem chega ao Guard/dispatch).
"""
from __future__ import annotations

import importlib.util
import json
import threading
from pathlib import Path

import pytest

from pentagent.llm import MockClient
from pentagent.orchestrator import Orchestrator, RunConfig
from pentagent.safety.audit import AuditLog
from pentagent.tools.spec import (
    TOOL_SPECS, ToolValidationError, build_command, get_spec, parse_nmap_xml,
    parse_http_probe, catalog_text_typed,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent


# --------------------------------------------------------------------------- #
# Montagem correta do comando
def test_build_http_request_get():
    cmd = build_command("http_request", {"url": "http://alvo/api"})
    assert cmd == "http_request get http://alvo/api"


def test_build_http_request_com_opcoes():
    cmd = build_command("http_request", {
        "method": "POST", "url": "http://alvo/login",
        "headers": {"X-Test": "1"}, "body": "a=1", "follow": True})
    assert cmd.startswith("http_request post http://alvo/login ")
    assert '"follow": true' in cmd and '"body": "a=1"' in cmd


def test_build_nmap_scan_safe():
    cmd = build_command("nmap_scan", {"host": "10.0.0.5"})
    assert cmd == "nmap -Pn -sT -sV -p 1-1000 -oX - 10.0.0.5"


def test_build_nmap_scan_full():
    cmd = build_command("nmap_scan", {"host": "10.0.0.5", "profile": "full"})
    assert "-p- " in cmd and cmd.endswith("10.0.0.5")


def test_build_sqlmap_caution_flag():
    spec = get_spec("sqlmap_run")
    assert spec.risk == "caution"
    cmd = build_command("sqlmap_run", {"url": "http://alvo/item?id=1", "level": 2})
    assert cmd.startswith("sqlmap -u http://alvo/item?id=1 --batch")
    assert "--level=2" in cmd


# --------------------------------------------------------------------------- #
# Rejeicao de argumentos fora do schema
def test_rejeita_profile_invalido():
    with pytest.raises(ToolValidationError) as e:
        build_command("nmap_scan", {"host": "10.0.0.5", "profile": "turbo"})
    assert "profile" in str(e.value)


def test_rejeita_host_ausente():
    with pytest.raises(ToolValidationError):
        build_command("nmap_scan", {"ports": "80"})


def test_rejeita_ports_com_letras():
    with pytest.raises(ToolValidationError):
        build_command("nmap_scan", {"host": "10.0.0.5", "ports": "abc"})


def test_rejeita_parametro_desconhecido():
    with pytest.raises(ToolValidationError) as e:
        build_command("nmap_scan", {"host": "10.0.0.5", "flags": "-sS"})
    assert "desconhecido" in str(e.value)


def test_rejeita_threads_fora_do_intervalo():
    with pytest.raises(ToolValidationError):
        build_command("dir_fuzz", {"base": "http://alvo", "threads": 999})

def test_rejeita_metodo_http_invalido():
    with pytest.raises(ToolValidationError):
        build_command("http_request", {"method": "TRACE", "url": "http://alvo"})


def test_rejeita_url_sem_esquema():
    with pytest.raises(ToolValidationError):
        build_command("http_request", {"url": "alvo/api"})


def test_rejeita_ferramenta_tipada_desconhecida():
    with pytest.raises(ToolValidationError):
        build_command("metasploit_run", {"x": 1})


# --------------------------------------------------------------------------- #
# Parsing estruturado
def test_parse_nmap_xml():
    xml = (
        'nmap output...\n<nmaprun scanner="nmap">'
        '<host><address addr="10.0.0.5" addrtype="ipv4"/>'
        '<ports><port protocol="tcp" portid="80">'
        '<state state="open"/>'
        '<service name="http" product="nginx" version="1.18"/>'
        '</port></ports></host></nmaprun>\n'
    )
    parsed = parse_nmap_xml(xml)
    assert parsed["ok"] is True
    host = parsed["hosts"][0]
    assert host["address"] == "10.0.0.5"
    assert host["ports"][0]["port"] == 80
    assert host["ports"][0]["service"] == "http"


def test_parse_nmap_xml_ausente():
    parsed = parse_nmap_xml("nmap: sem permissao")
    assert parsed["ok"] is False


def test_parse_http_probe():
    txt = ("http://alvo/ -> HTTP 200 | server=nginx | len=42 | title='Home'\n"
           "http://alvo/admin -> HTTP 403 | server=nginx | len=0 | title=''")
    parsed = parse_http_probe(txt)
    assert len(parsed["urls"]) == 2
    assert parsed["urls"][1]["status"] == 403


def test_catalogo_contem_schemas():
    cat = catalog_text_typed()
    assert "nmap_scan" in cat and "http_request" in cat
    assert "host" in cat and "profile" in cat


def test_registry_todas_tem_build_e_parse():
    for name, spec in TOOL_SPECS.items():
        assert callable(spec.build), name
        assert callable(spec.parse), name
        assert spec.risk in ("safe", "caution"), name


# --------------------------------------------------------------------------- #
@pytest.fixture()
def lab_url(tmp_path):
    spec = importlib.util.spec_from_file_location(
        "labapp_t", PROJECT_ROOT / "lab" / "app.py")
    assert spec and spec.loader
    labapp = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(labapp)
    labapp.seed_files()
    labapp.init_db()
    srv = labapp.ThreadingHTTPServer(("127.0.0.1", 0), labapp.LabHandler)
    srv.daemon_threads = True
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever,
                          kwargs={"poll_interval": 0.05}, daemon=True)
    th.start()
    yield f"http://127.0.0.1:{port}"
    srv.shutdown()
    srv.server_close()


def _run(base, playbook, run_id, tmp_path):
    cfg = RunConfig(targets=[base], scope_entries=[base], provider="mock",
                    model="mock", mode="auto", max_steps=8, runs_dir=tmp_path,
                    run_id=run_id)
    orch = Orchestrator(cfg, llm=MockClient(playbook=playbook))
    return orch, orch.run()


def test_e2e_chamada_tipada_executa(lab_url, tmp_path):
    base = lab_url
    playbook = [
        {"role": "supervisor", "response": json.dumps(
            {"action": "task", "phase": "recon", "objective": "probe"})},
        {"role": "executor", "response": json.dumps(
            {"tool": "http_request", "params": {"url": f"{base}/debug"},
             "rationale": "checar endpoint de debug"})},
        {"role": "supervisor", "response": '{"action":"done"}'},
        {"role": "synth", "response": "[]"},
    ]
    orch, state = _run(base, playbook, "e2e-typed-ok", tmp_path)
    # a chamada tipada foi validada, montada e executada com sucesso
    h = state.history[0]
    assert h["status"] == "ok"
    assert h["command"] == f"http_request get {base}/debug"
    assert "HTTP 200" in h["digest"]
    # o comando montado aparece auditado
    events = AuditLog(orch.run_dir).read_all()
    assert any(e.get("event") == "command_generated"
               and "http_request get" in e.get("command", "") for e in events)


def test_e2e_chamada_tipada_invalida_nao_executa(lab_url, tmp_path):
    base = lab_url
    playbook = [
        {"role": "supervisor", "response": json.dumps(
            {"action": "task", "phase": "recon", "objective": "scan"})},
        # profile invalido -> deve ser rejeitado ANTES de montar/executar
        {"role": "executor", "response": json.dumps(
            {"tool": "nmap_scan", "params": {"host": base, "profile": "turbo"},
             "rationale": "scan agressivo"})},
        {"role": "supervisor", "response": '{"action":"done"}'},
        {"role": "synth", "response": "[]"},
    ]
    orch, state = _run(base, playbook, "e2e-typed-bad", tmp_path)
    h = state.history[0]
    assert h["status"] == "falha"
    assert "schema" in h["digest"]
    # nada foi executado: nenhum evento 'executed' e um evento 'tool_invalid'
    events = AuditLog(orch.run_dir).read_all()
    assert not any(e.get("event") == "executed" for e in events)
    assert any(e.get("event") == "tool_invalid" for e in events)
