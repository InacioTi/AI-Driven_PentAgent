"""
Testes dos subcomandos de CLI da Fase 14:

  * ``viewer``      - P2.3 (lista/consulta runs; fail-closed em bind nao-loopback)
  * ``ci``          - P2.4 (escopo derivado do diff a partir da linha de comando)
  * ``retest``      - P5   (unner de reteste pela CLI, com executor guardado)
  * ``mcp-servers`` - P2.1 (lista de servidores MCP configurados)

Os testes exercitam o caminho real do CLI (parser + funcao ``cmd_*``), sem
rede: o unico executor de reteste usado e um stub injetado via monkeypatch.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from pentagent.cli import (build_parser, cmd_ci, cmd_mcp_servers, cmd_retest,
                           cmd_viewer)

# --------------------------------------------------------------------------- #
# Fixtures

# Caso SUFICIENTE: alvo + endpoint + metodo + payload + ferramenta. A assinatura
# reproduzivel e derivada do payload; a saida do executor stub a contem.
PRIOR_MD = """# Laudo anterior - alvo.local

## 1. XSS refletido no termo de busca [MEDIA]
- Alvo: alvo.local
- Endpoint: https://alvo.local/busca
- Metodo: GET
- Parametro: q
- Payload: zz55alert
- Ferramenta: http_request
"""

ROUTES_YAML = """version: 1
routes:
  - file_regex: "app/api/.*"
    endpoint: "/api/v1/items"
    method: GET
  - file_regex: "app/web/.*"
    endpoint: "/busca"
    method: POST
"""


def _args(argv):
    return build_parser().parse_args(argv)


def _write(path: Path, text: str) -> str:
    path.write_text(text, encoding="utf-8")
    return str(path)


# --------------------------------------------------------------------------- #
# Parser

def test_parser_expoe_novos_subcomandos():
    help_text = build_parser().format_help()
    for cmd in ("viewer", "ci", "retest", "mcp-servers"):
        assert cmd in help_text


def test_parser_mcp_servers_list():
    a = _args(["mcp-servers", "list", "--json"])
    assert a.mcpsrv_cmd == "list" and a.json is True


def test_parser_retest_exige_prior():
    with pytest.raises(SystemExit):
        _args(["retest"])


def test_parser_ci_exige_arquivos_e_rotas():
    with pytest.raises(SystemExit):
        _args(["ci", "--changed-files", "x"])


# --------------------------------------------------------------------------- #
# viewer

def _fake_run(runs_dir: Path, run_id: str) -> None:
    d = runs_dir / run_id
    d.mkdir(parents=True, exist_ok=True)
    (d / "state.json").write_text("{}", encoding="utf-8")


def test_viewer_list(tmp_path, capsys):
    _fake_run(tmp_path, "run-a")
    _fake_run(tmp_path, "run-b")
    rc = cmd_viewer(_args(["viewer", "--runs-dir", str(tmp_path), "--list"]))
    out = capsys.readouterr().out
    assert rc == 0 and "run-a" in out and "run-b" in out


def test_viewer_list_json(tmp_path, capsys):
    _fake_run(tmp_path, "run-a")
    rc = cmd_viewer(_args(["viewer", "--runs-dir", str(tmp_path), "--list",
                           "--json"]))
    assert rc == 0
    assert "run-a" in json.loads(capsys.readouterr().out)


def test_viewer_run_desconhecido_retorna_erro(tmp_path, capsys):
    rc = cmd_viewer(_args(["viewer", "--runs-dir", str(tmp_path),
                           "--run-id", "nao-existe"]))
    assert rc == 2
    assert "nao encontrado" in capsys.readouterr().out.lower()


# --------------------------------------------------------------------------- #
# ci

def test_ci_deriva_escopo_e_grava_json(tmp_path, capsys):
    changed = _write(tmp_path / "changed.txt",
                     "app/api/users.py\napp/web/login.html\nREADME.md\n")
    routes = _write(tmp_path / "routes.yaml", ROUTES_YAML)
    run_dir = tmp_path / "runci"
    rc = cmd_ci(_args(["ci", "--changed-files", changed, "--routes", routes,
                       "--scope", "app.local", "--base-url", "https://app.local",
                       "--max-risk", "caution", "--run-dir", str(run_dir)]))
    assert rc == 0
    data = json.loads((run_dir / "ci_scope.json").read_text(encoding="utf-8"))
    assert data["status"] == "ok"
    assert data["execute"] is True
    assert "https://app.local/api/v1/items" in data["derived_targets"]
    assert "README.md" in data["unmatched_files"]
    # a mudanca programatica de escopo fica auditavel
    audit = (run_dir / "audit.jsonl").read_text(encoding="utf-8")
    assert "scope_change" in audit


def test_ci_sem_allowlist_e_fail_closed(tmp_path, capsys):
    changed = _write(tmp_path / "changed.txt", "app/api/users.py\n")
    routes = _write(tmp_path / "routes.yaml", ROUTES_YAML)
    run_dir = tmp_path / "runci"
    rc = cmd_ci(_args(["ci", "--changed-files", changed, "--routes", routes,
                       "--base-url", "https://app.local",
                       "--run-dir", str(run_dir)]))
    assert rc == 0
    data = json.loads((run_dir / "ci_scope.json").read_text(encoding="utf-8"))
    assert data["execute"] is False and data["status"] != "ok"


def test_ci_rotas_invalidas_retorna_erro(tmp_path, capsys):
    changed = _write(tmp_path / "changed.txt", "app/api/users.py\n")
    routes = _write(tmp_path / "routes.yaml", "version: 1\n")
    rc = cmd_ci(_args(["ci", "--changed-files", changed, "--routes", routes,
                       "--scope", "app.local", "--run-dir",
                       str(tmp_path / "runci")]))
    assert rc == 2
    assert "rotas invalido" in capsys.readouterr().out.lower()


# --------------------------------------------------------------------------- #
# retest

def test_retest_prior_inexistente(tmp_path, capsys):
    rc = cmd_retest(_args(["retest", "--prior", str(tmp_path / "nada.md"),
                           "--run-dir", str(tmp_path / "rt")]))
    assert rc == 2
    assert "nao encontrado" in capsys.readouterr().out.lower()


def test_retest_sem_execute_e_inconclusivo(tmp_path, capsys):
    prior = _write(tmp_path / "prior.md", PRIOR_MD)
    run_dir = tmp_path / "rt"
    rc = cmd_retest(_args(["retest", "--prior", prior, "--scope", "alvo.local",
                           "--caution-policy", "never",
                           "--run-dir", str(run_dir)]))
    # sem --execute nenhum comando roda; decisao fica inconclusiva (nao ha
    # como afirmar correcao) e o codigo de saida e 0 (nada persiste)
    assert rc == 0
    assert (run_dir / "retest" / "report.md").exists()
    res = json.loads((run_dir / "retest" / "results.json").read_text("utf-8"))
    assert res["summary"]["inconclusivo"] >= 1
    assert res["summary"]["corrigido"] == 0


def test_retest_execute_assinatura_presente_persiste(tmp_path, monkeypatch, capsys):
    prior = _write(tmp_path / "prior.md", PRIOR_MD)
    run_dir = tmp_path / "rt"

    class _Res:
        output = "HTTP/1.1 200 OK\n... zz55alert ..."
        exit_code = 0
        timed_out = False
        duration_s = 0.01

    monkeypatch.setattr("pentagent.tools.dispatch",
                        lambda command, **kw: _Res())
    rc = cmd_retest(_args(["retest", "--prior", prior, "--scope", "alvo.local",
                           "--execute", "--yes", "--run-dir", str(run_dir)]))
    # a assinatura reaparece na saida -> PERSISTE -> codigo de saida 1 (gate)
    assert rc == 1
    res = json.loads((run_dir / "retest" / "results.json").read_text("utf-8"))
    assert res["summary"]["persiste"] == 1
    assert res["summary"]["corrigido"] == 0


def test_retest_execute_assinatura_ausente_corrigido(tmp_path, monkeypatch):
    prior = _write(tmp_path / "prior.md", PRIOR_MD)
    run_dir = tmp_path / "rt"

    class _Res:
        output = "HTTP/1.1 404 Not Found\nsem o marcador do payload"
        exit_code = 0
        timed_out = False
        duration_s = 0.01

    monkeypatch.setattr("pentagent.tools.dispatch",
                        lambda command, **kw: _Res())
    rc = cmd_retest(_args(["retest", "--prior", prior, "--scope", "alvo.local",
                           "--execute", "--yes", "--run-dir", str(run_dir)]))
    assert rc == 0
    res = json.loads((run_dir / "retest" / "results.json").read_text("utf-8"))
    assert res["summary"]["corrigido"] == 1 and res["summary"]["persiste"] == 0


# --------------------------------------------------------------------------- #
# mcp-servers

def test_mcp_servers_sem_config(tmp_path, capsys):
    rc = cmd_mcp_servers(_args(["mcp-servers", "list", "--config",
                                str(tmp_path / "nao.yaml")]))
    assert rc == 0
    assert "nenhum servidor" in capsys.readouterr().out.lower()


def test_mcp_servers_lista_config(tmp_path, capsys):
    cfg = _write(tmp_path / "mcp.yaml", json.dumps({"servers": [
        {"name": "burp", "transport": "stdio", "command": ["mcp-burp"],
         "trust": "caution", "safe_capabilities": ["get_proxy_history"]},
    ]}))
    rc = cmd_mcp_servers(_args(["mcp-servers", "list", "--config", cfg,
                                "--json"]))
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data and data[0]["name"] == "burp"
    assert data[0]["safe_capabilities"] == ["get_proxy_history"]
