"""
Testes da Fase 14 / P1.3 - execucao SEM shell (argv) para ToolSpecs de shell.

Objetivo da melhoria: eliminar a concatenacao de string interpretavel pelo
shell no caminho das ferramentas de host. Cada ToolSpec de shell passa a expor
``build_argv`` (lista de argumentos), e o dispatch executa por ``run_argv``
(``shell=False``). A string canonica continua sendo a fonte de verdade para o
Guard/auditoria/politica de ruido.

Estes testes sao a REGRESSAO GENERICA pedida no P1.3:
  1. todo spec de shell tem ``build_argv``;
  2. nenhum spec novo de shell entra sem argv (varredura generica);
  3. a camada de spec nao usa ``shell=True``;
  4. argv == shlex.split(comando canonico) para amostras reais;
  5. o dispatch prefere ``run_argv`` (nunca cai no shell) quando ha argv;
  6. o kill switch tambem e honrado no caminho shell-free (integracao P1.2).
"""
from __future__ import annotations

import shlex
import sys
import threading
import time
from pathlib import Path

import pytest

from pentagent.tools import base
from pentagent.tools.base import NATIVE_TOOLS, dispatch, parse_tool_call, run_argv
from pentagent.tools.spec import (
    TOOL_SPECS,
    ToolValidationError,
    build_command,
    get_spec,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SPEC_SRC = PROJECT_ROOT / "pentagent" / "tools" / "spec.py"

# Specs cujo comando canonico roda no HOST via shell. Sao exatamente os que
# precisam de build_argv. As demais specs sao NATIVAS (executadas em Python por
# ``run_native``) e nao tocam o shell.
SHELL_TOOLS = {
    "nmap_scan", "sqlmap_run", "dirsearch_run", "feroxbuster_run",
    "bin_info", "bin_strings", "bin_symbols", "bin_disasm", "bin_xrefs",
    "bin_harden", "bin_debug",
}


@pytest.fixture
def artifact(tmp_path):
    f = tmp_path / "sample.bin"
    f.write_bytes(b"ELF\x7f PASSWORD=secret123 http://example.test/x\n")
    return f


@pytest.fixture
def wordlist(tmp_path):
    w = tmp_path / "common.txt"
    w.write_text("admin\nlogin\n")
    return w


# --------------------------------------------------------------------------- #
# 1) Todo spec de shell tem argv
def test_todo_spec_de_shell_tem_build_argv():
    for name in sorted(SHELL_TOOLS):
        spec = get_spec(name)
        assert spec is not None, f"spec ausente: {name}"
        assert spec.build_argv is not None, (
            f"{name}: spec de shell sem build_argv (executaria via shell=True)")


def test_argv_devolve_lista_nao_vazia(artifact):
    spec = get_spec("bin_info")
    argv = spec.argv({"path": str(artifact)})
    assert isinstance(argv, list) and argv
    assert all(isinstance(a, str) for a in argv)


def test_spec_nativa_nao_exige_argv():
    # nativas nao passam pelo shell: argv() devolve None e isso e correto
    for name in ("http_request", "http_probe", "auth_login", "browser"):
        spec = get_spec(name)
        if spec is None:
            continue
        assert spec.argv({"url": "http://127.0.0.1/", "urls": ["http://127.0.0.1/"],
                          "user": "a", "pass": "b"}) is None or name in SHELL_TOOLS


# --------------------------------------------------------------------------- #
# 2) Regressao generica: nenhum spec de shell novo sem argv
def test_nenhum_shell_sem_argv_generico():
    """Varre TODO o registro: se o comando canonico de exemplo nao for nativo,
    a spec precisa de build_argv. Falha se alguem adicionar spec de shell sem
    migrar para execucao sem shell.
    """
    problemas = []
    for name, spec in TOOL_SPECS.items():
        example = (spec.example or "").strip()
        if not example:
            continue
        params = None
        try:
            import json
            params = json.loads(example).get("params")
        except Exception:
            params = None
        if not isinstance(params, dict):
            continue
        try:
            cmd = spec.build_command(params)
        except ToolValidationError:
            # exemplo depende de arquivo (wordlist/artefato) inexistente no CI:
            # a classificacao explicita de SHELL_TOOLS cobre o caso.
            continue
        first = parse_tool_call(cmd)[0]
        eh_nativo = first in NATIVE_TOOLS or first == "cmd"
        if not eh_nativo and spec.build_argv is None:
            problemas.append(f"{name} -> '{first}' sem build_argv")
    assert not problemas, (
        "specs de shell executando via shell=True sem argv: " + "; ".join(problemas))


# --------------------------------------------------------------------------- #
# 3) A camada de spec nao usa shell
def test_spec_layer_nao_usa_shell_true():
    src = SPEC_SRC.read_text(encoding="utf-8")
    # chama subprocess? entao nao deve ser via shell
    assert "shell=True" not in src.replace(" ", ""), (
        "pentagent/tools/spec.py nao pode conter shell=True")
    assert "subprocess" not in src or "shell=True" not in src.replace(" ", "")


# --------------------------------------------------------------------------- #
# 4) Equivalencia semantica: argv == shlex.split(comando canonico)
AMOSTRAS = [
    ("nmap_scan", {"host": "127.0.0.1", "profile": "safe"}),
    ("nmap_scan", {"host": "127.0.0.1", "profile": "syn", "ports": "80,443"}),
    ("nmap_scan", {"host": "127.0.0.1", "profile": "full"}),
    ("sqlmap_run", {"url": "http://127.0.0.1/item?id=1"}),
    ("sqlmap_run", {"url": "http://127.0.0.1/item?id=1", "level": 3,
                    "technique": "U", "param": "id"}),
    ("dirsearch_run", {"url": "http://127.0.0.1/"}),
    ("dirsearch_run", {"url": "http://127.0.0.1/", "extensions": "php,html",
                       "threads": 8}),
    ("feroxbuster_run", {"url": "http://127.0.0.1/"}),
    ("feroxbuster_run", {"url": "http://127.0.0.1/", "extensions": "php",
                         "threads": 10}),
    ("bin_info", {"path": "@ARTIFACT@"}),
    ("bin_strings", {"path": "@ARTIFACT@", "min_len": 8}),
    ("bin_symbols", {"path": "@ARTIFACT@"}),
    ("bin_symbols", {"path": "@ARTIFACT@", "extern": True}),
    ("bin_disasm", {"path": "@ARTIFACT@"}),
    ("bin_disasm", {"path": "@ARTIFACT@", "section": ".text"}),
    ("bin_xrefs", {"path": "@ARTIFACT@"}),
    ("bin_harden", {"path": "@ARTIFACT@"}),
    ("bin_debug", {"path": "@ARTIFACT@"}),
    ("bin_debug", {"path": "@ARTIFACT@", "args": "info functions; quit"}),
]


@pytest.mark.parametrize("tool,params", AMOSTRAS,
                         ids=[f"{t}-{i}" for i, (t, _) in enumerate(AMOSTRAS)])
def test_argv_equivale_ao_comando_canonico(tool, params, artifact):
    p = {k: (str(artifact) if v == "@ARTIFACT@" else v)
         for k, v in params.items()}
    canonico = build_command(tool, p)
    argv = get_spec(tool).argv(p)
    assert argv is not None, f"{tool}: sem argv"
    assert argv == shlex.split(canonico), (
        f"{tool}: argv difere do comando canonico\n  argv    = {argv}\n"
        f"  shlex   = {shlex.split(canonico)}\n  canonico= {canonico}")


def test_argv_com_wordlist_equivale_ao_canonico(wordlist):
    for tool in ("dirsearch_run", "feroxbuster_run"):
        p = {"url": "http://127.0.0.1/", "wordlist": str(wordlist)}
        argv = get_spec(tool).argv(p)
        assert argv is not None
        assert str(wordlist) in argv
        # caminho da wordlist chega como TOKEN unico (nao colado ao flag)
        assert not any(a.startswith("-w" + str(wordlist)) for a in argv)


def test_argv_nao_interpreta_metacaracteres(wordlist):
    """Um valor validado nao deve virar interpretacao de shell: metacaracteres
    chegam como token inerte (ou sao recusados pelo schema)."""
    spec = get_spec("bin_strings")
    # resolve_artifact recusa injecao; se passar, o token deve ser literal
    from pentagent.tools.spec import ToolValidationError as TVE
    with pytest.raises(TVE):
        spec.argv({"path": "x; rm -rf /"})


# --------------------------------------------------------------------------- #
# 5) Dispatch prefere o caminho sem shell
def test_dispatch_prefere_run_argv(monkeypatch):
    chamadas = {}

    def fake_argv(argv, run_dir=None, timeout=None):
        chamadas["argv"] = list(argv)
        return base.ExecResult(0, "ok", 0.0)

    def fake_shell(*a, **k):  # pragma: no cover - nao deve ser chamado
        chamadas["shell"] = True
        return base.ExecResult(0, "ok", 0.0)

    monkeypatch.setattr(base, "run_argv", fake_argv)
    monkeypatch.setattr(base, "run_shell", fake_shell)

    base.dispatch("nmap_scan host=127.0.0.1")
    assert "argv" in chamadas and not chamadas.get("shell")
    assert chamadas["argv"][0] == "nmap"
    assert "127.0.0.1" in chamadas["argv"]


def test_dispatch_argv_explicito_tem_prioridade(monkeypatch):
    chamadas = {}

    def fake_argv(argv, run_dir=None, timeout=None):
        chamadas["argv"] = list(argv)
        return base.ExecResult(0, "ok", 0.0)

    def fake_shell(*a, **k):  # pragma: no cover
        chamadas["shell"] = True
        return base.ExecResult(0, "ok", 0.0)

    monkeypatch.setattr(base, "run_argv", fake_argv)
    monkeypatch.setattr(base, "run_shell", fake_shell)

    base.dispatch("bin_info path=x", argv=["file", "-b", "x"])
    assert chamadas.get("argv") == ["file", "-b", "x"]
    assert not chamadas.get("shell")


def test_dispatch_comando_cru_continua_no_shell(monkeypatch):
    """Comando legado (sem ToolSpec/argv) segue no caminho shell - sem regressao."""
    chamadas = {}

    def fake_shell(cmd, run_dir=None, timeout=None):
        chamadas["shell"] = cmd
        return base.ExecResult(0, "ok", 0.0)

    def fake_argv(*a, **k):  # pragma: no cover
        chamadas["argv"] = True
        return base.ExecResult(0, "ok", 0.0)

    monkeypatch.setattr(base, "run_shell", fake_shell)
    monkeypatch.setattr(base, "run_argv", fake_argv)

    dispatch("cmd whoami")
    assert chamadas.get("shell") == "whoami"
    assert not chamadas.get("argv")


# --------------------------------------------------------------------------- #
# 6) O caminho shell-free executa de verdade e honra kill switch (P1.2)
def test_run_argv_executa_de_verdade():
    res = run_argv([sys.executable, "--version"])
    assert res.exit_code == 0
    assert "ython" in res.output


def test_run_argv_honra_kill_switch(tmp_path):
    script = tmp_path / "dorme.py"
    script.write_text("import time\ntime.sleep(30)\n", encoding="utf-8")
    run_dir = tmp_path / "run"
    run_dir.mkdir()

    def aciona():
        time.sleep(0.6)
        (run_dir / "kill.flag").write_text("stop")

    t = threading.Thread(target=aciona)
    t.start()
    t0 = time.time()
    res = run_argv([sys.executable, str(script)], run_dir=run_dir, timeout=25)
    t.join()
    assert res.killed is True
    assert res.exit_code == base.KILL_EXIT_CODE
    assert time.time() - t0 < 15, "kill switch nao interrompeu o argv em voo"
