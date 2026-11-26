"""
Testes da Fase 14 / P2.3 - WEB VIEWER LOCAL (read-only).

Problema tratado: o operador quer visualizar o que JA existe em `runs/` sem
depender de nuvem/CDN e sem transformar a visualizacao num canal de controle.

Decisoes de guardrail verificadas aqui:
  * C1 - nenhum dado sai sem passar por `redact`/`redact_obj` (P1.1);
  * C2 - estritamente READ-ONLY: so GET responde; POST/DELETE -> 405;
  * C3 - `run_id` validado contra a lista de runs conhecidos (sem path traversal)
    -> id desconhecido/malicioso = 404, nunca leitura de arquivo arbitrario;
  * C4 - bind em loopback por padrao; bind externo sem senha -> erro fail-closed.
"""
from __future__ import annotations

import base64
import json
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from pentagent.memory import Finding, RunState
from pentagent.reporting.viewer import (
    ViewerError,
    build_server,
    is_loopback,
    known_runs,
    render_index,
    render_run,
    resolve_run_id,
    run_summary,
    run_timing,
)

# --------------------------------------------------------------------------- #
# Helpers
def _make_run(runs_dir: Path, run_id: str = "run-abc", with_finding: bool = True,
              secret_target: bool = False) -> Path:
    d = runs_dir / run_id
    d.mkdir(parents=True, exist_ok=True)
    targets = ["https://staging.alvo.local"]
    if secret_target:
        targets.append("http://admin:S3cretPw@staging.alvo.local")
    st = RunState(
        run_id=run_id, created="2026-10-08T12:00:00", targets=targets,
        scope=["staging.alvo.local"], provider="mock", model="mock",
        mode="auto", phase_status={"recon": "concluida", "test": "pendente"},
    )
    if with_finding:
        f = Finding(id="F-1", title="Backup exposto", severity="High",
                    target="https://staging.alvo.local/backup.zip", phase="test",
                    status="confirmado", confidence=0.8, confidence_band="alta",
                    evidence_verified=True)
        st.findings.append(f)
    st.save(d / "state.json")

    events = [
        {"event": "llm_call", "role": "supervisor", "provider": "mock",
         "model": "mock", "prompt_chars": 10, "ts": "2026-10-08T12:00:00.000"},
        {"event": "executed", "step": 1, "command": "http_probe http://x",
         "exit_code": 0, "duration_s": 1.5, "output_chars": 20,
         "phase": "recon", "ts": "2026-10-08T12:00:01.000"},
        {"event": "llm_call", "role": "executor", "provider": "mock",
         "model": "mock", "prompt_chars": 10, "ts": "2026-10-08T12:00:05.000"},
    ]
    (d / "audit.jsonl").write_text(
        "\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")
    return d


@pytest.fixture()
def runs_dir(tmp_path: Path) -> Path:
    rd = tmp_path / "runs"
    _make_run(rd, "run-abc")
    return rd


@pytest.fixture()
def server(runs_dir: Path):
    srv, host = build_server(runs_dir=runs_dir, host="127.0.0.1", port=0)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        srv.shutdown()
        srv.server_close()


def _get(url: str, headers=None):
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def _basic(user: str, pw: str) -> dict:
    token = base64.b64encode(f"{user}:{pw}".encode()).decode()
    return {"Authorization": f"Basic {token}"}


# --------------------------------------------------------------------------- #
# C3 - validacao de run_id
def test_known_runs(runs_dir):
    assert known_runs(runs_dir) == ["run-abc"]


def test_invalid_and_traversal_run_ids_rejected(runs_dir):
    for bad in ["../secret", "..%2fsecret", "run-abc/../../etc/passwd",
                "nope", "", "a" * 300, "run abc"]:
        assert resolve_run_id(bad, runs_dir) is None
        assert run_summary(bad, runs_dir) is None


def test_valid_run_id_resolves(runs_dir):
    assert resolve_run_id("run-abc", runs_dir) == "run-abc"
    assert resolve_run_id("run-abc", runs_dir) is not None


# --------------------------------------------------------------------------- #
# View derivada
def test_run_summary_schema(runs_dir):
    s = run_summary("run-abc", runs_dir)
    assert s["run_id"] == "run-abc"
    assert s["phase_status"] == {"recon": "concluida", "test": "pendente"}
    assert s["findings"]["total"] == 1
    assert s["findings"]["by_severity"] == {"High": 1}
    # a faixa e DERIVADA dos sinais estruturados (P3.1), nao copiada da string
    bands = s["findings"]["by_confidence"]
    assert sum(bands.values()) == 1
    assert bands.get("nao_avaliada") == 0   # o achado passou pelo Verifier
    assert s["cost"]["llm_calls"] == 2
    assert s["cost"]["brl"] is None          # nao inventamos BRL
    assert "basis" in s["cost"]
    t = s["timing"]
    assert t["tool_s"] == 1.5
    assert t["total_s"] > 0
    assert t["executed"] == 1


def test_run_timing_endpoint_shape(runs_dir):
    t = run_timing("run-abc", runs_dir)
    assert set(["total_s", "tool_s", "decision_s", "speedup"]).issubset(t)


def test_missing_run_timing_none(runs_dir):
    assert run_timing("nao-existe", runs_dir) is None


# --------------------------------------------------------------------------- #
# C1 - redacao
def test_secrets_are_redacted_before_render(runs_dir):
    _make_run(runs_dir, "run-secret", with_finding=False, secret_target=True)
    s = run_summary("run-secret", runs_dir)
    blob = json.dumps(s, ensure_ascii=False)
    assert "S3cretPw" not in blob
    html = render_run(s)
    assert "S3cretPw" not in html


# --------------------------------------------------------------------------- #
# Render
def test_render_index_lists_runs(runs_dir):
    html = render_index(runs_dir)
    assert "run-abc" in html
    assert "<!doctype html>" in html.lower()
    # sem CDN / recursos externos
    assert "http://cdn" not in html and "https://cdn" not in html


def test_render_run_contains_sections(runs_dir):
    html = render_run(run_summary("run-abc", runs_dir))
    for frag in ["Progresso por fase", "Achados", "Ganho de eficiencia",
                 "Custo", "<svg"]:
        assert frag in html


def test_render_run_none_is_safe():
    assert "nao encontrado" in render_run(None).lower()


# --------------------------------------------------------------------------- #
# HTTP: rotas e C2/C4
def test_http_index_and_run(server):
    code, body = _get(server + "/")
    assert code == 200 and "run-abc" in body
    code, body = _get(server + "/run/run-abc")
    assert code == 200 and "Achados" in body


def test_http_api_json(server):
    code, body = _get(server + "/api/run/run-abc")
    assert code == 200
    data = json.loads(body)
    assert data["run_id"] == "run-abc"
    code, body = _get(server + "/api/run/run-abc/timing")
    assert code == 200 and "tool_s" in json.loads(body)


def test_http_invalid_run_id_404(server):
    code, _ = _get(server + "/api/run/../secret")
    assert code in (404, 400)
    code, _ = _get(server + "/run/nao-existe")
    assert code == 404


def test_http_is_read_only(server):
    req = urllib.request.Request(server + "/", method="POST", data=b"x")
    try:
        urllib.request.urlopen(req, timeout=10)
        assert False, "POST deveria ser recusado"
    except urllib.error.HTTPError as e:
        assert e.code == 405


def test_http_password_required_when_configured(runs_dir):
    srv, _ = build_server(runs_dir=runs_dir, host="127.0.0.1", port=0,
                          username="op", password="s3nha")
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        base = f"http://127.0.0.1:{port}"
        # sem credencial -> GET de pagina HTML REDIRECIONA pra /login (Fase
        # 53), nao 401 cru - urlopen segue o redirect e devolve 200.
        code, body = _get(base + "/")
        assert code == 200 and "Entrar" in body
        # com Basic Auth certo -> acessa normalmente
        code, body = _get(base + "/", headers=_basic("op", "s3nha"))
        assert code == 200 and "run-abc" in body
    finally:
        srv.shutdown()
        srv.server_close()


def test_non_loopback_bind_requires_password(runs_dir):
    with pytest.raises(ViewerError):
        build_server(runs_dir=runs_dir, host="0.0.0.0", port=0, password="")
    # com senha explicita, e permitido (nao sobe de fato: port 0 e fecha)
    srv, host = build_server(runs_dir=runs_dir, host="0.0.0.0", port=0,
                             username="op", password="tok123")
    srv.server_close()
    assert host == "0.0.0.0"


def test_is_loopback():
    assert is_loopback("127.0.0.1") and is_loopback("::1") and is_loopback("localhost")
    assert not is_loopback("0.0.0.0") and not is_loopback("10.0.0.5")
