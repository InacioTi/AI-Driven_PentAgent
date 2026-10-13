"""
Testes de regressao (Fase 14 / P1.1): credenciais NUNCA em texto claro na
trilha de auditoria (audit.jsonl / transcript.log).

Cenario obrigatorio: um comando ``auth_login --user admin --pass admin123``
deve aparecer redigido na auditoria, enquanto o ``state.json`` (grafo em
memoria) continua guardando o digest da sessao para reuso pelas ferramentas.
"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from pentagent.llm import MockClient
from pentagent.orchestrator import Orchestrator, RunConfig
from pentagent.safety.audit import AuditLog, write_transcript
from pentagent.safety.redact import REDACTED, contains_secret, redact, redact_obj


# --------------------------------------------------------------------------- #
# Unidade: redact()
# --------------------------------------------------------------------------- #
def test_redact_long_flags():
    cmd = "pentagent auth_login --user admin --pass admin123 --target http://alvo"
    out = redact(cmd)
    assert not contains_secret(out, "admin123")
    assert "admin123" not in out
    assert "--user" in out and "--pass" in out  # nomes preservados
    assert "http://alvo" in out


def test_redact_flag_equals_form():
    out = redact("tool --token=abc123XYZ --api-key 'k-999'")
    assert "abc123XYZ" not in out
    assert "k-999" not in out
    assert out.count(REDACTED) == 2


def test_redact_json_and_kv():
    out = redact('{"password": "s3cr3t", "user": "joao"} password=s3cr3t')
    assert "s3cr3t" not in out
    assert "joao" in out  # usuario nao e segredo por si so
    assert out.count(REDACTED) == 2


def test_redact_headers_and_cookies():
    out = redact("Authorization: Bearer tok-live-42\nCookie: session=abcd")
    assert "tok-live-42" not in out
    assert "abcd" not in out
    assert out.count(REDACTED) == 2


def test_redact_url_userinfo():
    out = redact("http://admin:pa55@10.0.0.5/login")
    assert "pa55" not in out
    assert "admin" in out  # usuario mantido
    assert "10.0.0.5" in out


def test_redact_is_idempotent():
    cmd = "auth_login --user admin --pass admin123"
    once = redact(cmd)
    twice = redact(once)
    assert once == twice


def test_redact_obj_preserves_structure():
    obj = {"a": ["--pass x", {"token": "y"}], "n": 5, "b": True}
    out = redact_obj(obj)
    assert out["n"] == 5 and out["b"] is True
    assert "x" not in out["a"][0]
    assert "y" not in out["a"][1]["token"]
    # nomes de chave preservados
    assert "token" in out["a"][1]


def test_redact_does_not_flag_short_option_p():
    # -p em sqlmap e PARAMETRO, nao segredo: nao deve ser redigido.
    cmd = "sqlmap -u http://alvo/?id=1 -p id"
    assert "id" in redact(cmd)


# --------------------------------------------------------------------------- #
# Integracao: AuditLog.log e write_transcript
# --------------------------------------------------------------------------- #
def test_audit_jsonl_redacts_credentials(tmp_path):
    audit = AuditLog(tmp_path)
    audit.command_generated(
        step=1, tool="auth_login",
        command="pentagent auth_login --user admin --pass admin123 "
                "--target http://alvo",
        objective="autenticar",
    )
    raw = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
    assert not contains_secret(raw, "admin123")
    rec = json.loads(raw.splitlines()[0])
    assert rec["tool"] == "auth_login"
    assert REDACTED in rec["command"]
    assert "--user" in rec["command"]


def test_audit_jsonl_redacts_headers(tmp_path):
    audit = AuditLog(tmp_path)
    audit.executed(step=1, command="curl -H 'Authorization: Bearer tok-abc'",
                   exit_code=0, duration_s=0.1, output_chars=10)
    raw = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
    assert not contains_secret(raw, "tok-abc")


def test_transcript_redacts_credentials(tmp_path):
    write_transcript(
        tmp_path, "1-executor", "EXECUTOR",
        "comando: auth_login --user admin --pass admin123\n"
        "saida: Set-Cookie: session=zzz999",
    )
    raw = (tmp_path / "transcript.log").read_text(encoding="utf-8")
    assert not contains_secret(raw, "admin123")
    assert not contains_secret(raw, "zzz999")
    assert "EXECUTOR" in raw  # cabecalho legivel preservado


def test_transcript_and_audit_keep_plain_data(tmp_path):
    """Garante que a redacao nao destroi conteudo legitimo nao-sensivel."""
    write_transcript(tmp_path, "1-saida", "SAIDA",
                     "nmap -sV -p 80,443 http://alvo -> 80/tcp open http")
    raw = (tmp_path / "transcript.log").read_text(encoding="utf-8")
    assert "nmap -sV -p 80,443" in raw
    assert "80/tcp open http" in raw
    assert REDACTED not in raw


# --------------------------------------------------------------------------- #
# E2E: fluxo real pelo orquestrador (auth_login contra alvo local)
#
# Prova que NENHUM caminho de escrita do pipeline (command_generated, guard,
# executed, transcript de saida) contorna a redacao. O alvo e um servidor HTTP
# efemero em loopback que devolve um cookie de sessao secreto - se a redacao
# falhasse em qualquer ponto, o segredo em claro apareceria no audit/transcript.
# --------------------------------------------------------------------------- #
SECRET_PASS = "S3cret-LAB-Pass"
SECRET_COOKIE = "tok-live-DEADBEEF"


class _AuthLab(BaseHTTPRequestHandler):
    def log_message(self, *a):  # silencia o log do servidor de teste
        pass

    def do_GET(self):
        if self.path != "/login":
            self.send_response(404)
            self.end_headers()
            return
        html = ("<html><body><form method='post' action='/login'>"
                "<input name='username'><input name='password' type='password'>"
                "</form></body></html>")
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(html.encode("utf-8"))

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)  # credenciais descartadas (alvo de teste)
        self.send_response(200)
        self.send_header("Set-Cookie", f"session={SECRET_COOKIE}; Path=/")
        self.end_headers()
        self.wfile.write(b"ok")


@pytest.fixture()
def auth_target():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _AuthLab)
    srv.daemon_threads = True
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    yield f"http://127.0.0.1:{port}"
    srv.shutdown()
    srv.server_close()


def test_e2e_auth_login_nao_vaza_credenciais(auth_target, tmp_path):
    base = auth_target
    playbook = [
        {"role": "supervisor", "response":
            json.dumps({"action": "task", "phase": "test",
                        "objective": "autenticar no painel local"})},
        {"role": "executor", "response":
            json.dumps({"tool": "auth_login",
                        "command": f"auth_login {base}/login --user admin "
                                   f"--pass {SECRET_PASS}",
                        "rationale": "credenciais do alvo de teste autorizado",
                        "expected_evidence": "cookie de sessao"})},
        {"role": "supervisor", "response": '{"action":"done"}'},
    ]
    cfg = RunConfig(
        targets=[base], scope_entries=[base], provider="mock", model="mock",
        mode="auto", max_steps=4, runs_dir=tmp_path, run_id="p11-e2e",
        auto_yes=True, hitl_steps="off",
    )
    orch = Orchestrator(cfg, llm=MockClient(playbook=playbook))
    orch.run()

    audit_raw = (orch.run_dir / "audit.jsonl").read_text(encoding="utf-8")
    transcript_raw = (orch.run_dir / "transcript.log").read_text(encoding="utf-8")

    # 1) nenhum segredo em texto claro em QUALQUER arquivo de log
    for raw in (audit_raw, transcript_raw):
        assert not contains_secret(raw, SECRET_PASS)
        assert not contains_secret(raw, SECRET_COOKIE)

    # 2) a redacao DE FATO ocorreu (placeholder presente, nome da flag mantido)
    assert REDACTED in audit_raw
    assert "--user" in audit_raw

    # 3) o comando executou de fato (senao o teste passaria por vacuidade)
    events = AuditLog(orch.run_dir).read_all()
    assert any(e.get("event") == "executed" for e in events)
    # a saida ecoou a linha de cookie, que veio redigida (prefixo mantido)
    assert "cookies:" in transcript_raw
    assert REDACTED in transcript_raw
