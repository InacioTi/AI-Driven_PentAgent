"""
Fase 46 (task) - duas extensoes de baixo risco/alto valor adotadas apos
revisao dos repositorios publicos de "Claude Skills" ofensivas (claude-red
da SnailSploit e Claude-BugHunter da elementalsouls): categoria NoSQLi no
fuzzer de injecao ja existente, e um probe novo de CORS mal configurado.
Nenhum dos dois foi importado como prompt/skill de terceiros - ambos sao
reimplementados aqui como codigo determinista proprio, seguindo o MESMO
padrao de deteccao por assinatura/reflexo (nunca o LLM decidindo) ja usado
por inject_fuzz (sqli/xss/ssti) e header_probe.

Tudo mockado/offline - nenhum teste aqui faz rede real.
"""
from __future__ import annotations

import http.server
import socketserver
import threading
from urllib.parse import unquote

import pytest

from pentagent.tools import http as http_tool
from pentagent.tools.fuzz import inject_fuzz_cli, parse_inject_fuzz
from pentagent.tools.base import NATIVE_TOOLS, parse_tool_call, run_native
from pentagent.tools.spec import (
    TOOL_ALIASES, TOOL_SPECS, ToolValidationError, build_command, get_spec,
)
from pentagent.safety.guard import Guard
from pentagent.safety.scope import Scope


# --------------------------------------------------------------------------- #
# categoria NoSQLi em inject_fuzz
class _NoSqlHandler(http.server.BaseHTTPRequestHandler):
    """Simula um backend Node/Mongo que vaza um erro de driver quando o
    parametro recebe sintaxe de operador NoSQL - mesma logica de "reflete
    sem sanitizar" ja usada nos handlers de SQLi/XSS/SSTI deste projeto."""

    def do_GET(self):
        path = unquote(self.path)
        self.send_response(200)
        self.end_headers()
        if "estatico" in path:
            self.wfile.write(b"<html>ok, nada encontrado</html>")
        elif "$ne" in path or "$gt" in path or "'" in path:
            self.wfile.write(b"CastError: Cast to ObjectId failed for value")
        else:
            self.wfile.write(b"<html>ok, nada encontrado</html>")

    def log_message(self, *a):
        pass


@pytest.fixture
def nosqli_server():
    httpd = socketserver.TCPServer(("127.0.0.1", 0), _NoSqlHandler)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{port}"
    httpd.shutdown()
    httpd.server_close()


def test_inject_fuzz_detecta_nosqli(nosqli_server):
    out = inject_fuzz_cli(f"{nosqli_server}/item?id=1 --category nosqli")
    assert "[NOSQLI][param=id]" in out
    assert "assinatura de erro NoSQL" in out


def test_inject_fuzz_nosqli_sem_indicio_em_endpoint_seguro(nosqli_server):
    out = inject_fuzz_cli(f"{nosqli_server}/estatico?pagina=1 --category nosqli")
    assert "nenhum indicio encontrado" in out


def test_inject_fuzz_categoria_nosqli_desconhecida_sem_erro_de_digitacao():
    # nosqli precisa ser aceita OFICIALMENTE pela validacao de categoria,
    # nao so coincidir com "custom" - uma categoria realmente invalida
    # continua rejeitada.
    out = inject_fuzz_cli("http://alvo/item?id=1 --category nosql")  # sem "i"
    assert out.startswith("[erro] categoria desconhecida: nosql")
    assert "nosqli" in out  # a mensagem de erro lista a grafia correta


def test_inject_fuzz_nosqli_nao_faz_parte_do_default():
    # categorias default continuam sqli/xss/ssti - nosqli e opt-in, para nao
    # mudar silenciosamente o comportamento/contagem de payloads de quem ja
    # usa inject_fuzz sem --category.
    out = inject_fuzz_cli("http://alvo/estatico?pagina=1")
    assert "categorias=['sqli', 'xss', 'ssti']" in out


def test_parse_inject_fuzz_reconhece_achado_nosqli(nosqli_server):
    out = inject_fuzz_cli(f"{nosqli_server}/item?id=1 --category nosqli")
    parsed = parse_inject_fuzz(out)
    assert parsed["count"] == len(parsed["findings"]) > 0
    assert all(f["category"] == "nosqli" for f in parsed["findings"])


def test_build_inject_fuzz_com_categoria_nosqli():
    cmd = build_command("inject_fuzz", {"url": "http://alvo/item?id=1",
                                        "category": "nosqli"})
    assert cmd == "inject_fuzz http://alvo/item?id=1 --category nosqli"


# --------------------------------------------------------------------------- #
# cors_probe
class _CorsHandler(http.server.BaseHTTPRequestHandler):
    """Dois comportamentos simulados por path: /vulneravel reflete QUALQUER
    Origin recebido e manda Allow-Credentials:true (misconfig classico);
    /seguro valida contra um allowlist fixo e nunca manda credentials com
    origem refletida."""

    ALLOWLIST = {"https://app.exemplo.com"}

    def do_GET(self):
        origin = self.headers.get("Origin", "")
        self.send_response(200)
        if self.path.startswith("/vulneravel"):
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        elif self.path.startswith("/parcial"):
            # reflete o Origin mas SEM credentials - impacto menor
            self.send_header("Access-Control-Allow-Origin", origin)
        else:
            # /seguro: so permite a origem fixa do allowlist, nunca o Origin
            # arbitrario de teste enviado por este probe
            if origin in self.ALLOWLIST:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Credentials", "true")
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *a):
        pass


@pytest.fixture
def cors_server():
    httpd = socketserver.TCPServer(("127.0.0.1", 0), _CorsHandler)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{port}"
    httpd.shutdown()
    httpd.server_close()


def test_cors_probe_detecta_misconfig_com_credentials(cors_server):
    out = http_tool.cors_probe(f"{cors_server}/vulneravel")
    assert "[CORS]" in out
    assert "Access-Control-Allow-Credentials: true" in out
    # os DOIS Origins de teste (arbitrario e "null") devem ter sido
    # refletidos nesse endpoint deliberadamente mal configurado
    assert out.count("REFLETE Origin arbitrario") == 2


def test_cors_probe_detecta_reflexo_sem_credentials_como_impacto_menor(cors_server):
    out = http_tool.cors_probe(f"{cors_server}/parcial")
    assert "[CORS]" in out
    assert "sem credentials" in out
    assert "E Access-Control-Allow-Credentials: true" not in out


def test_cors_probe_endpoint_seguro_sem_achado(cors_server):
    out = http_tool.cors_probe(f"{cors_server}/seguro")
    assert "nenhum indicio de CORS mal configurado" in out
    assert "[CORS]" not in out


def test_cors_probe_usa_origins_de_teste_distintos_e_aleatorios(cors_server):
    out1 = http_tool.cors_probe(f"{cors_server}/vulneravel")
    out2 = http_tool.cors_probe(f"{cors_server}/vulneravel")
    # o dominio de teste arbitrario inclui um sufixo aleatorio (token_hex) -
    # duas chamadas nao devem gerar o MESMO dominio de teste, o que provaria
    # que o origin e de fato gerado por chamada, nao hardcoded.
    assert "null" in out1 and "null" in out2
    linha1 = [l for l in out1.splitlines() if l.strip().startswith("origin_enviado=") and "null" not in l][0]
    linha2 = [l for l in out2.splitlines() if l.strip().startswith("origin_enviado=") and "null" not in l][0]
    assert linha1 != linha2


def test_cors_probe_url_sem_esquema_falha():
    out = http_tool.cors_probe("alvo-sem-protocolo.com")
    assert out.startswith("[erro] URL sem esquema")


def test_parse_cors_probe_extrai_achados(cors_server):
    out = http_tool.cors_probe(f"{cors_server}/vulneravel")
    parsed = http_tool.parse_cors_probe(out)
    assert parsed["url"] == f"{cors_server}/vulneravel"
    assert parsed["ok"] is True
    assert parsed["count"] == 2


def test_parse_cors_probe_sem_achado(cors_server):
    out = http_tool.cors_probe(f"{cors_server}/seguro")
    parsed = http_tool.parse_cors_probe(out)
    assert parsed["ok"] is False
    assert parsed["count"] == 0


# --------------------------------------------------------------------------- #
# integracao: catalogo/ToolSpec/Guard/dispatch
def test_cors_probe_registrado_no_catalogo():
    assert "cors_probe" in NATIVE_TOOLS
    assert "cors_probe" in TOOL_SPECS
    assert TOOL_ALIASES["cors_probe"] == "cors_probe"


def test_cors_probe_e_safe_no_toolspec():
    spec = get_spec("cors_probe")
    assert spec.risk == "safe"
    assert spec.noise == "quiet"


def test_build_cors_probe():
    cmd = build_command("cors_probe", {"url": "http://alvo/api"})
    assert cmd == "cors_probe http://alvo/api"


def test_cors_probe_sem_url_falha_validacao():
    with pytest.raises(ToolValidationError):
        build_command("cors_probe", {})


def test_parse_tool_call_reconhece_cors_probe():
    assert parse_tool_call("cors_probe http://x/") == ("cors_probe", "http://x/")


def test_run_native_dispatch_cors_probe(cors_server):
    r = run_native("cors_probe", f"{cors_server}/seguro")
    assert r.exit_code == 0
    assert "cors_probe:" in r.output


def test_guard_classifica_cors_probe_como_safe(cors_server):
    scope = Scope(["127.0.0.1"])
    guard = Guard(scope)
    decisao = guard.evaluate(f"cors_probe {cors_server}/")
    assert decisao.verdict == "safe", decisao
