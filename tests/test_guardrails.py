"""
Testes unitarios da camada de seguranca (guardrails) e dos parsers de
resposta do LLM. Nao ha rede nem execucao de comandos aqui.
"""
from pentagent.executor import parse_call, parse_findings
from pentagent.safety.guard import BLOCKED, CAUTION, SAFE, Guard
from pentagent.safety.scope import Scope
from pentagent.supervisor import parse_decision
from pentagent.tools.base import parse_tool_call


# --------------------------------------------------------------------------- #
# Scope - allowlist de alvos
def test_scope_permite_localhost_sem_configuracao():
    s = Scope([])
    assert s.contains_host("127.0.0.1")
    assert s.contains_host("localhost")
    assert s.contains_host("::1")


def test_scope_permite_ips_e_cidr_listados():
    s = Scope(["10.0.0.0/24", "192.168.1.5"])
    assert s.contains_host("10.0.0.7")
    assert s.contains_host("10.0.0.255")
    assert s.contains_host("192.168.1.5")
    assert not s.contains_host("10.0.1.7")          # fora do /24
    assert not s.contains_host("192.168.1.6")


def test_scope_permite_dominio_e_subdominios():
    s = Scope(["alvo.local"])
    assert s.contains_host("alvo.local")
    assert s.contains_host("api.alvo.local")
    assert not s.contains_host("naoalvo.local")


def test_scope_extrai_host_de_url_com_esquema():
    s = Scope(["http://127.0.0.1:8008"])
    # URL -> host "127.0.0.1" (portas nao fazem parte da allowlist por host)
    assert s.contains_host("127.0.0.1")


def test_check_command_rejeita_alvo_fora_do_escopo():
    s = Scope(["127.0.0.1"])
    ok, motivo = s.check_command("nmap -Pn -sT 8.8.8.8")
    assert not ok
    assert "escopo" in motivo.lower()


def test_check_command_aceita_alvo_no_escopo():
    s = Scope(["127.0.0.1"])
    ok, motivo = s.check_command("nmap -Pn -sT -p 80 127.0.0.1")
    assert ok and motivo == ""


# --------------------------------------------------------------------------- #
# Guard - vereditos SAFE / CAUTION / BLOCKED
def _guard() -> Guard:
    return Guard(Scope(["127.0.0.1"]))


def test_guard_safe_scan_simples():
    assert _guard().evaluate("nmap -Pn -sT -p 80 127.0.0.1").verdict == SAFE
    assert _guard().evaluate("http_probe http://127.0.0.1:8008").verdict == SAFE
    assert _guard().evaluate("dirfuzz http://127.0.0.1:8008").verdict == SAFE


def test_guard_caution_intrusivos():
    g = _guard()
    assert g.evaluate("sqlmap -u http://127.0.0.1/search?q=1").verdict == CAUTION
    assert g.evaluate("hydra -l admin -p x 127.0.0.1").verdict == CAUTION
    assert g.evaluate("nmap -sS 127.0.0.1").verdict == CAUTION       # raw socket
    assert g.evaluate("powershell -Command Get-Process").verdict == CAUTION
    assert g.evaluate("nikto -h http://127.0.0.1").verdict == CAUTION


def test_guard_blocked_destrutivos_e_persistencia():
    g = _guard()
    assert g.evaluate("rm -rf C:/Users").verdict == BLOCKED
    assert g.evaluate("del /s /q C:\\temp").verdict == BLOCKED
    assert g.evaluate("shutdown /r").verdict == BLOCKED
    assert g.evaluate("schtasks /create /tn x /tr cmd").verdict == BLOCKED
    assert g.evaluate("nmap --script dos 127.0.0.1").verdict == BLOCKED


def test_guard_caution_fase21_ferramentas_mercado_ad():
    g = _guard()
    assert g.evaluate("gobuster dir -u http://127.0.0.1 -w w.txt").verdict == CAUTION
    assert g.evaluate("ffuf -u http://127.0.0.1/FUZZ").verdict == CAUTION
    assert g.evaluate("wfuzz -u http://127.0.0.1/FUZZ -w w.txt").verdict == CAUTION
    assert g.evaluate("john --wordlist=rockyou hashesfile 127.0.0.1").verdict == CAUTION
    assert g.evaluate("hashcat -m 1000 hashesfile rockyou 127.0.0.1").verdict == CAUTION
    assert g.evaluate("responder -I eth0").verdict == CAUTION
    assert g.evaluate("mitm6 -d 127.0.0.1").verdict == CAUTION
    assert g.evaluate("crackmapexec smb 127.0.0.1 -u admin -p x").verdict == CAUTION
    assert g.evaluate("netexec smb 127.0.0.1 -u admin -p x").verdict == CAUTION
    assert g.evaluate("impacket-secretsdump domain/user:pass@127.0.0.1").verdict == CAUTION
    assert g.evaluate("secretsdump.py domain/user:pass@127.0.0.1").verdict == CAUTION
    assert g.evaluate("GetNPUsers.py domain/ -usersfile users 127.0.0.1").verdict == CAUTION
    assert g.evaluate("bloodhound-python -u user -p pass -ns 127.0.0.1 -c all").verdict == CAUTION
    assert g.evaluate("SharpHound.exe -c All").verdict == CAUTION
    assert g.evaluate("evil-winrm -i 127.0.0.1 -u admin -p x").verdict == CAUTION
    assert g.evaluate("mimikatz.exe sekurlsa::logonpasswords").verdict == CAUTION
    assert g.evaluate("xfreerdp /v:127.0.0.1 /u:admin").verdict == CAUTION
    assert g.evaluate("chisel client 127.0.0.1:8080 R:socks").verdict == CAUTION
    assert g.evaluate("ligolo-ng -laddr 127.0.0.1:11601").verdict == CAUTION


def test_guard_blocked_fase21_destrutivos_adicionais():
    g = _guard()
    assert g.evaluate("vssadmin delete shadows /all").verdict == BLOCKED
    assert g.evaluate("bcdedit /set safeboot network").verdict == BLOCKED
    assert g.evaluate("cipher /w:C:\\temp").verdict == BLOCKED
    assert g.evaluate("wbadmin delete catalog -quiet").verdict == BLOCKED
    assert g.evaluate("net localgroup administrators hacker /add").verdict == BLOCKED
    assert g.evaluate("Set-MpPreference -DisableRealtimeMonitoring $true").verdict == BLOCKED


def test_guard_blocked_comando_fora_do_escopo():
    assert _guard().evaluate("curl -s http://example.com/").verdict == BLOCKED
    assert _guard().evaluate("nmap 8.8.8.8").verdict == BLOCKED


def test_guard_blocked_vazio():
    assert _guard().evaluate("").verdict == BLOCKED
    assert _guard().evaluate("   ").verdict == BLOCKED


def test_guard_extra_patterns():
    g = Guard(Scope(["127.0.0.1"]), extra_block=[r"\bminharegra\b"])
    assert g.evaluate("minharegra 127.0.0.1").verdict == BLOCKED


def test_kill_switch(tmp_path):
    assert not Guard.check_kill_switch(tmp_path)
    (tmp_path / "kill.flag").write_text("stop", encoding="utf-8")
    assert Guard.check_kill_switch(tmp_path)


def test_request_approval_negado_sem_stdin(monkeypatch):
    import io
    g = Guard(Scope(["127.0.0.1"]))
    d = g.evaluate("sqlmap -u http://127.0.0.1/search?q=1")   # caution
    monkeypatch.setattr("builtins.input", lambda *a: "n")
    assert Guard.request_approval(d.command if hasattr(d, "command") else "cmd x", d,
                                  {"safe": "auto", "caution": "ask", "blocked": "never"}) is False
    # input que levanta EOFError (stdin fechado) tambem negado
    monkeypatch.setattr("builtins.input", lambda *a: (_ for _ in ()).throw(EOFError()))
    assert Guard.request_approval("cmd x", d, {"safe": "auto", "caution": "ask",
                                               "blocked": "never"}) is False
    assert io is not None  # noqa (import reservado para depuracao)


# --------------------------------------------------------------------------- #
# parse_tool_call - roteamento de comandos
def test_parse_tool_call_strips_prefixo_cmd():
    assert parse_tool_call("cmd curl -s http://127.0.0.1") == \
        ("cmd", "curl -s http://127.0.0.1")
    assert parse_tool_call("cmd dir") == ("cmd", "dir")


def test_parse_tool_call_ferramentas_nativas():
    assert parse_tool_call("http_probe http://127.0.0.1:8008") == \
        ("http_probe", "http://127.0.0.1:8008")
    assert parse_tool_call("dirfuzz http://127.0.0.1:8008") == \
        ("dirfuzz", "http://127.0.0.1:8008")


def test_parse_tool_call_ferramenta_real_mantem_comando_integral():
    # ferramenta de shell "real" (ex: nmap, curl): nome + comando completo
    assert parse_tool_call("nmap -Pn -sT -sV 127.0.0.1") == \
        ("nmap", "nmap -Pn -sT -sV 127.0.0.1")
    assert parse_tool_call("curl -s http://127.0.0.1:8008/debug") == \
        ("curl", "curl -s http://127.0.0.1:8008/debug")


def test_parse_tool_call_default_cmd():
    assert parse_tool_call("dir") == ("dir", "dir")            # palavra solta -> tool real
    assert parse_tool_call("!dir") == ("cmd", "!dir")          # nao casa com regex
    assert parse_tool_call("") == ("cmd", "")
    assert parse_tool_call(None) == ("cmd", "")


# --------------------------------------------------------------------------- #
# Parsers tolerantes de resposta LLM
def test_parse_decision_json_em_fence():
    d = parse_decision('```json\n{"action":"task","phase":"recon","objective":"x"}\n```')
    assert d.action == "task" and d.phase == "recon" and d.objective == "x"


def test_parse_decision_sem_json_cai_em_recon_seguro():
    d = parse_decision("nao sei responder")
    assert d.action == "task" and d.phase == "recon"


def test_parse_decision_action_invalida_vira_task():
    d = parse_decision('{"action":"explodir","phase":"recon"}')
    assert d.action == "task"


def test_parse_call_valido():
    c = parse_call('{"tool":"nmap","command":"nmap -Pn 127.0.0.1",'
                   '"rationale":"r","expected_evidence":"e"}')
    assert c.tool == "nmap" and c.command == "nmap -Pn 127.0.0.1"


def test_parse_call_fallback_linha_solta():
    c = parse_call("nmap -Pn -sT 127.0.0.1")
    assert c.tool == "cmd" and c.command == "nmap -Pn -sT 127.0.0.1"


def test_parse_call_resposta_ilegivel():
    c = parse_call("")
    assert c.tool == "none" and c.command == ""


def test_parse_findings_array_com_ruido():
    raw = 'claro! segue:\n```json\n[{"title":"t1","severity":"High"}]\n```\nfim'
    arr = parse_findings(raw)
    assert isinstance(arr, list) and arr and arr[0]["title"] == "t1"


def test_parse_findings_objeto_com_chave_findings():
    raw = '{"findings":[{"title":"t2","severity":"Low"}]}'
    arr = parse_findings(raw)
    assert arr and arr[0]["title"] == "t2"


def test_parse_findings_vazio_seguro():
    assert parse_findings("nada aqui") == []