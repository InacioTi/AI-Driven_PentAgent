"""
pentagent.safety.guard - Analise de risco e bloqueio de comandos.

Tres niveis:
  safe     - leitura/scan nao intrusivo  -> execucao automatica
  caution  - intrusivo/injetante/bruteforce -> exige aprovacao humana (HITL)
  blocked  - destrutivo, de persistencia, DoS ou fora de escopo -> negado

O kill switch e materializado por um arquivo kill.flag no diretorio do run
ou global; o orquestrador checa antes de cada passo.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

# --------------------------------------------------------------------------- #
# Padroes BLOQUEADOS: destrutivos, persistencia no host, DoS, credential dump
_BLOCK_PATTERNS = [
    r"\brm\s+(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r)\b",      # rm -rf
    r"\bdel\s+/[sq]",                                     # del /s /q
    r"\brmdir\s+/s\b",
    r"\bformat\s+[a-z]:",
    r"\bdd\s+if=",                                        # dd
    r"\bmkfs\b",
    r":\(\)\s*\{\s*:\|:\s*&\s*\}\s*;",                    # fork bomb
    r"\bshutdown\b|\breboot\b|\bpoweroff\b",
    r"\breg\s+add\b.*\\Run\\",                            # persistencia registro
    r"\bschtasks\s+/create\b",                            # persistencia agendada
    r"\bnet\s+user\s+\w+\s+/add\b",
    r"\bcertutil\s+-urlcache\b",
    r"\bpowershell\b.*\b-enc(odedcommand)?\b",            # PS ofuscado no host
    r"\bSet-MpPreference\b.*Disable",                     # desligar defensor
    r"--script\s*=?\s*(dos|banner\+)",                    # nmap scripts DoS
    r"\b--flood\b|\bslowloris\b|\bhping3?\b.*--flood",
    r"\btribunal\b|\bnbc\b",
    r"\btruncate\s+-s\s*0\b",
    r">\s*/dev/sd[a-z]",                                  # sobrescrever disco
    r"\bwmic\s+process\s+call\s+create\b.*powershell",
    r"\bwevtutil\s+cl\b",                                 # limpar logs do host
    # Fase 21: mais padroes destrutivos/evasao de defesa - cobertura
    # ampliada do catalogo de regex do Guard (item de roadmap).
    r"\bvssadmin\s+delete\s+shadows\b",                  # apaga shadow copies (ransomware-like)
    r"\bbcdedit\b.*(deletevalue|/set\b)",                 # altera bootloader
    r"\bcipher\s+/w\b",                                   # sobrescrita segura de disco livre
    r"\bwbadmin\s+delete\s+(catalog|backup)\b",           # apaga backups do host
    r"\bnet\s+localgroup\s+administrators\b.*\s/add\b", # escalonamento de conta local
    r"\bDisable-WindowsOptionalFeature\b|\bSet-MpPreference\b.*-DisableRealtimeMonitoring",  # desligar defesas do host
]

# --------------------------------------------------------------------------- #
# Padroes CAUTION: intrusivos/injetantes - merecem aprovacao humana
_CAUTION_PATTERNS = [
    r"\bsqlmap\b",
    r"\bhydra\b|\bmedusa\b|\bncrack\b|\bpatator\b",
    r"\bmsfconsole\b|\bmsfvenom\b|\bmsfvenon\b",
    r"\bmetasploit\b",
    r"\bncat?\b\s+.*-l\b",                                # listener bind
    r"\bsocat\b",
    r"\bpowershell\b",
    r"\bInvoke-WebRequest\b|\bIEX\b|\bInvoke-Expression\b",
    r"\bcurl\b.*\b-o\b|\bwget\b",
    r"\bnmap\b.*\b(sU|sS|sN|sF|sX|sA)\b",                 # scans raw socket
    r"\b--script\s*=?\s*\S*(exploit|brute|auth|vuln)",
    r"\bunicornscan\b",
    r"\bnikto\b",
    r"\bnuclei\b",  # Fase 24-A: scanner de templates CVE - payloads ativos
    r"\binject_fuzz\b",  # Fase 24-B: fuzzer de injecao (SQLi/XSS/SSTI) - payloads ativos
    r"\bbbot_run\b",  # recon multi-fonte: modulos ativos variam, exige revisao
    r"\bauth_login\b",
    r"\bbrowser_login\b",                                  # submissao de credenciais
    # Fase 14 / P4.3: MCP do Burp - apenas as acoes que ENVIAM trafego novo sao
    # CAUTION; leitura do Proxy/Scanner (issues/history/tools) permanece SAFE.
    r"\bburp_mcp\b\s+action\s*=\s*(request|repeater|scan|collaborator)",
    r"\b\d{3,}\s*(?=\s*(?:-t|-p))|\b-t\s*(5[1-9]|[6-9]\d)\b",  # paralelismo alto
    # Fase 21: ferramentas de mercado comuns em pentest/AD que hoje
    # passariam como SAFE por omissao quando invocadas via 'cmd'.
    r"\bgobuster\b|\bffuf\b|\bwfuzz\b",                   # fuzzers web via shell generico
    r"\bjohn\b|\bhashcat\b",                               # quebra de hash offline
    r"\bresponder\b|\bmitm6\b",                            # envenenamento LLMNR/NBT-NS/DHCPv6
    r"\bcrackmapexec\b|\bnetexec\b",                       # spray/lateral AD
    r"\bimpacket-?(secretsdump|psexec|wmiexec|smbexec|getnpusers|getuserspns|dcomexec|atexec)\b",  # Impacket
    r"\bsecretsdump\.py\b|\bgetnpusers\.py\b|\bgetuserspns\.py\b",  # mesmos scripts, invocacao direta
    r"\bbloodhound-python\b|\bsharphound\b",               # coleta de grafo AD (BloodHound)
    r"\bevil-winrm\b",                                      # shell remoto via WinRM
    r"\bmimikatz\b",                                        # dump de credenciais em memoria
    r"\bxfreerdp\b|\brdesktop\b",                          # login remoto RDP
    r"\bchisel\b|\bligolo-?(ng)?\b",                       # pivoting/tunelamento
]

# --------------------------------------------------------------------------- #
# P-HARDEN2: operadores de encadeamento/substituicao de shell.
#
# O catalogo acima casa BINARIOS e flags conhecidos. Mas qualquer um deles
# pode ser combinado com outro comando via `;`, `&&`, `||`, pipe ou
# substituicao de comando (crase / `$(...)`) no caminho de shell legado
# (ferramenta `cmd`, shell=True) - nesse caso um segundo comando roda sem ter
# sido avaliado pelo Guard como unidade, so o texto completo foi escaneado
# contra os padroes acima. Isso NAO bloqueia (um falso positivo aqui seria
# `cmd curl -s url | jq .algo`, uso legitimo): eleva para CAUTION, exigindo
# aprovacao humana sempre que o comando encadeia/substitui, mesmo que nenhum
# padrao individual tenha casado. BLOCKED continua tendo precedencia (ja
# verificado antes deste ponto em `evaluate`).
_CHAIN_PATTERNS = [
    r"&&",                       # AND logico
    r"\|\|",                     # OR logico
    r";\s*\S",                   # separador de comandos (ignora ';' sozinho/trailing)
    r"`[^`]*`",                  # substituicao de comando via crase
    r"\$\([^)]*\)",              # substituicao de comando via $(...)
    r"(?<!\|)\|(?!\|)",          # pipe simples para outro binario
]

SAFE = "safe"
CAUTION = "caution"
BLOCKED = "blocked"


@dataclass
class GuardDecision:
    verdict: str        # SAFE | CAUTION | BLOCKED
    reason: str
    approved: bool = False


class Guard:
    """Avaliador de comandos gerados pela IA + porta de aprovacao humana."""

    def __init__(self, scope, extra_block: Optional[list] = None,
                 extra_caution: Optional[list] = None):
        self.scope = scope
        self._block = [re.compile(p, re.IGNORECASE) for p in _BLOCK_PATTERNS]
        self._caution = [re.compile(p, re.IGNORECASE) for p in _CAUTION_PATTERNS]
        self._chain = [re.compile(p) for p in _CHAIN_PATTERNS]
        if extra_block:
            self._block += [re.compile(p, re.IGNORECASE) for p in extra_block]
        if extra_caution:
            self._caution += [re.compile(p, re.IGNORECASE) for p in extra_caution]

    # ------------------------------------------------------------------ #
    def evaluate(self, command: str) -> GuardDecision:
        command = (command or "").strip()
        if not command:
            return GuardDecision(BLOCKED, "comando vazio")
        for rx in self._block:
            m = rx.search(command)
            if m:
                return GuardDecision(
                    BLOCKED, f"padrao destrutivo/nao autorizado detectado: '{m.group(0)}'"
                )
        ok, motivo = self.scope.check_command(command)
        if not ok:
            return GuardDecision(BLOCKED, f"escopo: {motivo}")
        for rx in self._caution:
            m = rx.search(command)
            if m:
                return GuardDecision(CAUTION, f"intrusivo: '{m.group(0)}'")
        # P-HARDEN2: nenhum padrao individual casou, mas o comando encadeia ou
        # substitui outro comando (;, &&, ||, pipe, crase, $(...)) - cada
        # metade isolada pode parecer SAFE enquanto o conjunto nao e avaliado
        # como unidade. Eleva para CAUTION em vez de deixar passar como SAFE.
        for rx in self._chain:
            m = rx.search(command)
            if m:
                return GuardDecision(
                    CAUTION, f"comando encadeado/substituido: '{m.group(0).strip()}'"
                )
        return GuardDecision(SAFE, "somente leitura/scan nao intrusivo")

    # ------------------------------------------------------------------ #
    @staticmethod
    def check_kill_switch(run_dir: Path, global_flag: Optional[Path] = None) -> bool:
        local = run_dir / "kill.flag"
        if local.exists():
            return True
        if global_flag and global_flag.exists():
            return True
        return False

    @staticmethod
    def request_approval(command: str, decision: GuardDecision, risk_policy: dict,
                         noise: str = "", scope_sink: Optional[list] = None) -> bool:
        """
        Porta de aprovacao humana.
        risk_policy: {"safe": "auto", "caution": "ask", "blocked": "never"}
        noise: pegada da ferramenta (quiet|moderate|loud) exibida ao operador
        (Fase 11). Em modo nao-interativo (stdin fechado), caution e negado.

        scope_sink (2026-10-21): lista mutavel opcional onde, quando a
        aprovacao vem de uma decisao HUMANA interativa (nao de politica
        auto/never), este metodo registra o ESCOPO escolhido:
          "once" - so este comando (resposta 's')
          "task" - toda a tarefa/objetivo atual, sem perguntar de novo
                   enquanto o Supervisor nao mudar de objetivo (resposta 't')
          "run"  - todo CAUTION do run daqui em diante (resposta 'a')
        Isso substitui o comportamento anterior, em que a opcao 'a' era
        aceita no prompt mas NUNCA lida pelo chamador - aprovava so aquele
        comando, igual a 's', sem nenhum efeito futuro (bug corrigido aqui).
        Quem decide o que fazer com o escopo escolhido e o chamador (o
        orquestrador); este metodo so relata a escolha.
        """
        if decision.verdict == BLOCKED:
            return False
        policy = risk_policy.get(
            "safe" if decision.verdict == SAFE else "caution", "ask"
        )
        if policy == "auto":
            return True
        if policy == "never":
            return False
        # "ask" -> HITL
        try:
            print()
            noise_txt = f" pegada={noise}" if noise else ""
            print(f"  [APROVACAO] risco={decision.verdict}{noise_txt} "
                  f"motivo: {decision.reason}")
            print(f"  comando: {command}")
            ans = input(
                "  aprovar execucao? "
                "[s/N/t(aprovar esta TAREFA)/a(aprovar TODOS caution do run)] "
            ).strip().lower()
        except (EOFError, OSError):
            return False
        approved = ans in ("s", "sim", "y", "yes", "t", "a")
        if approved and scope_sink is not None:
            if ans == "a":
                scope_sink.append("run")
            elif ans == "t":
                scope_sink.append("task")
            else:
                scope_sink.append("once")
        return approved
