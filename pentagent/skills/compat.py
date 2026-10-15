"""
pentagent.skills.compat - Validador de COMPATIBILIDADE skill <-> catalogo.

Uma skill so e util se o agente tiver como OPERACIONALIZAR o que ela sugere.
Este modulo mapeia, de forma deterministica e explicita, cada skill importada
para ferramentas REAIS do catalogo do PentAgent (``pentagent.tools.spec``).

Regras (secao 5 do prompt de integracao):

- Mapear instrucoes para ferramentas existentes SOMENTE quando houver
  correspondencia comprovada (tabela explicita abaixo, revisada por humano).
- Sinalizar incompatibilidade em vez de inventar implementacoes: uma ferramenta
  citada pela skill sem correspondente no catalogo vira ``unmapped_tools`` e e
  reportada na auditoria - nunca traduzida em um "novo tool" ficticio.
- Nunca relaxar risco: a classificacao SAFE/CAUTION/BLOCKED continua sendo
  exclusividade do Guard deterministico. Este modulo nao produz veredito de
  risco, apenas viabilidade de execucao.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, Iterable, Tuple

from pentagent.skills.model import Skill

# --------------------------------------------------------------------------- #
# Ferramentas por CATEGORIA (default quando nao ha override por skill).
# Reflete o catalogo tipado atual (Fase 3/13):
#   http_request, http_probe, dir_fuzz, dirsearch_run, feroxbuster_run,
#   nmap_scan, sqlmap_run, auth_login, browser, browser_login, burp_mcp,
#   search_exploit, bin_* ...
CATEGORY_TOOLS: Dict[str, Tuple[str, ...]] = {
    "web": ("http_request", "http_probe", "dir_fuzz", "dirsearch_run",
            "feroxbuster_run", "sqlmap_run", "burp_mcp", "browser"),
    "api": ("http_request", "auth_login", "browser", "burp_mcp", "dir_fuzz"),
    "auth": ("auth_login", "http_request", "browser_login", "burp_mcp"),
    "recon": ("nmap_scan", "http_probe", "dir_fuzz", "search_exploit",
              "browser", "bin_strings"),
    # Categoria de PROCESSO: orienta como organizar/ relatar, sem ferramenta
    # dedicada. Vira "advisory_only" (compativel por definicao).
    "utility": (),
}

# Overrides por skill (mais preciso que a categoria). Chave = id canonico.
SKILL_TOOLS: Dict[str, Tuple[str, ...]] = {
    "web/offensive-sqli": ("sqlmap_run", "http_request", "http_probe"),
    "web/offensive-xss": ("http_request", "http_probe", "browser"),
    "web/offensive-idor": ("http_request", "auth_login", "browser_login"),
    "web/offensive-ssrf": ("http_request", "http_probe"),
    "web/offensive-file-upload": ("http_request", "http_probe", "burp_mcp"),
    "web/offensive-graphql": ("http_request", "burp_mcp"),
    "api/offensive-api-security": ("http_request", "auth_login", "burp_mcp",
                                   "browser"),
    "api/offensive-api-abuse": ("http_request", "auth_login", "burp_mcp"),
    "auth/offensive-jwt": ("http_request", "auth_login", "browser_login"),
    "auth/offensive-oauth": ("http_request", "auth_login", "browser_login"),
    "recon/offensive-osint": ("http_probe", "nmap_scan", "search_exploit"),
    "recon/offensive-osint-methodology": ("http_probe", "nmap_scan",
                                          "search_exploit"),
}

# Skills de processo: nao dependem de ferramenta (orientam o Synth/Verifier).
ADVISORY_ONLY = frozenset({
    "utility/offensive-reporting",
    "utility/offensive-fast-checking",
})

# Ferramentas externas citadas no texto das skills -> ferramenta do catalogo.
# Usado apenas para DIAGNOSTICO ("a skill fala de X, o agente tem Y"): nao
# autoriza nada e nao cria ferramenta.
TOOL_ALIASES: Dict[str, Tuple[str, ...]] = {
    "http_request": ("curl", "http_request", "wget", "postman", "httpie"),
    "burp_mcp": ("burp", "burp suite", "burpsuite", "mitmproxy", "zap"),
    "dir_fuzz": ("ffuf", "gobuster", "dirb", "wfuzz", "dirbuster"),
    "dirsearch_run": ("dirsearch",),
    "feroxbuster_run": ("feroxbuster",),
    "sqlmap_run": ("sqlmap",),
    "nmap_scan": ("nmap", "masscan", "naabu", "netcat", "ncat"),
    "sqlmap": ("sqlmap",),
    "auth_login": ("hydra", "medusa", "patator"),
    "browser": ("playwright", "selenium", "puppeteer", "chromium", "chrome"),
    "browser_login": ("playwright", "selenium", "puppeteer"),
    "search_exploit": ("searchsploit", "nuclei", "nikto"),
    "bin_strings": ("strings", "binwalk", "ghidra", "radare2", "objdump"),
}

# Ferramentas externas que o agente NAO possui: se a skill as cita, isso e
# sinalizado (informativo) para o operador - nunca silenciado.
_WORD_RE = re.compile(r"[a-zA-Z0-9_\-\.]+")


@dataclass
class CompatReport:
    """Resultado da validacao de compatibilidade de UMA skill."""

    skill_id: str
    compatible: bool
    mapped_tools: Tuple[str, ...] = ()
    missing_tools: Tuple[str, ...] = ()
    tool_mentions: Tuple[str, ...] = ()
    unmapped_mentions: Tuple[str, ...] = ()
    advisory_only: bool = False
    reasons: Tuple[str, ...] = ()

    def as_event(self) -> dict:
        return {
            "skill": self.skill_id,
            "compatible": self.compatible,
            "mapped_tools": list(self.mapped_tools),
            "missing_tools": list(self.missing_tools),
            "advisory_only": self.advisory_only,
            "unmapped_mentions": list(self.unmapped_mentions),
            "reasons": list(self.reasons),
        }


def required_tools(skill_id: str, category: str) -> Tuple[str, ...]:
    """Ferramentas que a skill precisa (override por skill > categoria)."""
    if skill_id in SKILL_TOOLS:
        return SKILL_TOOLS[skill_id]
    return CATEGORY_TOOLS.get(category, ())


def detect_tool_mentions(body: str, limit: int = 400_000) -> Tuple[str, ...]:
    """Detecta mencoes a ferramentas conhecidas no TEXTO da skill.

    Deterministico e puramente textual (nenhuma execucao). Usa o vocabulario
    fechado de ``TOOL_ALIASES`` - nao tenta "adivinhar" ferramentas novas.
    """
    text = (body or "")[:limit].lower()
    tokens = set(_WORD_RE.findall(text))
    found = set()
    for canonical, aliases in TOOL_ALIASES.items():
        for alias in aliases:
            if " " in alias:
                if alias in text:
                    found.add(canonical)
            elif alias in tokens:
                found.add(canonical)
    return tuple(sorted(found))


def validate(skill: Skill, available_tools: Iterable[str]) -> CompatReport:
    """Valida se a skill e operacionalizavel com o catalogo informado."""
    available = {str(t) for t in (available_tools or ())}
    needed = required_tools(skill.id, skill.category)
    mapped = tuple(t for t in needed if t in available)
    missing = tuple(t for t in needed if t not in available)
    mentions = detect_tool_mentions(skill.body)
    unmapped = tuple(sorted(t for t in mentions if t not in available))
    advisory = skill.id in ADVISORY_ONLY or (
        not needed and skill.category in CATEGORY_TOOLS)

    reasons = []
    if advisory:
        reasons.append("skill de processo (orienta analise/relato; sem "
                       "ferramenta dedicada)")
    if mapped:
        reasons.append(f"ferramentas do catalogo: {', '.join(mapped)}")
    if missing:
        reasons.append(f"ferramentas ausentes no catalogo: {', '.join(missing)}")
    if unmapped:
        reasons.append("menciona ferramenta sem correspondente no catalogo: "
                       + ", ".join(unmapped))
    if not needed and not advisory:
        reasons.append(f"categoria '{skill.category}' sem correspondencia no "
                       f"catalogo de ferramentas")

    compatible = bool(advisory or mapped)
    return CompatReport(
        skill_id=skill.id, compatible=compatible, mapped_tools=mapped,
        missing_tools=missing, tool_mentions=mentions,
        unmapped_mentions=unmapped, advisory_only=bool(advisory),
        reasons=tuple(reasons),
    )


def bind(skill: Skill, available_tools: Iterable[str]) -> CompatReport:
    """Valida e GRAVA o resultado na skill (in-place). Retorna o relatorio."""
    report = validate(skill, available_tools)
    skill.mapped_tools = report.mapped_tools
    skill.unmapped_tools = tuple(sorted(set(report.missing_tools)
                                        | set(report.unmapped_mentions)))
    skill.tool_mentions = report.tool_mentions
    return report
