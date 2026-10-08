"""
pentagent.reporting.detections - Engenharia de deteccao a partir dos achados.

Inspirado na fase "detection engineering" do pentest-ai-agents (0xSteph): para
cada tecnica MITRE ATT&CK observada em um achado, derivamos regras de deteccao
acionaveis (Sigma, Splunk SPL e KQL/Defender) que um time blue pode implantar.

As regras geradas sao PONTOS DE PARTIDA (templates): usam a tecnica, a tatica e
o alvo observados para semear a selecao, e devem ser ajustadas ao ambiente
(logsource real, campos disponiveis, limiares) antes de producao.

Determinismo: a geracao nao depende de LLM - apenas de ``mitre.map_finding`` e
de tabelas de mapeamento tecnica -> fonte de log/campos.
"""
from __future__ import annotations

import hashlib
from typing import Dict, List

from pentagent.knowledge import mitre

# --------------------------------------------------------------------------- #
# Mapeamento tecnica -> (categoria logsource, campos de correlacao)
_DEFAULT_LOG = ("webserver", ["cs-method", "cs-uri-stem", "cs-uri-query",
                              "sc-status", "c-ip"])
_TECH_LOG = {
    "T1190": _DEFAULT_LOG,                                   # Exploit public-facing app
    "T1189": ("proxy", ["url", "c-ip", "sc-status"]),        # Drive-by compromise
    "T1595": ("network", ["src_ip", "dst_ip", "dst_port"]),  # Active scanning
    "T1592": ("network", ["src_ip", "dst_ip", "dst_port"]),  # Gather victim host info
    "T1046": ("network", ["src_ip", "dst_port"]),            # Network service discovery
    "T1110": ("auth", ["user", "src_ip", "status"]),         # Brute force
    "T1078": ("auth", ["user", "src_ip", "status"]),         # Valid accounts
    "T1059": ("process_creation", ["CommandLine", "Image",
                                   "ParentImage"]),          # Command interpreter
    "T1055": ("process_creation", ["Image", "TargetImage"]),  # Process injection
    "T1505": ("webserver", ["cs-uri-stem", "sc-status"]),    # Server component
}

_LEVEL_BY_SEV = {
    "critical": "critical", "high": "high", "medium": "medium",
    "low": "low", "info": "informational",
}


def _slug(text: str) -> str:
    out = "".join(c.lower() if c.isalnum() else "-" for c in (text or ""))
    while "--" in out:
        out = out.replace("--", "-")
    return out.strip("-") or "finding"


def _log_for(technique_id: str):
    return _TECH_LOG.get((technique_id or "").upper(), _DEFAULT_LOG)


def _rule_id(finding) -> str:
    base = f"{finding.target}|{finding.title}|{finding.id}".encode("utf-8")
    h = hashlib.sha256(base).hexdigest()
    return "-".join([h[0:8], h[8:12], h[12:16], h[16:20], h[20:32]])


def _tactic_tag(tactic: str) -> str:
    return "attack." + _slug(tactic)


def sigma_rule(finding) -> str:
    """Regra Sigma (YAML) para a tecnica observada no achado."""
    tech = mitre.map_finding(finding)
    category, fields = _log_for(tech["technique_id"])
    level = _LEVEL_BY_SEV.get(str(finding.severity).lower(), "medium")
    target = finding.target or "<ALVO>"
    tid = (tech["technique_id"] or "T0000").upper()
    selection = {fields[0]: target}
    for fld in fields[1:2]:
        selection[fld] = "*"
    lines = [
        f"title: '{finding.title} ({tid})'",
        f"id: {_rule_id(finding)}",
        "status: experimental",
        "description: >",
        f"  Deteccao para a tecnica MITRE {tid} ({tech['name']}) "
        f"observada em {target}.",
        "references:",
        f"  - https://attack.mitre.org/techniques/{tid}/",
        "author: PentAgent (detection engineering)",
        "logsource:",
        f"  category: {category}",
        "detection:",
        "  selection:",
    ]
    for k, v in selection.items():
        lines.append(f"    {k}: '{v}'")
    lines += [
        "  condition: selection",
        f"level: {level}",
        "tags:",
        f"  - {_tactic_tag(tech['tactic'])}",
        f"  - attack.{tid.lower()}",
    ]
    return "\n".join(lines)


def splunk_query(finding) -> str:
    """Consulta Splunk SPL equivalente ao detector Sigma."""
    tech = mitre.map_finding(finding)
    category, fields = _log_for(tech["technique_id"])
    target = finding.target or "<ALVO>"
    tid = (tech["technique_id"] or "T0000").upper()
    if category in ("auth",):
        return (f"index=auth {fields[0]}=\"*\" src_ip=\"{target}\" OR dest=\"{target}\"\n"
                f"| stats count min(_time) as firstTime max(_time) as lastTime "
                f"by user, src_ip\n| where count >= 5\n"
                f"| `comment(\"{tid} {tech['name']}\")`")
    if category == "process_creation":
        return (f"index=endpoint (process_name=* OR CommandLine=*)\n"
                f"| search CommandLine=\"*{target}*\"\n"
                f"| table _time, host, user, process_name, CommandLine\n"
                f"| `comment(\"{tid} {tech['name']}\")`")
    if category == "network":
        return (f"index=firewall dest_ip=\"{target}\" OR src_ip=\"{target}\"\n"
                f"| stats dc(dest_port) as ports count by src_ip, dest_ip\n"
                f"| where ports > 20\n"
                f"| `comment(\"{tid} {tech['name']}\")`")
    # webserver / proxy (default)
    return (f"index=web (site=\"{target}\" OR cs_host=\"{target}\")\n"
            f"| stats count min(_time) as firstTime max(_time) as lastTime "
            f"by src_ip, cs_uri_stem, status\n"
            f"| where count >= 10\n"
            f"| `comment(\"{tid} {tech['name']}\")`")


def kql_query(finding) -> str:
    """Consulta KQL (Microsoft Defender / Sentinel) equivalente."""
    tech = mitre.map_finding(finding)
    category, _fields = _log_for(tech["technique_id"])
    target = finding.target or "<ALVO>"
    tid = (tech["technique_id"] or "T0000").upper()
    if category == "auth":
        return (f"let lookback = 1d;\n"
                f"SigninLogs\n| where TimeGenerated > ago(lookback)\n"
                f"| where IPAddress == \"{target}\" or UserPrincipalName has \"*\"\n"
                f"| summarize attempts = count() by UserPrincipalName, IPAddress, ResultType\n"
                f"| where attempts >= 5\n"
                f"// {tid} {tech['name']}")
    if category == "process_creation":
        return (f"let lookback = 1d;\n"
                f"DeviceProcessEvents\n| where Timestamp > ago(lookback)\n"
                f"| where ProcessCommandLine has \"{target}\"\n"
                f"| project Timestamp, DeviceName, AccountName, ProcessCommandLine\n"
                f"// {tid} {tech['name']}")
    if category == "network":
        return (f"let lookback = 1d;\n"
                f"DeviceNetworkEvents\n| where Timestamp > ago(lookback)\n"
                f"| where RemoteIP == \"{target}\"\n"
                f"| summarize ports = dcount(RemotePort) by DeviceName, RemoteIP\n"
                f"| where ports > 20\n"
                f"// {tid} {tech['name']}")
    return (f"let lookback = 1d;\n"
            f"AzureDiagnostics\n| where TimeGenerated > ago(lookback)\n"
            f"| where host_s == \"{target}\"\n"
            f"| summarize hits = count() by clientIP_s, requestUri_s, httpStatus_d\n"
            f"| where hits >= 10\n"
            f"// {tid} {tech['name']}")


def build_pack(findings: List) -> Dict[str, list]:
    """Pacote completo de deteccao: uma entrada por achado."""
    rules = []
    for f in findings or []:
        tech = mitre.map_finding(f)
        rules.append({
            "finding_id": f.id,
            "title": f.title,
            "target": f.target,
            "severity": f.severity,
            "technique_id": tech["technique_id"],
            "technique": tech["technique"],
            "name": tech.get("name", ""),
            "tactic": tech["tactic"],
            "sigma": sigma_rule(f),
            "splunk": splunk_query(f),
            "kql": kql_query(f),
        })
    return {"count": len(rules), "rules": rules}


def markdown_section(findings: List) -> str:
    """Secao Markdown de engenharia de deteccao para o relatorio."""
    lines: List[str] = []
    if not findings:
        return "## Engenharia de Deteccao\n\n_Nenhum achado para derivar deteccao._\n"
    lines.append("## Engenharia de Deteccao")
    lines.append("")
    lines.append("Regras de deteccao derivadas das tecnicas MITRE ATT&CK observadas "
                 "(Sigma / Splunk SPL / KQL). Sao pontos de partida que devem ser "
                 "ajustados ao logsource real e aos limiares do ambiente.")
    lines.append("")
    lines.append("| Achado | Tecnica | Tatica | Sigma | SPL | KQL |")
    lines.append("|--------|---------|--------|-------|-----|-----|")
    for f in findings:
        t = mitre.map_finding(f)
        lines.append(f"| {f.id} | {t['technique_id']} {t.get('name', '')} "
                     f"| {t['tactic']} | sim | sim | sim |")
    lines.append("")
    for f in findings:
        t = mitre.map_finding(f)
        lines.append(f"### {f.id} - {f.title} ({t['technique_id']} "
                     f"{t.get('name', '')})")
        lines.append("")
        lines.append("**Sigma**")
        lines.append("")
        lines.append("```yaml")
        lines.append(sigma_rule(f))
        lines.append("```")
        lines.append("")
        lines.append("**Splunk SPL**")
        lines.append("")
        lines.append("```")
        lines.append(splunk_query(f))
        lines.append("```")
        lines.append("")
        lines.append("**KQL (Defender/Sentinel)**")
        lines.append("")
        lines.append("```")
        lines.append(kql_query(f))
        lines.append("```")
        lines.append("")
    return "\n".join(lines)
