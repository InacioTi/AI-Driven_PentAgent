"""
pentagent.knowledge.mitre - Mapeamento de achados para MITRE ATT&CK (Fase 5).

Deterministico e offline: cada achado (categoria/titulo/descricao) e
classificado em uma tecnica ATT&CK. Fornece ainda a visao de kill-chain e a
cobertura por tecnica usada no relatorio (visao de negocio).
"""
from __future__ import annotations

import re
from typing import Dict, List

# Ordem das taticas na kill-chain (Enterprise ATT&CK), para ordenacao.
TACTIC_ORDER = [
    "Reconnaissance", "Resource Development", "Initial Access", "Execution",
    "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access",
    "Discovery", "Lateral Movement", "Collection", "Command and Control",
    "Exfiltration", "Impact",
]

# Regras: (padroes) -> tecnica. A primeira regra que casa vence; a ordem reflete
# especificidade (tecnicas mais especificas antes das genericas).
_RULES = [
    (("sqli", "sql injection", "injecao sql", "sql-injection", "cwe-89"),
     {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access"}),
    (("ssrf", "cwe-918"),
     {"id": "T1071", "name": "Application Layer Protocol", "tactic": "Command and Control"}),
    (("xss", "cross-site scripting", "cwe-79"),
     {"id": "T1059.007", "name": "JavaScript/JScript", "tactic": "Execution"}),
    (("path traversal", "traversal", "lfi", "directory traversal", "cwe-22"),
     {"id": "T1005", "name": "Data from Local System", "tactic": "Collection"}),
    (("idor", "insecure direct object", "cwe-639"),
     {"id": "T1078", "name": "Valid Accounts", "tactic": "Defense Evasion"}),
    (("broken access control", "falta de autorizacao", "access control", "cwe-284",
      "privilege", "escalacao", "escalation"),
     {"id": "T1548", "name": "Abuse Elevation Control Mechanism", "tactic": "Privilege Escalation"}),
    (("default credential", "credencial padrao", "default account", "admin/admin"),
     {"id": "T1078.001", "name": "Default Accounts", "tactic": "Initial Access"}),
    (("unsecured credential", "secrets", "credenciais em", "cwe-540", "config"),
     {"id": "T1552.001", "name": "Credentials In Files", "tactic": "Credential Access"}),
    (("brute force", "forca bruta", "password spray"),
     {"id": "T1110", "name": "Brute Force", "tactic": "Credential Access"}),
    (("open redirect", "redirecionamento", "cwe-601"),
     {"id": "T1566", "name": "Phishing", "tactic": "Initial Access"}),
    (("cors", "header", "cabecalho", "hsts", "tls downgrade", "mitm"),
     {"id": "T1557", "name": "Adversary-in-the-Middle", "tactic": "Collection"}),
    (("cve", "componente desatualizado", "outdated", "fingerprint", "versao vulneravel"),
     {"id": "T1592.002", "name": "Software", "tactic": "Reconnaissance"}),
    (("debug", "exposicao de informacao", "information disclosure", "config exposta",
      "actuator"),
     {"id": "T1592", "name": "Gather Victim Host Information", "tactic": "Reconnaissance"}),
    (("robots", "sitemap", "comentario html", "recon"),
     {"id": "T1594", "name": "Search Victim-Owned Websites", "tactic": "Reconnaissance"}),
    (("enumeracao de portas", "port scan", "nmap", "service discovery"),
     {"id": "T1046", "name": "Network Service Discovery", "tactic": "Discovery"}),
    (("file and directory", "dirfuzz", "diretorio", "directory listing"),
     {"id": "T1083", "name": "File and Directory Discovery", "tactic": "Discovery"}),
]

_FALLBACK = {"id": "T1190", "name": "Exploit Public-Facing Application",
             "tactic": "Initial Access"}


def _blob(finding) -> str:
    parts = [
        getattr(finding, "category", "") or "",
        getattr(finding, "title", "") or "",
        getattr(finding, "description", "") or "",
        getattr(finding, "parameter", "") or "",
    ]
    return " ".join(parts).lower()


def map_finding(finding) -> Dict[str, str]:
    """Classifica um achado em uma tecnica MITRE ATT&CK.

    Retorna {technique_id, technique, tactic, confidence}. ``confidence`` e
    'alta' quando o casamento veio de categoria/parametro estruturados e
    'media' quando veio apenas de titulo/descricao.
    """
    blob = _blob(finding)
    category = (getattr(finding, "category", "") or "").lower()
    for patterns, tech in _RULES:
        if any(p in blob for p in patterns):
            conf = "alta" if any(p in category for p in patterns) else "media"
            return {
                "technique_id": tech["id"],
                "technique": f"{tech['id']} - {tech['name']}",
                "tactic": tech["tactic"],
                "name": tech["name"],
                "confidence": conf,
            }
    return {
        "technique_id": _FALLBACK["id"],
        "technique": f"{_FALLBACK['id']} - {_FALLBACK['name']}",
        "tactic": _FALLBACK["tactic"],
        "name": _FALLBACK["name"],
        "confidence": "baixa",
    }


def coverage(findings) -> Dict[str, object]:
    """Agrega achados por tecnica e monta a kill-chain ordenada por tatica."""
    by_tech: Dict[str, dict] = {}
    for f in findings:
        m = map_finding(f)
        key = m["technique_id"]
        entry = by_tech.setdefault(key, {
            "technique_id": key, "technique": m["technique"],
            "tactic": m["tactic"], "ids": [], "count": 0,
        })
        entry["ids"].append(getattr(f, "id", "") or "?")
        entry["count"] += 1
    ordered = sorted(
        by_tech.values(),
        key=lambda e: (TACTIC_ORDER.index(e["tactic"])
                       if e["tactic"] in TACTIC_ORDER else len(TACTIC_ORDER),
                       e["technique_id"]),
    )
    tactics_present = sorted(
        {e["tactic"] for e in ordered},
        key=lambda t: TACTIC_ORDER.index(t) if t in TACTIC_ORDER else 99)
    return {"by_technique": ordered, "tactics": tactics_present,
            "technique_count": len(ordered)}


def table_rows(findings) -> List[dict]:
    """Uma linha por achado: {id, title, technique_id, technique, tactic}."""
    rows = []
    for f in findings:
        m = map_finding(f)
        rows.append({
            "id": getattr(f, "id", "") or "?",
            "title": getattr(f, "title", "") or "",
            "technique_id": m["technique_id"],
            "technique": m["technique"],
            "tactic": m["tactic"],
            "confidence": m["confidence"],
        })
    return rows
