"""
pentagent.reporting.sarif - Exportacao dos achados para SARIF 2.1.0 e para
formatos de plataforma (DefectDojo / Faraday) - Fase 14 / P3.5.

Problema tratado: o relatorio Markdown e otimo para leitura humana, mas nao
entra no fluxo de trabalho de quem consome achados em ferramentas de
triagem/gestao de vulnerabilidades. Este modulo exporta os MESMOS achados
estruturados (``RunState.findings``) para:

  - **SARIF 2.1.0** (Static Analysis Results Interchange Format) - formato
    padrao consumido por GitHub Code Scanning, Azure DevOps, VS Code SARIF
    Viewer, etc.;
  - **DefectDojo "Generic Findings Import"** - lista JSON de achados;
  - **Faraday** - envelope JSON ``{"vulns": [...]}``.

Tudo e DETERMINISTICO (ordenado por id de achado, sem timestamp aleatorio) e
DERIVADO dos campos estruturados do achado: severity, cvss (P3.4), confidence
(P3.1), target e a evidencia bruta (P3.2/P2.3). O texto do LLM entra apenas
como mensagem/descricao - tratado como dado nao confiavel (P1.4), nunca como
metrica que decida severidade.

Nota de fidelidade: estes formatos sao um MEIO DE ENTREGA dos achados, nao uma
re-avaliacao. Um achado nao confirmado carrega o status e a confianca no
proprio registro para o analista humano fazer a triagem.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List, Optional

from pentagent import __version__

TOOL_NAME = "AI-Driven PentAgent"
TOOL_INFO_URI = "https://github.com/ifmacedo/AI-Driven_Pentest"
SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemas/sarif-schema-2.1.0.json"
SARIF_VERSION = "2.1.0"

# severity -> SARIF level (error/warning/note/none)
_LEVEL = {"Critical": "error", "High": "error", "Medium": "warning",
          "Low": "note", "Info": "note"}

_SEV_NUM = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}


def _slug(text: str) -> str:
    import re
    s = re.sub(r"[^a-zA-Z0-9]+", "-", str(text or "").strip().lower()).strip("-")
    return s or "generic"


def _rule_id(finding) -> str:
    cat = str(getattr(finding, "category", "") or "").strip()
    return f"PA-{_slug(cat)}" if cat else "PA-generic"


def _artifact_uri(target: str) -> str:
    """URI de localizacao para SARIF. Web -> URI; host/porta -> formato de host."""
    t = str(target or "").strip()
    if not t:
        return "unknown"
    if t.startswith(("http://", "https://")):
        return t
    return f"//{t}" if "/" not in t else t


def _cvss(finding) -> float:
    try:
        return float(getattr(finding, "cvss_score", 0.0) or 0.0)
    except (TypeError, ValueError):
        return 0.0


def _properties(finding) -> dict:
    """Propriedades estruturadas anexadas a cada resultado (triagem/auditavel)."""
    props = {
        "severity": str(getattr(finding, "severity", "") or ""),
        "status": str(getattr(finding, "status", "") or ""),
        "category": str(getattr(finding, "category", "") or ""),
        "phase": str(getattr(finding, "phase", "") or ""),
    }
    if _cvss(finding):
        props["cvssScore"] = _cvss(finding)
        props["cvssVector"] = str(getattr(finding, "cvss_vector", "") or "")
        props["cvssSeverity"] = str(getattr(finding, "cvss_severity", "") or "")
    try:
        conf = float(getattr(finding, "confidence", 0.0) or 0.0)
    except (TypeError, ValueError):
        conf = 0.0
    if conf:
        props["confidence"] = conf
        props["confidenceBand"] = str(getattr(finding, "confidence_band", "") or "")
    raw = str(getattr(finding, "evidence_raw_path", "") or "")
    if raw:
        props["evidencePath"] = raw
        props["evidenceSha256"] = str(getattr(finding, "evidence_sha256", "") or "")
    param = str(getattr(finding, "parameter", "") or "")
    if param:
        props["parameter"] = param
    return props


def _message_text(finding) -> str:
    parts = [str(getattr(finding, "title", "") or "(sem titulo)")]
    desc = str(getattr(finding, "description", "") or "").strip()
    if desc:
        parts.append(desc)
    rem = str(getattr(finding, "remediation", "") or "").strip()
    if rem:
        parts.append(f"Remediacao: {rem}")
    ev = str(getattr(finding, "evidence", "") or "").strip()
    if ev:
        parts.append(f"Evidencia: {ev[:2000]}")
    return "\n\n".join(parts)


def _rules(findings) -> List[dict]:
    """Catalogo de regras SARIF (uma por categoria distinta, ordenado)."""
    seen: Dict[str, dict] = {}
    for f in findings:
        rid = _rule_id(f)
        if rid in seen:
            continue
        seen[rid] = {
            "id": rid,
            "name": rid,
            "shortDescription": {
                "text": str(getattr(f, "category", "") or "Achado de pentest")},
            "fullDescription": {
                "text": (f"Categoria estrutural '{getattr(f, 'category', '') or 'generico'}' "
                         f"observada pelo agente. A severidade por achado esta em "
                         f"properties.severity/CVSS.")},
            "defaultConfiguration": {
                "level": _LEVEL.get(str(getattr(f, "severity", "") or ""), "warning")},
            "properties": {"tags": ["security", "pentest"]},
        }
    return [seen[k] for k in sorted(seen)]


def _result(finding) -> dict:
    rid = _rule_id(finding)
    return {
        "ruleId": rid,
        "level": _LEVEL.get(str(getattr(finding, "severity", "") or ""), "warning"),
        "message": {"text": _message_text(finding)},
        "locations": [{
            "physicalLocation": {
                "artifactLocation": {"uri": _artifact_uri(
                    str(getattr(finding, "target", "") or ""))},
            },
            "logicalLocations": [{
                "fullyQualifiedName": str(getattr(finding, "target", "") or ""),
                "kind": "target",
            }],
        }],
        # Fingerprint estavel (nao usa timestamp aleatorio) para dedup/ingestao
        # incremental em plataformas: id + alvo + categoria.
        "partialFingerprints": {
            "pentagentFindingId": f"{getattr(finding, 'id', '')}:"
                                  f"{_slug(getattr(finding, 'target', ''))}:{rid}"},
        "properties": _properties(finding),
    }


def to_sarif(state, run_dir: Optional[Path] = None) -> dict:
    """Monta o documento SARIF 2.1.0 a partir do estado do run."""
    findings = sorted(list(getattr(state, "findings", []) or []),
                      key=lambda x: str(getattr(x, "id", "")))
    driver = {
        "name": TOOL_NAME,
        "version": __version__,
        "informationUri": TOOL_INFO_URI,
        "rules": _rules(findings),
    }
    run = {
        "tool": {"driver": driver},
        "results": [_result(f) for f in findings],
        "properties": {
            "runId": str(getattr(state, "run_id", "") or ""),
            "provider": str(getattr(state, "provider", "") or ""),
            "model": str(getattr(state, "model", "") or ""),
            "findings": len(findings),
        },
    }
    if run_dir is not None:
        run["columnKind"] = "unicodeCodePoints"
        run["originalUriBaseIds"] = {
            "PENTAGENT_RUNDIR": {"uri": Path(run_dir).resolve().as_uri()}}
    return {"$schema": SARIF_SCHEMA, "version": SARIF_VERSION, "runs": [run]}


def to_defectdojo(state) -> List[dict]:
    """Lista JSON compativel com o 'Generic Findings Import' do DefectDojo."""
    out: List[dict] = []
    for f in sorted(list(getattr(state, "findings", []) or []),
                    key=lambda x: str(getattr(x, "id", ""))):
        desc = _message_text(f)
        if _cvss(f):
            desc += (f"\n\nCVSS v3.1 base {_cvss(f)} "
                     f"({getattr(f, 'cvss_severity', '')}) - "
                     f"{getattr(f, 'cvss_vector', '')}")
        out.append({
            "title": str(getattr(f, "title", "") or ""),
            "description": desc,
            "severity": str(getattr(f, "severity", "") or "Info"),
            "active": str(getattr(f, "status", "")) != "falso_positivo",
            "verified": bool(getattr(f, "evidence_verified", False)),
            "unique_id_from_tool": str(getattr(f, "id", "") or ""),
            "vuln_id_from_tool": _rule_id(f),
            "component_name": str(getattr(f, "target", "") or ""),
            "cvssv3_score": _cvss(f) or None,
            "cvssv3_vector": str(getattr(f, "cvss_vector", "") or "") or None,
            "cwe": None,
        })
    return out


def to_faraday(state) -> dict:
    """Envelope JSON no formato Faraday (``{"vulns": [...]}``)."""
    vulns: List[dict] = []
    for f in sorted(list(getattr(state, "findings", []) or []),
                    key=lambda x: str(getattr(x, "id", ""))):
        vulns.append({
            "name": str(getattr(f, "title", "") or ""),
            "desc": _message_text(f),
            "severity": str(getattr(f, "severity", "") or "info").lower(),
            "type": str(getattr(f, "category", "") or "vulnerability"),
            "target": str(getattr(f, "target", "") or ""),
            "data": json.dumps(_properties(f), ensure_ascii=False),
            "status": ("closed" if str(getattr(f, "status", "")) == "falso_positivo"
                       else "open"),
        })
    return {
        "ws": TOOL_NAME,
        "command": "pentagent",
        "vulns": vulns,
    }


def write_sarif(state, run_dir) -> Path:
    out = Path(run_dir) / "report.sarif"
    out.write_text(json.dumps(to_sarif(state, run_dir), ensure_ascii=False, indent=2),
                   encoding="utf-8")
    return out


def write_defectdojo(state, run_dir) -> Path:
    out = Path(run_dir) / "findings.defectdojo.json"
    out.write_text(json.dumps(to_defectdojo(state), ensure_ascii=False, indent=2),
                   encoding="utf-8")
    return out


def write_faraday(state, run_dir) -> Path:
    out = Path(run_dir) / "findings.faraday.json"
    out.write_text(json.dumps(to_faraday(state), ensure_ascii=False, indent=2),
                   encoding="utf-8")
    return out


def write_all(state, run_dir, formats: Optional[List[str]] = None) -> Dict[str, str]:
    """Escreve os formatos pedidos (default: sarif+defectdojo+faraday)."""
    formats = formats or ["sarif", "defectdojo", "faraday"]
    writers = {"sarif": write_sarif, "defectdojo": write_defectdojo,
               "faraday": write_faraday}
    out: Dict[str, str] = {}
    for name in formats:
        w = writers.get(name)
        if w is None:
            continue
        out[name] = str(w(state, run_dir))
    return out
