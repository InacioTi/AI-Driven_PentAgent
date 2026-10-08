"""
pentagent.retest.report_parser - Fase 14 / P5.1: leitura do laudo anterior.

O reteste so pode ser DETERMINISTICO se as entradas vierem do proprio laudo:
alvo, ferramenta e uma assinatura reproduzivel. Este modulo NAO infere nada:
o que nao esta declarado vira um item em ``missing`` e o caso e marcado como
``insufficient``. Um caso insuficiente NUNCA pode ser reportado como "corrigido"
(esse e o falso positivo classico de reteste).

Formatos suportados
-------------------
* Markdown de laudo PentAgent: blocos iniciados por cabecalho (``##``...),
  com linhas ``Chave: valor`` (aceita enfase ``**Chave**:``, ``- Chave:``).
* JSON: lista de achados, ``{"findings": [...]}``, ``{"results": [...]}`` ou
  ``{"vulnerabilities": [...]}``.

Contrato de suficiencia
-----------------------
Um caso e suficiente quando tem:

1. um ALVO localizavel (``target`` ou ``endpoint``); e
2. uma INTENCAO executavel: ``tool`` OU ``reproduced_by`` (comando) OU
   ``payload`` acompanhado de ``param``/``endpoint``.

Caso contrario os marcadores ausentes aparecem em ``RetestCase.missing``
(``"target"`` e/ou ``"reproducao"``).
"""
from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Union

SCHEMA = "pentagent.retest-prior/1"

# --------------------------------------------------------------------------- #
# 1) Dicionario de rotulos (PT-BR / EN) -> campo canonico
#
# A chave e o rotulo normalizado (minusculo, sem acento, '_' no lugar de
# espaco/hifen). O valor e o campo canonico de ``RetestCase``.
LABEL_ALIASES: Dict[str, str] = {}


def _register(field_name: str, *aliases: str) -> None:
    for a in aliases:
        LABEL_ALIASES[_norm_label(a)] = field_name


def _norm_label(text: str) -> str:
    t = unicodedata.normalize("NFKD", text or "")
    t = "".join(ch for ch in t if not unicodedata.combining(ch))
    t = t.strip().lower()
    t = re.sub(r"[\s\-/()\[\]]+", "_", t)
    t = re.sub(r"[^a-z0-9_]", "", t)
    return t.strip("_")


_register("case_id", "id", "case_id", "caseid", "finding_id", "achado_id",
          "ref", "reference", "referencia")
_register("title", "title", "titulo", "name", "nome", "vulnerabilidade",
          "vulnerability", "vuln")
_register("severity", "severity", "severidade", "risco", "risk",
          "criticality", "criticidade")
_register("category", "category", "categoria", "classe", "class", "owasp",
          "cwe", "tipo", "type")
_register("target", "target", "alvo", "host", "asset", "ativo", "servidor",
          "server")
_register("endpoint", "endpoint", "url", "path", "rota", "route", "uri",
          "recurso", "resource")
_register("method", "method", "metodo", "verbo", "verb", "http_method")
_register("param", "param", "parametro", "parameter", "query_param",
          "campo", "field")
_register("payload", "payload", "poc", "prova", "evidencia_repro",
          "repro_payload", "reproducao_payload")
_register("expected", "expected", "assinatura", "assinatura_esperada",
          "marcador", "marker", "signature", "evidencia_esperada")
_register("tool", "tool", "ferramenta", "scanner")
_register("reproduced_by", "reproduced_by", "comando", "command",
          "repro_cmd", "reproducao", "reproduction", "steps")
_register("claim", "claim", "evidence", "evidencia", "descricao",
          "description", "impacto", "impact", "detalhe", "detail", "resumo")

CAMPOS = ("case_id", "title", "severity", "category", "target", "endpoint",
          "method", "param", "payload", "expected", "tool", "reproduced_by",
          "claim")

# --------------------------------------------------------------------------- #
# 2) Cabecalhos por template
#
# * ``pentagent-v1``: blocos de achado sao cabecalhos de nivel 2..6 (o laudo
#   PentAgent usa ``## N. Titulo``); linhas de scaffolding sem nenhum campo
#   reconhecido sao descartadas.
# * ``generic``: qualquer cabecalho de nivel 1..6 abre um bloco.
TEMPLATES: Dict[str, Tuple[int, int]] = {
    "pentagent-v1": (2, 6),
    "generic": (1, 6),
}

_HEADING = re.compile(r"^(#{1,6})\s+(.*\S)\s*$")
_KEYVAL = re.compile(
    r"^\s*(?:[-*+]\s+)?\*{0,3}([A-Za-z0-9_][A-Za-z0-9 _\-/()\[\]]{0,48})"
    r"\*{0,3}\s*:\s*(.+?)\s*$")
# Severidade pode aparecer no cabecalho, no inicio ou entre colchetes
# (ex.: "## 1. SQL Injection [ALTA]"). O casamento usa \b para nao capturar
# palavras que apenas contem o radical ("informacao" != "info").
_SEV_ANY = re.compile(
    r"\[?\s*\b(critica|critic[oa]|critical|alta|high|media|medium|moderada|"
    r"baixa|low|informativa|informativo|info)\b\s*\]?", re.IGNORECASE)
_SEV_MAP = {
    "critico": "critica", "critical": "critica",
    "alta": "alta", "high": "alta",
    "media": "media", "medium": "media", "moderada": "media",
    "baixa": "baixa", "low": "baixa",
    "informativa": "info", "informativo": "info", "info": "info",
}


def _clean_value(value: str) -> str:
    v = (value or "").strip()
    v = re.sub(r"\*{1,3}", "", v)
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "`\"'":
        v = v[1:-1].strip()
    return v


def _norm_severity(value: str) -> str:
    key = _norm_label(value)
    return _SEV_MAP.get(key, key)


def _heading_severity(heading: str) -> "Tuple[str, str]":
    """Extrai a severidade do cabecalho e devolve (severidade, titulo_limpo)."""
    m = _SEV_ANY.search(heading or "")
    if not m:
        return "", heading or ""
    title = (heading[:m.start()] + heading[m.end():]).strip()
    title = title.strip("-:.[] ").strip()
    return _norm_severity(m.group(1)), title


# --------------------------------------------------------------------------- #
# 3) Estruturas
@dataclass
class RetestCase:
    """Um achado do laudo anterior, reconstruido para reexecucao."""

    case_id: str = ""
    title: str = ""
    severity: str = ""
    category: str = ""
    target: str = ""
    endpoint: str = ""
    method: str = ""
    param: str = ""
    payload: str = ""
    expected: str = ""
    tool: str = ""
    reproduced_by: str = ""
    claim: str = ""
    source_line: int = 0
    sufficient: bool = False
    missing: List[str] = field(default_factory=list)
    extra: Dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "case_id": self.case_id,
            "title": self.title,
            "severity": self.severity,
            "category": self.category,
            "target": self.target,
            "endpoint": self.endpoint,
            "method": self.method,
            "param": self.param,
            "payload": self.payload,
            "expected": self.expected,
            "tool": self.tool,
            "reproduced_by": self.reproduced_by,
            "claim": self.claim,
            "source_line": self.source_line,
            "sufficient": self.sufficient,
            "missing": list(self.missing),
            "extra": dict(self.extra),
        }

    @property
    def signature(self) -> str:
        """Assinatura reproduzivel: payload -> marcador esperado -> alegacao."""
        for candidate in (self.payload, self.expected, self.claim):
            if candidate and candidate.strip():
                return candidate.strip()
        return ""

    @property
    def location(self) -> str:
        return self.endpoint or self.target


@dataclass
class PriorReport:
    """Resultado do parsing: casos + metadados auditaveis."""

    path: str = ""
    sha256: str = ""
    format: str = ""            # markdown | json
    template: str = "pentagent-v1"
    cases: List[RetestCase] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    @property
    def total(self) -> int:
        return len(self.cases)

    @property
    def sufficient(self) -> int:
        return sum(1 for c in self.cases if c.sufficient)

    @property
    def insufficient(self) -> int:
        return sum(1 for c in self.cases if not c.sufficient)

    def to_dict(self) -> dict:
        return {
            "schema": SCHEMA,
            "path": self.path,
            "sha256": self.sha256,
            "format": self.format,
            "template": self.template,
            "total": self.total,
            "sufficient": self.sufficient,
            "insufficient": self.insufficient,
            "warnings": list(self.warnings),
            "cases": [c.to_dict() for c in self.cases],
        }


# --------------------------------------------------------------------------- #
# 4) Suficiencia
def assess_sufficiency(case: RetestCase) -> Tuple[bool, List[str]]:
    """Avalia o contrato de suficiencia de um caso (sem inferir nada)."""
    missing: List[str] = []
    if not (case.target.strip() or case.endpoint.strip()):
        missing.append("target")
    has_intent = bool(case.tool.strip() or case.reproduced_by.strip()
                      or (case.payload.strip()
                          and (case.param.strip() or case.endpoint.strip())))
    if not has_intent:
        missing.append("reproducao")
    return (not missing), missing


# --------------------------------------------------------------------------- #
# 5) Parsing
def _bind(case: RetestCase, field_name: str, value: str) -> None:
    value = _clean_value(value)
    if not value:
        return
    if field_name == "severity":
        anchor = getattr(case, "severity")
        if not anchor:
            case.severity = _norm_severity(value)
        else:
            case.extra.setdefault("severity_extra", _norm_severity(value))
        return
    current = getattr(case, field_name)
    if not current:
        setattr(case, field_name, value)
    else:
        case.extra[field_name] = value


def _case_from_lines(lines: List[Tuple[int, str]], heading: str,
                     start: int) -> Optional[RetestCase]:
    case = RetestCase(source_line=start)
    body: List[str] = []
    for lineno, line in lines:
        m = _KEYVAL.match(line)
        field_name = LABEL_ALIASES.get(_norm_label(m.group(1))) if m else None
        if m and field_name:
            _bind(case, field_name, m.group(2))
            continue
        stripped = line.strip()
        if stripped and not stripped.startswith("|") and not stripped.startswith("#"):
            body.append(stripped)
    if heading:
        sev, heading = _heading_severity(heading)
        if sev:
            case.severity = case.severity or sev
        if heading:
            case.title = case.title or heading
    if body and not case.claim:
        case.claim = " ".join(body)[:2000]
    if not case.claim and not any(
            getattr(case, f) for f in CAMPOS if f != "claim"):
        return None
    return case


def _split_blocks(text: str, min_level: int, max_level: int):
    blocks: List[dict] = []
    preamble: List[Tuple[int, str]] = []
    cur: Optional[dict] = None
    for lineno, line in enumerate(text.splitlines(), 1):
        m = _HEADING.match(line)
        if m and min_level <= len(m.group(1)) <= max_level:
            if cur:
                blocks.append(cur)
            cur = {"heading": m.group(2).strip(), "start": lineno, "lines": []}
            continue
        if cur:
            cur["lines"].append((lineno, line))
        else:
            preamble.append((lineno, line))
    if cur:
        blocks.append(cur)
    return blocks, preamble


def _parse_markdown(text: str, template: str) -> Tuple[List[RetestCase], List[str]]:
    warnings: List[str] = []
    level_range = TEMPLATES.get(template)
    if level_range is None:
        raise ValueError(f"template desconhecido: {template!r} "
                         f"(use um de {sorted(TEMPLATES)})")
    blocks, preamble = _split_blocks(text, *level_range)
    cases: List[RetestCase] = []
    for b in blocks:
        case = _case_from_lines(b["lines"], b["heading"], b["start"])
        if case:
            cases.append(case)
    if not cases:
        # Fallback determinista: documento inteiro como um unico caso (laudos
        # curtos sem cabecalhos ou "one-pager" de achado).
        all_lines = preamble + [ln for b in blocks for ln in b["lines"]]
        case = _case_from_lines(all_lines, "", 1)
        if case:
            cases.append(case)
            warnings.append("nenhum bloco de achado reconhecido; documento "
                            "tratado como um unico caso (modo fallback)")
        else:
            warnings.append("nenhum achado reconhecido no laudo markdown")
    return cases, warnings


_JSON_LIST_KEYS = ("findings", "results", "vulnerabilities", "achados",
                   "casos", "cases", "items")


def _parse_json(text: str) -> Tuple[List[RetestCase], List[str]]:
    warnings: List[str] = []
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        return [], [f"JSON invalido: {exc}"]
    if isinstance(data, dict):
        for key in _JSON_LIST_KEYS:
            if isinstance(data.get(key), list):
                data = data[key]
                break
        else:
            data = [data]
    if not isinstance(data, list):
        return [], ["JSON nao contem lista de achados reconhecivel"]
    cases: List[RetestCase] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        case = RetestCase()
        for key, value in item.items():
            field_name = LABEL_ALIASES.get(_norm_label(str(key)))
            if field_name and isinstance(value, (str, int, float)):
                _bind(case, field_name, str(value))
            elif field_name and isinstance(value, dict):
                # ex.: {"param": {"name": "id"}} -> primeiro valor escalar
                for sub in value.values():
                    if isinstance(sub, (str, int, float)):
                        _bind(case, field_name, str(sub))
                        break
            elif not field_name and isinstance(value, (str, int, float)):
                case.extra[str(key)] = str(value)
            elif field_name and isinstance(value, list):
                flat = [str(v) for v in value if isinstance(v, (str, int, float))]
                if flat:
                    _bind(case, field_name, " ".join(flat))
        if not any(getattr(case, f) for f in CAMPOS):
            continue
        cases.append(case)
    if not cases:
        warnings.append("JSON reconhecido, mas nenhum achado mapeavel")
    return cases, warnings


def _finalize(cases: List[RetestCase]) -> None:
    for idx, case in enumerate(cases, 1):
        if not case.case_id:
            case.case_id = f"RC-{idx:03d}"
        ok, missing = assess_sufficiency(case)
        case.sufficient = ok
        case.missing = missing


def parse_prior_report(source: Union[str, Path], template: str = "pentagent-v1"
                       ) -> PriorReport:
    """Le um laudo anterior (arquivo ou texto) e devolve ``PriorReport``.

    ``source`` pode ser: ``Path``/str de caminho existente, ou o proprio texto
    do laudo. Nada e inferido; campos ausentes ficam em ``missing``.
    """
    if template not in TEMPLATES:
        raise ValueError(f"template desconhecido: {template!r} "
                         f"(use um de {sorted(TEMPLATES)})")
    text, sha, path = _load_source(source)
    if text.lstrip().startswith(("{", "[")):
        fmt = "json"
        cases, warnings = _parse_json(text)
    else:
        fmt = "markdown"
        cases, warnings = _parse_markdown(text, template)
    _finalize(cases)
    return PriorReport(path=path, sha256=sha, format=fmt, template=template,
                       cases=cases, warnings=warnings)


def _load_source(source: Union[str, Path]) -> Tuple[str, str, str]:
    """Resolve (texto, sha256, caminho_origem) sem depender do cwd."""
    candidate: Optional[Path] = None
    if isinstance(source, Path):
        candidate = source
    elif isinstance(source, str) and "\n" not in source and len(source) < 4096:
        p = Path(source)
        if p.exists() and p.is_file():
            candidate = p
    if candidate is not None:
        raw = candidate.read_bytes()
        return raw.decode("utf-8", errors="replace"), \
            hashlib.sha256(raw).hexdigest(), str(candidate)
    text = str(source)
    return text, hashlib.sha256(text.encode("utf-8")).hexdigest(), ""
