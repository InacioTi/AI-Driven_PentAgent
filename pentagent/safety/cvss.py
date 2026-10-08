"""
pentagent.safety.cvss - CVSS v3.1 BASE deterministico por achado (Fase 14 / P3.4).

Problema tratado: a severidade do achado era um rotulo textual (Critical/High/...)
atribuido pelo Synth (LLM, dado nao confiavel - P1.4). Dois achados "High" nao
tinham uma metrica reproduzivel, e a severidade nao podia ser auditada nem
comparada entre runs. Este modulo deriva o vetor CVSS e o score BASE a partir de
SINAIS ESTRUTURADOS do proprio achado (categoria, alvo, parametro) - NUNCA de
texto livre do modelo, e NUNCA de uma estimativa do LLM.

Metodo (CVSS v3.1 spec, FIRST):
  - as metricas base sao escolhidas por uma tabela categoria -> vetor;
  - o score base usa a formula oficial (ISC / Impact / Exploitability / roundup);
  - a severidade (None/Low/Medium/High/Critical) e derivada do score.

O vetor e um PONTO DE PARTIDA tecnico e conservador. Ele nao substitui o julgamento
humano: o operador pode e deve revisar o vetor (ex.: ajustar PR/UI conforme o
contexto real do alvo). O que este modulo garante e REPRODUTIBILIDADE: o mesmo
achado estruturado produz sempre o mesmo vetor e score.
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Dict, Tuple

# Pesos oficiais CVSS v3.1 -------------------------------------------------- #
_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_AC = {"L": 0.77, "H": 0.44}
_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}   # scope Unchanged
_PR_C = {"N": 0.85, "L": 0.68, "H": 0.50}   # scope Changed
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"N": 0.0, "L": 0.22, "H": 0.56}

# (AV, AC, PR, UI, C, I, A, Scope) por palavra-chave em categoria/titulo.
# Ordem importa: o primeiro padrao encontrado vence.
_RULES: Tuple[Tuple[Tuple[str, ...], Tuple[str, str, str, str, str, str, str, str]], ...] = (
    (("rce", "command injection", "cmd inj", "remote code", "deserializ"),
     ("N", "L", "N", "N", "H", "H", "H", "U")),
    (("sql", "sqli"),
     ("N", "L", "N", "N", "H", "H", "L", "U")),
    (("ssrf",),
     ("N", "L", "N", "N", "H", "L", "N", "U")),
    (("traversal", "path traversal", "lfi", "directory"),
     ("N", "L", "N", "N", "H", "N", "N", "U")),
    (("csrf",),
     ("N", "L", "N", "R", "L", "L", "N", "U")),
    (("xss", "cross-site scripting"),
     ("N", "L", "N", "R", "L", "L", "N", "U")),
    (("default credential", "credenciais", "login de credenciais",
      "weak password", "brute"),
     ("N", "L", "N", "N", "H", "H", "L", "U")),
    (("idor", "bola", "access control", "controle de acesso",
      "privilege", "authorization"),
     ("N", "L", "L", "N", "H", "L", "N", "U")),
    (("auth bypass", "bypass", "authentication", "autenticacao"),
     ("N", "L", "N", "N", "H", "H", "L", "U")),
    (("backup", "expos", "exposed", "info", "debug", "vazamento", "leak",
      "disclosure", "robots", "listagem"),
     ("N", "L", "N", "N", "H", "N", "N", "U")),
)

# Fallback por severidade textual, quando a categoria nao casa nenhuma regra.
_SEV_FALLBACK = {
    "critical": ("N", "L", "N", "N", "H", "H", "H", "U"),
    "high": ("N", "L", "N", "N", "H", "H", "N", "U"),
    "medium": ("N", "L", "N", "N", "L", "L", "N", "U"),
    "low": ("N", "L", "N", "N", "L", "N", "N", "U"),
    "info": ("N", "L", "N", "N", "N", "N", "N", "U"),
}

_LOCAL_HINTS = ("127.0.0.1", "localhost", "::1", "0.0.0.0")


@dataclass
class Cvss:
    vector: str = ""
    score: float = 0.0
    severity: str = "None"
    rationale: str = ""
    source: str = ""      # "categoria" | "severidade" | "default"

    def to_dict(self) -> dict:
        return {"vector": self.vector, "score": self.score,
                "severity": self.severity, "rationale": self.rationale,
                "source": self.source}


def _roundup(value: float) -> float:
    """roundup oficial CVSS v3.1: arredonda para CIMA em 1 casa decimal."""
    i = int(round(value * 100000))
    if i % 10000 == 0:
        return i / 100000.0
    return (math.floor(i / 10000) + 1) / 10.0


def severity_of(score: float) -> str:
    if score <= 0.0:
        return "None"
    if score < 4.0:
        return "Low"
    if score < 7.0:
        return "Medium"
    if score < 9.0:
        return "High"
    return "Critical"


def _pick_vector(category: str, title: str, severity: str):
    hay = (f"{category} {title}").lower()
    for keys, vec in _RULES:
        if any(k in hay for k in keys):
            return vec, "categoria"
    sev = (severity or "").lower()
    if sev in _SEV_FALLBACK:
        return _SEV_FALLBACK[sev], "severidade"
    return _SEV_FALLBACK["info"], "default"


def vector_string(av, ac, pr, ui, c, i, a, scope) -> str:
    return (f"CVSS:3.1/AV:{av}/AC:{ac}/PR:{pr}/UI:{ui}/S:{scope}"
            f"/C:{c}/I:{i}/A:{a}")


def score_vector(av, ac, pr, ui, c, i, a, scope) -> float:
    """Score base CVSS v3.1 a partir das metricas (formula oficial FIRST)."""
    scope_changed = scope == "C"
    iss = 1.0 - ((1.0 - _CIA[c]) * (1.0 - _CIA[i]) * (1.0 - _CIA[a]))
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
        pr_w = _PR_C[pr]
    else:
        impact = 6.42 * iss
        pr_w = _PR_U[pr]
    exploitability = 8.22 * _AV[av] * _AC[ac] * pr_w * _UI[ui]
    if impact <= 0.0:
        return 0.0
    if scope_changed:
        return _roundup(min(1.08 * (impact + exploitability), 10.0))
    return _roundup(min(impact + exploitability, 10.0))


def score_finding(finding) -> Cvss:
    """CVSS v3.1 base DETERMINISTICO para um achado (nao usa LLM)."""
    category = str(getattr(finding, "category", "") or "")
    title = str(getattr(finding, "title", "") or "")
    severity = str(getattr(finding, "severity", "") or "")
    target = str(getattr(finding, "target", "") or "")
    vec, source = _pick_vector(category, title, severity)
    av, ac, pr, ui, c, i, a, scope = vec
    # Alvo estritamente local reduz o vetor de ataque (nao e exploravel remoto).
    if any(h in target.lower() for h in _LOCAL_HINTS):
        av = "L"
    score = score_vector(av, ac, pr, ui, c, i, a, scope)
    sev = severity_of(score)
    vector = vector_string(av, ac, pr, ui, c, i, a, scope)
    rationale = (f"vetor derivado de {source} "
                 f"(categoria='{category or '-'}', severidade declarada='{severity}'); "
                 f"score base={score} -> {sev}")
    return Cvss(vector, score, sev, rationale, source)


def apply(findings) -> None:
    """Grava vector/score/severidade CVSS nos campos do achado (idempotente)."""
    for f in findings:
        cv = score_finding(f)
        try:
            f.cvss_vector = cv.vector
            f.cvss_score = cv.score
            f.cvss_severity = cv.severity
        except AttributeError:
            continue


def markdown_line(finding) -> str:
    cv = score_finding(finding)
    return (f"- **CVSS v3.1:** `{cv.vector}` - base **{cv.score}** ({cv.severity}) "
            f"[{cv.source}]  ")


def markdown_table(findings) -> str:
    if not findings:
        return "_Nenhum achado para pontuar._"
    lines = ["| Achado | Severidade declarada | CVSS base | Rating | Vetor | Fonte |",
             "|--------|----------------------|-----------|--------|-------|-------|"]
    for f in findings:
        cv = score_finding(f)
        lines.append(f"| {getattr(f, 'id', '')} "
                     f"{str(getattr(f, 'title', '')).replace('|', chr(92) + '|')} "
                     f"| {getattr(f, 'severity', '')} | {cv.score} | {cv.severity} "
                     f"| `{cv.vector}` | {cv.source} |")
    return "\n".join(lines)


def summary(findings) -> Dict[str, int]:
    counts = {"None": 0, "Low": 0, "Medium": 0, "High": 0, "Critical": 0}
    for f in findings:
        counts[score_finding(f).severity] += 1
    return counts
