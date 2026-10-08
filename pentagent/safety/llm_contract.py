"""
pentagent.safety.llm_contract - Grau de liberdade do LLM por etapa (Fase 14 / P2.4).

O agente tem quatro papeis LLM (supervisor, executor, verifier, synth). Cada um
devolve JSON que o controller precisa validar. Ate aqui esse contrato estava
espalhado pelo codigo (validacao de fase num lugar, de severidade em nenhum),
sem uma definicao unica de "quanta liberdade este campo tem".

Este modulo concentra, em UM registro declarativo (`STAGE_FREEDOM`):

  * qual campo cada etapa pode devolver;
  * o Nivel de liberdade desse campo (`FreedomLevel`);
  * quem valida/aperta o campo (`enforcement`);
  * o que acontece quando o modelo devolve valor fora do contrato.

Niveis:

  ENUM_FECHADO            conjunto finito, validado pelo controller; valor fora
                          do conjunto e substituido por um default seguro e o
                          desvio e registrado (nunca aceito em silencio).
  SCHEMA_FECHADO          validado contra schema/allowlist (params de ToolSpec,
                          conjunto de chaves aceitas no JSON daquela etapa).
  PARAMETRIZADO           texto que vira comando/argumento; o controller NUNCA
                          executa direto - passa pelo Guard (escopo + risco).
  TEXTO_LIVRE_INFORMATIVO narrativa (rationale, expected_evidence). NAO entra em
                          decisao automatica; existe para auditoria humana.
  TEXTO_DO_ALVO            conteudo derivado da saida do alvo; tratado como dado
                          nao confiavel e delimitado nos prompts (P1.4).

Aperto aplicado nesta fase (campos que eram texto livre e viraram enum/allowlist):
severidade, status e fase dos achados, e o conjunto de chaves do JSON do Synth.

Risco residual resolvido na P3.1 e documentado em docs/GRAU-DE-LIBERDADE.md: o
Synth ainda PODE declarar `status="confirmado"` diretamente, mas o `status` NAO
e rebaixado (mudaria a semantica de relatorios e testes existentes). O que a
P3.1 muda e a CONFIANCA exposta: `pentagent.safety.confidence` limita um
`confirmado` declarado sem o caminho independente de evidencia (P2.3) por
`CAP_UNVERIFIED`, de modo que ele nunca alcanca a faixa `alta` - a trilha e o
relatorio passam a distinguir prova de alegacao sem reclassificar o achado.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Tuple

# --------------------------------------------------------------------------- #
# Niveis de liberdade
ENUM_FECHADO = "enum_fechado"
SCHEMA_FECHADO = "schema_fechado"
PARAMETRIZADO = "parametrizado"
TEXTO_LIVRE_INFORMATIVO = "texto_livre_informativo"
TEXTO_DO_ALVO = "texto_do_alvo"

LEVELS = {
    ENUM_FECHADO: "conjunto finito validado pelo controller",
    SCHEMA_FECHADO: "validado contra schema/allowlist",
    PARAMETRIZADO: "vira comando; sempre passa pelo Guard antes de executar",
    TEXTO_LIVRE_INFORMATIVO: "narrativa para revisao humana; nao decide nada",
    TEXTO_DO_ALVO: "derivado da saida do alvo; dado nao confiavel (P1.4)",
}

# --------------------------------------------------------------------------- #
# Enums apertados
SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
STATUSES = ("candidato", "confirmado", "falso_positivo")
PHASES_ENUM = ("recon", "enumerate", "test", "exploit", "verify")
FINDING_KEYS = (
    "title", "severity", "target", "phase", "description", "evidence",
    "remediation", "status", "category", "parameter",
)
FINDING_MAX_LEN = {
    "title": 200,
    "target": 300,
    "phase": 20,
    "description": 2000,
    "evidence": 4000,
    "remediation": 2000,
    "category": 100,
    "parameter": 200,
    "severity": 20,
    "status": 20,
}


@dataclass(frozen=True)
class FieldSpec:
    stage: str
    field: str
    level: str
    enforcement: str
    fallback: str = ""


def _f(stage, field, level, enforcement, fallback=""):
    return FieldSpec(stage, field, level, enforcement, fallback)


STAGE_FREEDOM: Dict[str, List[FieldSpec]] = {
    "supervisor": [
        _f("supervisor", "action", ENUM_FECHADO,
           "supervisor.parse_decision (task|done|update_findings)", "task"),
        _f("supervisor", "phase", ENUM_FECHADO,
           "orchestrator._step_llm (PHASES)", "recon"),
        _f("supervisor", "objective", TEXTO_LIVRE_INFORMATIVO,
           "orcamento de passos + historico; nunca vira comando sozinho"),
    ],
    "executor": [
        _f("executor", "tool", ENUM_FECHADO,
           "catalogo de ToolSpec + aliases (chave desconhecida = nao executa)"),
        _f("executor", "params", SCHEMA_FECHADO,
           "ToolSpec.validate/build_command; argentos virando argv (P1.3)"),
        _f("executor", "command", PARAMETRIZADO,
           "Guard (escopo + risco + aprovacao) antes de qualquer execucao"),
        _f("executor", "rationale", TEXTO_LIVRE_INFORMATIVO,
           "registrado no audit; nao entra em decisao"),
        _f("executor", "expected_evidence", TEXTO_LIVRE_INFORMATIVO,
           "registrado no audit; nao entra em decisao"),
    ],
    "verifier": [
        _f("verifier", "baseline_command", PARAMETRIZADO,
           "Guard + execucao guardada (controle)"),
        _f("verifier", "exploit_command", PARAMETRIZADO,
           "Guard + execucao guardada (exploit)"),
        _f("verifier", "rationale", TEXTO_LIVRE_INFORMATIVO,
           "auditoria; nao confirma achado"),
        _f("verifier", "expected_difference", TEXTO_LIVRE_INFORMATIVO,
           "auditoria; a confirmacao e decidida pelo contraste bruto (P2.3)"),
    ],
    "synth": [
        _f("synth", "title", TEXTO_DO_ALVO, "cap de tamanho + delimitado (P1.4)",
           "(sem titulo)"),
        _f("synth", "severity", ENUM_FECHADO,
           "coerce_severity (Critical|High|Medium|Low|Info)", "Info"),
        _f("synth", "status", ENUM_FECHADO,
           "coerce_status (candidato|confirmado|falso_positivo)", "candidato"),
        _f("synth", "phase", ENUM_FECHADO, "coerce_phase (PHASES)", "recon"),
        _f("synth", "target", TEXTO_DO_ALVO,
           "cap de tamanho + checagem de escopo (evento se fora do escopo)"),
        _f("synth", "description", TEXTO_DO_ALVO, "cap + delimitado (P1.4)"),
        _f("synth", "evidence", TEXTO_DO_ALVO,
           "cap + delimitado (P1.4) + ancoragem no bruto (P2.3)"),
        _f("synth", "remediation", TEXTO_LIVRE_INFORMATIVO, "cap de tamanho"),
        _f("synth", "category", TEXTO_LIVRE_INFORMATIVO,
           "sugere chave de dedup; nao decide severidade/status"),
        _f("synth", "parameter", TEXTO_LIVRE_INFORMATIVO,
           "sugere chave de dedup; cap de tamanho"),
    ],
    "tools": [
        _f("tools", "params.<campo>", SCHEMA_FECHADO,
           "ToolSpec schema (tipo, allowlist/enum, rejeicao com ToolValidationError)"),
    ],
}


# --------------------------------------------------------------------------- #
# Coercao com registro do desvio (nunca silencioso)
def coerce_enum(value, allowed, default: str) -> Tuple[str, str]:
    """Devolve (valor_normalizado, nota). Nota vazia quando ja estava valido."""
    text = "" if value is None else str(value)
    clean = text.strip()
    for cand in allowed:
        if clean.lower() == cand.lower():
            return cand, ""
    if clean == "":
        return default, f"campo vazio -> default {default!r}"
    return default, f"valor fora do enum ({clean[:40]!r}) -> default {default!r}"


def coerce_severity(value) -> Tuple[str, str]:
    return coerce_enum(value, SEVERITIES, "Info")


def coerce_status(value) -> Tuple[str, str]:
    return coerce_enum(value, STATUSES, "candidato")


def coerce_phase(value) -> Tuple[str, str]:
    return coerce_enum(value, PHASES_ENUM, "recon")


def tighten_finding(raw: dict) -> Tuple[dict, List[str]]:
    """Aperta UM item de achado do Synth ao contrato (P2.4).

    - chaves fora de `FINDING_KEYS` sao DESCARTADAS (schema fechado) e relatadas;
    - severidade/status/fase passam pelos enums, com nota quando coercidos;
    - textos longos sao truncados (cap) e relatados;
    - item que nao e dict e rejeitado.

    Devolve (dados_prontos_para_Finding, notas). Notas vazias = nada apertado.
    """
    notas: List[str] = []
    if not isinstance(raw, dict):
        return {}, ["item nao e objeto JSON -> descartado"]

    for extra in sorted(set(raw) - set(FINDING_KEYS)):
        notas.append(f"chave desconhecida descartada: {extra[:40]!r}")

    data: Dict[str, str] = {}
    for key in FINDING_KEYS:
        val = raw.get(key, "")
        text = "" if val is None else str(val)
        data[key] = text.strip()

    for key, fn, default in (("severity", coerce_severity, "Info"),
                             ("status", coerce_status, "candidato"),
                             ("phase", coerce_phase, "recon")):
        data[key], nota = fn(data.get(key))
        if nota:
            notas.append(f"{key}: {nota}")

    for key, limit in FINDING_MAX_LEN.items():
        if len(data.get(key, "")) > limit:
            notas.append(f"{key}: truncado de {len(data[key])} para {limit} chars")
            data[key] = data[key][:limit]

    if not data.get("title"):
        data["title"] = "(sem titulo)"
    return data, notas


def target_in_scope(target: str, scope: List[str]) -> bool:
    """Checagem de escopo tolerante (best effort) para o alvo declarado.

    O Guard continua sendo a autoridade sobre execucao; aqui o objetivo e apenas
    marcar no relatorio um achado cujo `target` o Synth declarou fora do escopo.
    """
    t = (target or "").strip().lower()
    if not t:
        return True  # sem alvo declarado: nada a marcar
    for s in scope or []:
        s = (s or "").strip().lower()
        if s and (t == s or t.startswith(s) or s in t):
            return True
    return False


# --------------------------------------------------------------------------- #
# Documentacao derivada do registro (uma fonte de verdade)
def freedom_report() -> str:
    """Gera o markdown do mapa de grau de liberdade a partir do registro."""
    lines = [
        "# Grau de liberdade do LLM por etapa do pipeline (P2.4)",
        "",
        "Documento GERADO a partir de `pentagent/safety/llm_contract.py`",
        "(`STAGE_FREEDOM`). Nao editar a mao: rode",
        "`python -m pentagent.safety.llm_contract` para regenerar.",
        "",
        "## Niveis de liberdade",
        "",
    ]
    for nome, desc in LEVELS.items():
        lines.append(f"- **`{nome}`** - {desc}")
    lines += [
        "",
        "## Campos por etapa",
        "",
        "| Etapa | Campo | Nivel | Quem aperta | Se vier fora do contrato |",
        "| --- | --- | --- | --- | --- |",
    ]
    for stage, fields in STAGE_FREEDOM.items():
        for spec in fields:
            fallback = spec.fallback or "-"
            lines.append(
                f"| `{stage}` | `{spec.field}` | `{spec.level}` | "
                f"{spec.enforcement} | {fallback} |")
    lines += [
        "",
        "## Aperto aplicado nesta fase",
        "",
        "- `synth.severity`, `synth.status` e `synth.phase` deixaram de ser texto",
        "  livre: passaram a enum fechado com default seguro e registro do desvio.",
        "- O objeto JSON do Synth passou a ter conjunto de chaves fechado: chaves",
        "  desconhecidas sao descartadas e relatadas (nao entram no estado).",
        "- Textos derivados do alvo tem cap de tamanho e seguem delimitados como",
        "  dado nao confiavel nos prompts (P1.4).",
        "",
        "## Confianca do achado (P3.1)",
        "",
        "A confianca exposta por achado **nao** entra como campo de liberdade do",
        "LLM: ela e DETERMINISTICA, derivada dos sinais ja registrados no achado",
        "(caminho independente de evidencia do P2.3 + `status`), por",
        "`pentagent.safety.confidence`. Nao ha etapa nova de LLM nem prompt novo -",
        "o mapa de liberdade acima permanece o mesmo; o que muda e como o relatorio",
        "e a auditoria EXPOEM a forca da evidencia de cada achado (faixas `alta`,",
        "`media`, `baixa`, `nao_avaliada`).",
        "",
        "## Risco residual assumido",
        "",
        "- O Synth ainda pode declarar `status=\"confirmado\"` diretamente, sem",
        "  passar pelo caminho de evidencia do Verifier (P2.3). O `status` NAO e",
        "  rebaixado (mudaria semantica de relatorio e de testes existentes): o",
        "  que a P3.1 resolve e a CONFIANCA. Um `confirmado` declarado sem o",
        "  caminho independente fica limitado por `CAP_UNVERIFIED` (< limiar de",
        "  `alta`) e o motivo explicita que e alegacao, nao prova. Captura crua",
        "  reproduzivel SEM promocao pelos dois sinais tambem nao alcanca `alta`",
        "  (limitada por `CAP_UNPROMOTED`).",
        "- A ancoragem do P2.3 e textual (tokens), nao semantica: ela detecta",
        "  evidencia sem lastro no observado, nao julga se o contraste prova a",
        "  vulnerabilidade.",
        "- O score de confianca mede a forca da EVIDENCIA no run, nao a gravidade",
        "  do achado nem a verdade absoluta da vulnerabilidade - e insumo para",
        "  priorizacao humana, nao veredito.",
        "",
    ]
    return "\n".join(lines)


def write_freedom_doc(path) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(freedom_report(), encoding="utf-8")
    return p


def _main() -> int:  # pragma: no cover - utilitario de linha de comando
    root = Path(__file__).resolve().parent.parent.parent
    out = write_freedom_doc(root / "docs" / "GRAU-DE-LIBERDADE.md")
    print(f"documento gerado: {out}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(_main())
