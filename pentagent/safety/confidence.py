"""
pentagent.safety.confidence - Score de confianca DETERMINISTICO por achado
(Fase 14 / P3.1).

Problema tratado: o status do achado era binario (`candidato` | `confirmado` |
`falso_positivo`). Dois achados "confirmados" no relatorio podiam ter forcas
completamente diferentes - um com captura crua reproduzivel (request/response
observado e ancorado, caminho P2.3) e outro com o Synth simplesmente escrevendo
`status="confirmado"` no JSON, sem passar por nenhuma evidencia. Tratar os dois
como "confirmado" achata a confianca real e, pior, permite que a alegacao do
modelo (dado nao confiavel, P1.4) se apresente com a mesma forca de uma prova.

Este modulo calcula um score **deterministico** (nao e estimativa do LLM) a
partir dos SINAIS ja produzidos no run:

  * existe captura crua reproduzivel do lado exploit? (`evidence_verified`,
    caminho P2.3 - bytes em disco + SHA-256);
  * qual a forca da ancoragem textual da evidencia alegada no observado?
    (`evidence_support_ratio`);
  * qual a materialidade do contraste bruto controle x exploit?
    (`evidence_diff_added` / `evidence_diff_removed`);
  * o achado foi promovido pelos DOIS sinais independentes? (`status`);
  * ou o `status` veio DECLARADO pelo Synth, sem o caminho independente?

Faixas (bands):

  alta          captura crua reproduzivel + promocao pelos dois sinais
  media         caminho independente rodou mas nao promoveu, OU heuristica do
                Synth com evidencia textual sem confirmacao direta
  baixa         evidencia fraca / achado descartado
  nao_avaliada  nada observado para avaliar (nao vira "alta" nem "confirmado")

Regra de guardrail (resolve o risco residual documentado na P2.4): um achado
que o Synth declarou `confirmado` SEM passar pelo caminho independente de
evidencia (P2.3) NUNCA alcanca a faixa `alta` - o score fica limitado por
`CAP_UNVERIFIED` e a origem "declarado pelo Synth" vai explicita no motivo. A
reclassificacao silenciosa do `status` foi evitada de proposito (mudaria
semantica de relatorio/testes); o que muda e a CONFIANCA exposta, que agora
distingue prova de alegacao.

Limitacao assumida: o score mede a forca da EVIDENCIA disponivel no run, nao a
gravidade do achado nem a verdade absoluta da vulnerabilidade. Ele e um insumo
para priorizacao humana - a autoridade final continua sendo o operador.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Tuple

# --------------------------------------------------------------------------- #
# Faixas
BAND_ALTA = "alta"
BAND_MEDIA = "media"
BAND_BAIXA = "baixa"
BAND_NAO_AVALIADA = "nao_avaliada"
BANDS = (BAND_ALTA, BAND_MEDIA, BAND_BAIXA, BAND_NAO_AVALIADA)

BAND_DESC = {
    BAND_ALTA: "captura crua reproduzivel e promocao pelos dois sinais (P2.3)",
    BAND_MEDIA: "caminho independente sem promocao, ou heuristica do Synth "
                "com evidencia textual",
    BAND_BAIXA: "evidencia fraca ou achado descartado",
    BAND_NAO_AVALIADA: "sem evidencia e sem verificacao - nada a avaliar",
}

# Limiares (inclusivos no piso da faixa)
THRESHOLD_ALTA = 0.75
THRESHOLD_MEDIA = 0.35

# Pesos da trilha "verificada" (o caminho independente P2.3 rodou). Somam 1.0.
W_CAPTURE = 0.50     # captura crua reproduzivel existe
W_ANCHOR = 0.20      # ancoragem textual da evidencia alegada (P2.3)
W_CONTRAST = 0.20    # materialidade do contraste bruto controle x exploit
W_CONFIRMED = 0.10   # promocao efetiva pelos dois sinais independentes

# Teto do que o Synth pode alegar SEM passar pelo caminho independente: fica em
# `media`, nunca `alta`. (risco residual P2.4 resolvido na exposicao da confianca)
CAP_UNVERIFIED = 0.45

# Teto da captura crua reproduzivel que NAO foi promovida pelos dois sinais
# independentes (P2.3): a evidencia bruta e forte, mas sem a promocao efetiva a
# faixa fica em `media` - a faixa `alta` exige captura E promocao. Abaixo de
# THRESHOLD_ALTA (0.75).
CAP_UNPROMOTED = 0.70

# Contraste bruto satura o sinal a partir deste numero de linhas (+/-).
CONTRAST_LINES_SATURATION = 20


def band_of(score: float) -> str:
    """Mapeia um score 0..1 para a faixa correspondente."""
    s = float(score or 0.0)
    if s <= 0.0:
        return BAND_NAO_AVALIADA
    if s >= THRESHOLD_ALTA:
        return BAND_ALTA
    if s >= THRESHOLD_MEDIA:
        return BAND_MEDIA
    return BAND_BAIXA


def _materiality(added, removed) -> float:
    """Materialidade do contraste bruto (0..1), saturada em N linhas."""
    n = max(0, int(added or 0)) + max(0, int(removed or 0))
    return min(1.0, n / float(CONTRAST_LINES_SATURATION))


@dataclass
class Confidence:
    score: float = 0.0
    band: str = BAND_NAO_AVALIADA
    reason: str = ""
    signals: Dict[str, object] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "score": round(float(self.score), 3),
            "band": self.band,
            "reason": self.reason,
            "signals": dict(self.signals),
        }

    def label(self) -> str:
        """Rotulo curto para relatorio/console."""
        return f"{self.band} ({self.score:.2f})"


def score_finding(finding) -> Confidence:
    """Calcula o score de confianca de UM achado de forma deterministica.

    Nao chama LLM. Usa apenas os sinais ja registrados no proprio achado,
    seguindo a mesma filosofia fail-closed do caminho de evidencia (P2.3): nada
    aqui PROMOVE um achado - a falta de evidencia apenas limita a confianca.
    """
    status = str(getattr(finding, "status", "candidato") or "candidato")
    evidence = str(getattr(finding, "evidence", "") or "").strip()
    verified = bool(getattr(finding, "evidence_verified", False)) or bool(
        str(getattr(finding, "evidence_raw_path", "") or "").strip())
    support_ratio = float(getattr(finding, "evidence_support_ratio", 0.0) or 0.0)
    support_ratio = max(0.0, min(1.0, support_ratio))
    added = int(getattr(finding, "evidence_diff_added", 0) or 0)
    removed = int(getattr(finding, "evidence_diff_removed", 0) or 0)
    contrast = _materiality(added, removed)

    signals = {
        "status": status,
        "verified": verified,
        "support_ratio": round(support_ratio, 3),
        "contrast": round(contrast, 3),
        "diff_added": added,
        "diff_removed": removed,
        "has_evidence_text": bool(evidence),
    }

    # Achado explicitamente descartado: nao ha "confianca" a expressar.
    if status == "falso_positivo":
        return Confidence(0.0, BAND_BAIXA,
                          "achado marcado como falso_positivo (descartado)",
                          signals)

    if verified:
        score = W_CAPTURE + W_ANCHOR * support_ratio + W_CONTRAST * contrast
        if status == "confirmado":
            score += W_CONFIRMED
        else:
            # Guardrail P3.1: captura crua reproduzivel SEM promocao pelos dois
            # sinais NAO alcanca a faixa `alta` (a faixa exige captura E promocao).
            score = min(score, CAP_UNPROMOTED)
        score = round(min(1.0, max(0.0, score)), 3)
        band = band_of(score)
        parts = ["captura crua reproduzivel (P2.3)"]
        if status == "confirmado":
            parts.append("promovido pelos dois sinais independentes")
        else:
            parts.append("contraste registrado, mas NAO promovido a confirmado")
        parts.append(f"ancoragem={support_ratio:.2f}")
        parts.append(f"contraste={contrast:.2f}")
        return Confidence(score, band, "; ".join(parts), signals)

    # Sem caminho independente: o que existe e apenas alegacao/heuristica.
    if status == "confirmado":
        score = CAP_UNVERIFIED - (0.05 if not evidence else 0.0)
        return Confidence(
            round(score, 3), band_of(score),
            "confirmado DECLARADO pelo Synth SEM passar pelo caminho independente "
            "de evidencia (P2.3) - e alegacao, nao prova",
            signals)

    if evidence:
        score = THRESHOLD_MEDIA
        return Confidence(
            round(score, 3), band_of(score),
            "heuristica do Synth com evidencia textual, sem confirmacao direta "
            "(nenhuma captura crua reproduzivel)",
            signals)

    return Confidence(
        0.0, BAND_NAO_AVALIADA,
        "sem evidencia e sem verificacao - nada a avaliar", signals)


def score_findings(findings: Iterable) -> List[Tuple[object, Confidence]]:
    """Score de uma colecao de achados, na ordem recebida."""
    return [(f, score_finding(f)) for f in findings]


def bands_summary(findings: Iterable) -> Dict[str, int]:
    """Contagem por faixa (todas as faixas presentes, mesmo com zero)."""
    counts = {b: 0 for b in BANDS}
    for f in findings:
        counts[score_finding(f).band] += 1
    return counts


def apply(findings: Iterable) -> None:
    """Recalcula e GRAVA o score nos campos de confianca dos achados.

    Escreve `confidence` (score), `confidence_band` e `confidence_reason` no
    proprio objeto, para persistirem no `state.json` e no relatorio. Idempotente.
    """
    for f in findings:
        conf = score_finding(f)
        try:
            f.confidence = conf.score
            f.confidence_band = conf.band
            f.confidence_reason = conf.reason
        except AttributeError:
            # achado imutavel/estranho: nao quebra o run por causa do rotulo
            continue


def markdown_table(findings: List) -> str:
    """Tabela Markdown de confianca por achado (para o relatorio)."""
    if not findings:
        return "_Nenhum achado para pontuar._"
    lines = [
        "| Achado | Status | Confianca | Score | Origem |",
        "|--------|--------|-----------|-------|--------|",
    ]
    for f in findings:
        conf = score_finding(f)
        fib = str(getattr(f, "id", "") or "")
        title = str(getattr(f, "title", "") or "").replace("|", "\\|")
        lines.append(
            f"| {fib} {title} | {getattr(f, 'status', '')} | {conf.band} "
            f"| {conf.score:.2f} | {conf.reason} |")
    return "\n".join(lines)
