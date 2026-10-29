"""
pentagent.reporting.dedup - Deduplicacao DETERMINISTICA de achados quase-
duplicados no relatorio final (Fase 21).

Problema: ``pentagent.memory.RunState.merge_findings`` ja deduplica por
chave ESTRUTURADA EXATA (categoria+alvo+parametro, ou titulo normalizado+
alvo quando sem categoria) no momento em que o Sintetizador submete
achados. Mas o Sintetizador pode descrever o MESMO evento real duas vezes
com texto ligeiramente diferente (titulo reformulado, parametro vazio numa
vez e preenchido na outra) - nesse caso a chave exata nao bate e os dois
achados "quase-duplicados" sobrevivem ate o relatorio final, inflando a
contagem de achados.

Esta funcao roda como uma SEGUNDA passada, so na hora de montar o
relatorio (nao reescreve o ``RunState``, nao afeta o Findings DB de
engajamento, nao muda SARIF/DefectDojo/Faraday): agrupa achados do MESMO
alvo e calcula similaridade de texto (titulo+descricao+evidencia) via
``difflib.SequenceMatcher`` - puro Python stdlib, deterministico, sem LLM.
Achados cuja similaridade >= limiar sao dobrados sob o PRIMEIRO que
apareceu na lista (ordem de insercao preservada), e o relatorio final
mostra uma nota indicando quais IDs foram agrupados.
"""
from __future__ import annotations

import difflib
import re
from dataclasses import dataclass, field
from typing import Dict, List

from pentagent.memory import Finding

# Limiar de similaridade (0..1) acima do qual dois achados do MESMO alvo (e
# mesma categoria estruturada, quando ambos a informam) sao considerados o
# mesmo evento real descrito duas vezes. Calibrado para nao fundir achados
# genuinamente distintos no mesmo alvo (ex.: SQLi em /login x XSS em /search
# tem textos bem diferentes; o limiar so casa parafraseamento do MESMO bug).
SIMILARITY_THRESHOLD = 0.72


def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", (s or "").strip().lower())


def _finding_text(f: Finding) -> str:
    return _norm(f"{f.title} {f.description} {f.evidence}")


def _same_event(a: Finding, b: Finding) -> bool:
    if (a.target or "") != (b.target or ""):
        return False
    # categoria estruturada, quando presente nos DOIS, precisa casar - evita
    # fundir achados de categorias diferentes so por coincidencia de texto.
    if a.category and b.category and _norm(a.category) != _norm(b.category):
        return False
    ratio = difflib.SequenceMatcher(
        None, _finding_text(a), _finding_text(b)
    ).ratio()
    return ratio >= SIMILARITY_THRESHOLD


@dataclass
class DedupResult:
    kept: List[Finding] = field(default_factory=list)
    # id do achado MANTIDO -> lista de ids dobrados sob ele
    folded: Dict[str, List[str]] = field(default_factory=dict)

    @property
    def folded_count(self) -> int:
        return sum(len(v) for v in self.folded.values())


def dedupe_for_report(findings: List[Finding]) -> DedupResult:
    """Agrupa achados quase-duplicados (mesmo alvo, texto muito similar).

    Deterministico e NAO destrutivo: nunca descarta dados do ``RunState``,
    so decide quais achados aparecem como PRINCIPAIS no relatorio e quais
    aparecem dobrados sob o principal. O chamador (``generate_report``) usa
    ``kept`` para montar o relatorio e ``folded`` para a nota de
    deduplicacao.
    """
    kept: List[Finding] = []
    folded: Dict[str, List[str]] = {}
    for f in findings:
        match = None
        for k in kept:
            if _same_event(k, f):
                match = k
                break
        if match is None:
            kept.append(f)
        else:
            folded.setdefault(match.id, []).append(f.id)
    return DedupResult(kept=kept, folded=folded)
