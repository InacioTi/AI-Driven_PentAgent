"""
pentagent.skills.selector - Selecao DETERMINISTICA de skills por relevancia.

Objetivo (AJUSTE 4 do prompt de integracao): escolher NO MAXIMO poucas skills
por passo, de forma reproduzivel e auditavel, ANTES de medir o efeito das skills
na avaliacao. A politica abaixo (pesos, limiar, defaults por fase) esta fixada
aqui e qualquer mudanca exige atualizar a referencia do harness - assim a
comparacao A/B/C continua honesta.

Politica (fixada nesta versao):

1. Pedido explicito do Supervisor (``skills=[...]`` / ``skill_category=...``)
   tem prioridade absoluta: a skill entra (se estiver habilitada e compativel)
   e o motivo fica registrado como ``pedido explicito``.
2. Caso contrario, pontua-se a sobreposicao entre o TEXTO ATUAL do run
   (objetivo/passo) e a IDENTIDADE da skill (nome, tags, descricao) usando um
   vocabulario FECHADO derivado do proprio Registry + tabela de sinonimos
   explicita. Nada de heuristica opaca ou de busca semantica.
3. A COMPATIBILIDADE com o catalogo de ferramentas e pre-requisito de TODOS os
   caminhos (pedido explicito por id, por categoria, default de fase e
   relevancia): skill que exige ferramenta inexistente nunca e injetada no
   prompt - ela aparece apenas em ``skipped`` com o motivo. O seletor nao decide
   risco (isso e do Guard), mas tambem nao entrega ao papel uma metodologia
   inoperavel.
4. Categoria/fase do run NAO disparam selecao sozinhas: elas apenas DESEMPATAM.
   Sem casamento de termo, a skill nao entra (evita "encher contexto").
5. Defaults por fase existem apenas onde ha necessidade metodologica clara
   (recon -> osint-methodology; verify -> reporting) e sao declarados.
6. Teto duro de skills por passo (``MAX_SKILLS``) e corte por ``MIN_SCORE``.

Selecao vazia e um resultado NORMAL e barato: o agente segue o fluxo padrao.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from pentagent.skills.model import PHASES, Skill
from pentagent.skills.registry import SkillRegistry

# --------------------------------------------------------------------------- #
# POLITICA (fixada) - consumida tambem pelo harness de avaliacao.
POLICY_VERSION = 1
MIN_SCORE = 4.0          # precisa de >=1 termo do pedido casando a identidade
MAX_SKILLS = 3           # teto de skills injetadas por passo

W_EXPLICIT_ID = 100.0    # pedido explicito por id
W_EXPLICIT_CATEGORY = 20.0  # pedido explicito por categoria
W_NAME_MATCH = 4.0       # termo do pedido casa o NOME da skill
W_TEXT_MATCH = 1.5       # termo do pedido aparece na descricao/tags
W_NAME_MATCH_MAX = 3     # no maximo 3 termos contados no nome
BONUS_CATEGORY_PHASE = 2.0   # desempate: categoria recomendada para a fase
BONUS_PHASE_DECLARED = 1.0   # desempate: skill declara a fase

# Categorias recomendadas por fase (usado SOMENTE como desempate).
PHASE_CATEGORIES: Dict[str, Tuple[str, ...]] = {
    "recon": ("recon", "web", "api"),
    "enumerate": ("web", "api", "recon"),
    "test": ("web", "api", "auth"),
    "exploit": ("web", "api", "auth"),
    "verify": ("utility", "web", "api"),
}

# Fase -> termos que costumam indicar o tipo de problema a tratar.
PHASE_KEYWORDS: Dict[str, Tuple[str, ...]] = {
    "recon": ("recon", "osint", "subdomain", "asset", "fingerprint", "port",
              "surface", "scope"),
    "enumerate": ("enumerate", "endpoint", "parameter", "route", "dir",
                  "schema", "map", "list"),
    "test": ("test", "injection", "sqli", "xss", "ssrf", "idor", "auth",
             "token", "jwt", "oauth", "upload", "graphql", "api", "cors",
             "csrf", "bola", "bfla"),
    "exploit": ("exploit", "bypass", "rce", "escalation", "abuse", "chain"),
    "verify": ("verify", "confirm", "proof", "evidence", "reproduce",
               "report", "reporting"),
}

# Defaults declarados por fase (id canonico -> motivo auditavel).
PHASE_DEFAULTS: Dict[str, Tuple[str, ...]] = {
    "recon": ("recon/offensive-osint-methodology",),
    "verify": ("utility/offensive-reporting",),
}

# Sinonimos do TEXTO do run -> token de identidade da skill. Vocabulario
# explicito e revisado: nenhum token novo entra aqui sem curadoria.
REQUEST_ALIASES: Dict[str, str] = {
    "sql": "sqli", "sql-injection": "sqli", "sqlinjection": "sqli",
    "sqli": "sqli", "sqlmap": "sqli",
    "xss": "xss", "cross-site-scripting": "xss", "scripting": "xss",
    "idor": "idor", "bola": "idor", "bfla": "idor",
    "ssrf": "ssrf", "server-side-request-forgery": "ssrf",
    "upload": "file-upload", "uploads": "file-upload",
    "fileupload": "file-upload", "file-upload": "file-upload",
    "graphql": "graphql", "gql": "graphql",
    "jwt": "jwt", "jsonwebtoken": "jwt", "bearer": "jwt",
    "oauth": "oauth", "oidc": "oauth", "sso": "oauth", "authorization": "oauth",
    "osint": "osint", "subdomain": "osint", "reconnaissance": "osint",
    "methodology": "methodology",
    "api": "api", "rest": "api", "swagger": "api", "openapi": "api",
    "graphql-api": "graphql",
    "abuse": "abuse", "business-logic": "abuse", "logic": "abuse",
    "report": "reporting", "reporting": "reporting", "relatorio": "reporting",
    "evidence": "reporting",
    "triage": "fast-checking", "checklist": "fast-checking",
    "fast": "fast-checking", "quick": "fast-checking",
}

_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_\-]{1,}")
_STOPWORDS = frozenset({
    "the", "and", "for", "with", "from", "this", "that", "into", "then",
    "http", "https", "www", "com", "use", "using", "run", "test", "tests",
    "target", "alvo", "para", "como", "dos", "das", "com", "uma", "que",
    "get", "post", "all", "any", "new", "also", "step", "passo", "phase",
    "fase", "skill", "skills", "agent", "agente",
})


@dataclass
class SkillSelection:
    """Resultado auditavel de uma selecao."""

    skills: List[Skill] = field(default_factory=list)
    scores: Dict[str, float] = field(default_factory=dict)
    reasons: Dict[str, str] = field(default_factory=dict)
    skipped: Dict[str, str] = field(default_factory=dict)
    phase: str = ""
    policy: int = POLICY_VERSION
    # Teto/limiar EFETIVAMENTE aplicados nesta selecao (o teto pode vir de
    # --max-skills, nao so da constante default). Sem isso o evento de auditoria
    # informava a politica default e nao o corte real do passo.
    max_skills: int = MAX_SKILLS
    min_score: float = MIN_SCORE

    def ids(self) -> List[str]:
        return [s.id for s in self.skills]

    def fingerprints(self) -> List[str]:
        return [s.fingerprint() for s in self.skills]

    @property
    def count(self) -> int:
        return len(self.skills)

    def chars(self) -> int:
        return sum(s.char_count() for s in self.skills)

    def as_event(self) -> dict:
        """Registro de auditoria da decisao de selecao."""
        return {
            "phase": self.phase,
            "policy": self.policy,
            "min_score": self.min_score,
            "max_skills": self.max_skills,
            "selected": self.fingerprints(),
            "scores": {k: round(v, 2) for k, v in sorted(self.scores.items())},
            "reasons": dict(sorted(self.reasons.items())),
            "skipped": dict(sorted(self.skipped.items())),
            "chars": self.chars(),
        }

    def describe(self) -> str:
        """Linha legivel para log/relatorio."""
        if not self.skills:
            return f"skills: nenhuma (fase={self.phase or '-'})"
        parts = [f"{s.id}({self.scores.get(s.id, 0):.0f};{self.reasons.get(s.id, '')})"
                 for s in self.skills]
        return f"skills: {', '.join(parts)}"


# --------------------------------------------------------------------------- #
def tokenize(text: str, limit: int = 20_000) -> List[str]:
    """Tokens normalizados (minusculo, sem stopwords/curtos). Deterministico."""
    found = _TOKEN_RE.findall((text or "")[:limit].lower())
    return [t for t in found if t not in _STOPWORDS]


def vocabulary(registry: SkillRegistry) -> frozenset:
    """Vocabulario FECHADO de matching: tokens das identidades + sinonimos.

    Inclui tambem os ``PHASE_KEYWORDS``: isso permite que o TEXTO do run case a
    descricao de uma skill em termos como ``csrf`` ou ``cors``. Como o
    casamento por descricao vale pouco (``W_TEXT_MATCH``), esse vocabulario
    extra nunca dispara selecao sozinho - apenas ordena candidatos.
    """
    vocab = set()
    for skill in registry.skills:
        vocab.update(skill.name.split("-"))
        vocab.update(skill.category.split("-"))
        vocab.update(t for tag in skill.tags for t in str(tag).lower().split())
    vocab.update(REQUEST_ALIASES.values())
    for words in PHASE_KEYWORDS.values():
        vocab.update(words)
    return frozenset(t for t in vocab if len(t) > 2)


def request_targets(text: str, vocab: Iterable[str]) -> set:
    """Tokens do pedido que interessam ao matching (vocabulario fechado)."""
    vocab_set = set(vocab)
    out = set()
    for token in tokenize(text):
        if token in REQUEST_ALIASES:
            out.add(REQUEST_ALIASES[token])
        elif token in vocab_set:
            out.add(token)
    return out


def score_skill(skill: Skill, targets: set, phase: str) -> Tuple[float, float, List[str]]:
    """Pontua UMA skill: ``(score, bonus, motivos)``.

    ``score`` decide a entrada (limiar). ``bonus`` so ordena entre iguais.
    """
    score = 0.0
    bonus = 0.0
    why: List[str] = []

    name_tokens = {t for t in skill.name.split("-") if t}
    text = f"{skill.description} {' '.join(str(t) for t in skill.tags)}".lower()

    name_hits = [t for t in sorted(targets) if t in name_tokens]
    capped = name_hits[:W_NAME_MATCH_MAX]
    if capped:
        score += W_NAME_MATCH * len(capped)
        why.append("nome:" + ",".join(capped))

    text_hits = [t for t in sorted(targets) if t not in name_tokens and t in text]
    if text_hits:
        score += W_TEXT_MATCH * len(text_hits)
        why.append("desc:" + ",".join(text_hits))

    if phase and skill.category in PHASE_CATEGORIES.get(phase, ()):
        bonus += BONUS_CATEGORY_PHASE
        why.append(f"fase:{phase}")
    if phase and phase in skill.phases:
        bonus += BONUS_PHASE_DECLARED
        why.append("fase-declarada")

    return score, bonus, why


def select(registry: SkillRegistry, phase: str = "", request_text: str = "",
           skills: Optional[Sequence[str]] = None,
           categories: Optional[Sequence[str]] = None,
           max_skills: int = MAX_SKILLS,
           min_score: float = MIN_SCORE) -> SkillSelection:
    """Seleciona skills para um passo. Puro/deterministico (sem I/O).

    ``skills``/``categories`` sao pedidos EXPLICITOS do Supervisor (auditados).
    """
    phase = str(phase or "").strip().lower()
    if phase and phase not in PHASES:
        phase = ""
    selection = SkillSelection(phase=phase)
    selection.max_skills = int(max_skills)
    selection.min_score = float(min_score)

    candidates = {s.id: s for s in registry.enabled()}
    if not candidates:
        return selection

    vocab = vocabulary(registry)
    explicit_ids = [str(x).strip().lower().replace("\\", "/") for x in (skills or [])]
    explicit_cats = [str(x).strip().lower() for x in (categories or [])]
    targets = request_targets(request_text, vocab)

    def compat_ok(sid: str) -> bool:
        """Compatibilidade e pre-requisito em TODOS os caminhos de selecao.

        Sem isso o guard valia so para o pedido explicito por id: a skill que
        dependia de uma ferramenta ausente voltava a entrar pelo caminho de
        relevancia (ou por categoria) e era injetada no prompt do papel.
        """
        report = registry.compat.get(sid)
        return report is None or report.compatible

    # 1) Pedido explicito (prioridade absoluta, sujeito a habilitada+compativel).
    for sid in explicit_ids:
        skill = candidates.get(sid) or registry.get(sid)
        if skill is None or not skill.enabled:
            selection.skipped[sid] = "pedido explicito ignorado: skill inexistente ou desabilitada"
            continue
        if not compat_ok(skill.id):
            selection.skipped[skill.id] = ("pedido explicito ignorado: sem ferramenta "
                                           "correspondente no catalogo")
            continue
        selection.skills.append(skill)
        selection.scores[skill.id] = W_EXPLICIT_ID
        selection.reasons[skill.id] = f"pedido explicito do supervisor (fase={phase or '-'})"

    ordered_cats = [c for c in explicit_cats if c]
    for skill in sorted(candidates.values(), key=lambda s: s.id):
        if skill.id in selection.scores:
            continue
        if skill.category in ordered_cats:
            if not compat_ok(skill.id):
                selection.skipped[skill.id] = ("categoria pedida, porem incompativel "
                                               "com o catalogo (sem ferramenta)")
                continue
            selection.skills.append(skill)
            selection.scores[skill.id] = W_EXPLICIT_CATEGORY
            selection.reasons[skill.id] = (f"categoria '{skill.category}' pedida "
                                           f"explicitamente")

    # 2) Defaults declarados da fase (registrados como tal).
    for sid in PHASE_DEFAULTS.get(phase, ()):
        skill = candidates.get(sid)
        if skill is None or skill.id in selection.scores:
            continue
        report = registry.compat.get(skill.id)
        if report is not None and not report.compatible:
            continue
        selection.skills.append(skill)
        selection.scores[skill.id] = min_score
        selection.reasons[skill.id] = f"default declarado da fase '{phase}'"

    # 3) Relevancia por termo (limiar + desempate por afinidade de fase).
    if len(selection.skills) < max_skills:
        scored = []
        for skill in candidates.values():
            if skill.id in selection.scores or not compat_ok(skill.id):
                continue
            score, bonus, why = score_skill(skill, targets, phase)
            if score >= min_score:
                scored.append((score, bonus, skill, why))
        scored.sort(key=lambda item: (-item[0], -item[1], item[2].id))
        for score, bonus, skill, why in scored:
            if len(selection.skills) >= max_skills:
                selection.skipped[skill.id] = "corte por teto de skills por passo"
                continue
            selection.skills.append(skill)
            selection.scores[skill.id] = score + bonus
            selection.reasons[skill.id] = "relevancia: " + ", ".join(why)

    # 4) Teto duro + registro do que ficou de fora.
    selection.skills = selection.skills[:max(0, int(max_skills))]
    kept = {s.id for s in selection.skills}
    for skill in registry.skills:
        if skill.id in kept:
            continue
        if not skill.enabled:
            selection.skipped[skill.id] = skill.disabled_reason or "desabilitada"
            continue
        if not compat_ok(skill.id):
            selection.skipped[skill.id] = ("incompativel com o catalogo de "
                                           "ferramentas (sem ferramenta)")
        selection.scores.pop(skill.id, None)
        selection.reasons.pop(skill.id, None)
    return selection


def select_for_phase(registry: SkillRegistry, phase: str, request_text: str = "",
                     max_skills: int = MAX_SKILLS) -> SkillSelection:
    """Atalho sem pedido explicito (usado pelos papeis internos)."""
    return select(registry, phase=phase, request_text=request_text,
                  max_skills=max_skills)
