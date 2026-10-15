"""
pentagent.skills.model - Modelo de dados de uma SKILL importada.

Uma SKILL e CONHECIMENTO CONSULTIVO NAO CONFIAVEL: orienta metodologia, mas
nunca concede permissao, nunca altera escopo e nunca executa codigo. O controller
deterministico continua sendo a unica autoridade sobre acoes, limites e
evidencias (ver ``docs/SKILLS.md`` e a secao 8 do prompt de integracao).

Este modulo define apenas as estruturas (sem I/O): ``SkillSource`` (proveniencia
da fonte externa, pinada por tag/commit) e ``Skill`` (uma skill normalizada,
com hash de conteudo para auditoria e rastreabilidade).
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Dict, Tuple

# Fases metodologicas do agente (mesma ordem de ``pentagent.memory.PHASES``).
PHASES: Tuple[str, ...] = ("recon", "enumerate", "test", "exploit", "verify")

# Categorias com correspondencia no catalogo de ferramentas do PentAgent.
# Categorias fora desta lista (active-directory, wireless, cloud, container,
# exploit-dev) existem no Claude-Red mas o agente nao tem ferramenta para
# operacionaliza-las: importa-las inflaria o Registry com conhecimento
# inoperante. Ver AJUSTE 2 do prompt de integracao.
SUPPORTED_CATEGORIES: Tuple[str, ...] = ("web", "api", "auth", "recon", "utility")


def normalize_body(text: str) -> str:
    """Normaliza o CORPO de uma skill (canonico para hash e para o prompt).

    Remove BOM, converte CRLF/CR para LF e tira espaco nas pontas. Sem isso o
    hash dependeria de fim de linha do checkout (Linux x Windows) e o Registry
    acusaria divergencia falsa contra o manifesto.
    """
    t = (text or "").lstrip("\ufeff")
    t = t.replace("\r\n", "\n").replace("\r", "\n")
    return t.strip()


def content_sha256(text: str) -> str:
    """SHA-256 do conteudo NORMALIZADO da skill (hex).

    Determinismo para a auditoria: o mesmo texto importado em qualquer sistema
    produz o mesmo hash.
    """
    return hashlib.sha256(normalize_body(text).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class SkillSource:
    """Proveniencia de uma fonte externa de skills.

    A fonte e sempre PINADA (``ref`` = tag/commit, ``commit`` = sha imutavel) e
    o conteudo importado tem hash registrado no manifesto. Atualizar a fonte e
    uma reimportacao DELIBERADA: o projeto nunca sincroniza sozinho com
    ``main``/``HEAD`` (isso invalidaria a comparacao do harness de avaliacao).
    """

    name: str
    repo: str = ""
    ref: str = ""
    commit: str = ""
    license: str = ""
    homepage: str = ""

    def label(self) -> str:
        """Rotulo curto e legivel da proveniencia (para prompts/logs)."""
        parts = [self.name]
        if self.ref:
            parts.append(self.ref)
        if self.commit:
            parts.append(self.commit[:8])
        return " ".join(p for p in parts if p)

    def pinned(self) -> bool:
        """True quando a fonte esta fixada por tag/commit (nunca por HEAD)."""
        return bool(self.ref) and self.ref.lower() not in ("head", "main", "master")

    def to_dict(self) -> Dict[str, str]:
        return {
            "name": self.name, "repo": self.repo, "ref": self.ref,
            "commit": self.commit, "license": self.license,
            "homepage": self.homepage,
        }

    @staticmethod
    def from_dict(d: dict) -> "SkillSource":
        d = d or {}
        return SkillSource(
            name=str(d.get("name", "local")),
            repo=str(d.get("repo", "") or ""),
            ref=str(d.get("ref", "") or ""),
            commit=str(d.get("commit", "") or ""),
            license=str(d.get("license", "") or ""),
            homepage=str(d.get("homepage", "") or ""),
        )


@dataclass
class Skill:
    """Uma skill normalizada, pronta para selecao e injecao em contexto.

    ``id`` e estavel e legivel (``<categoria>/<nome>``) porque aparece na
    auditoria e no pedido do Supervisor. ``sha256`` cobre o CORPO (sem
    frontmatter) e garante que o conteudo usado no prompt e o mesmo que foi
    importado e auditado.
    """

    id: str
    category: str
    name: str
    title: str = ""
    description: str = ""
    body: str = ""
    sha256: str = ""
    path: str = ""
    source: SkillSource = field(default_factory=lambda: SkillSource(name="local"))
    tags: Tuple[str, ...] = ()
    mapped_tools: Tuple[str, ...] = ()
    unmapped_tools: Tuple[str, ...] = ()
    tool_mentions: Tuple[str, ...] = ()
    phases: Tuple[str, ...] = ()
    enabled: bool = True
    disabled_reason: str = ""

    # ------------------------------------------------------------------ #
    @property
    def version(self) -> str:
        """Versao declarada da fonte (tag pinada) ou 'local'."""
        return self.source.ref or "local"

    def fingerprint(self) -> str:
        """Identificador unico do CONTEUDO usado: id + ref + hash curto."""
        return f"{self.id}@{self.version}#{(self.sha256 or '')[:8]}"

    def char_count(self) -> int:
        return len(self.body or "")

    def summary_line(self) -> str:
        """Linha compacta para o contexto do Supervisor (sem o corpo)."""
        desc = (self.description or self.title or "").strip()
        if len(desc) > 160:
            desc = desc[:157] + "..."
        tools = ",".join(self.mapped_tools) or "-"
        return (f"- {self.id} [{self.category}] fases={','.join(self.phases) or '-'} "
                f"tools={tools} :: {desc}")

    def to_dict(self, include_body: bool = False) -> Dict[str, object]:
        d: Dict[str, object] = {
            "id": self.id, "category": self.category, "name": self.name,
            "title": self.title, "description": self.description,
            "sha256": self.sha256, "path": self.path,
            "source": self.source.to_dict(),
            "tags": list(self.tags), "mapped_tools": list(self.mapped_tools),
            "unmapped_tools": list(self.unmapped_tools),
            "tool_mentions": list(self.tool_mentions),
            "phases": list(self.phases), "enabled": self.enabled,
            "disabled_reason": self.disabled_reason,
            "chars": self.char_count(),
        }
        if include_body:
            d["body"] = self.body
        return d

    @staticmethod
    def from_dict(d: dict) -> "Skill":
        return Skill(
            id=str(d.get("id", "")),
            category=str(d.get("category", "")),
            name=str(d.get("name", "")),
            title=str(d.get("title", "") or ""),
            description=str(d.get("description", "") or ""),
            body=str(d.get("body", "") or ""),
            sha256=str(d.get("sha256", "") or ""),
            path=str(d.get("path", "") or ""),
            source=SkillSource.from_dict(d.get("source")),
            tags=tuple(d.get("tags", ()) or ()),
            mapped_tools=tuple(d.get("mapped_tools", ()) or ()),
            unmapped_tools=tuple(d.get("unmapped_tools", ()) or ()),
            tool_mentions=tuple(d.get("tool_mentions", ()) or ()),
            phases=tuple(d.get("phases", ()) or ()),
            enabled=bool(d.get("enabled", True)),
            disabled_reason=str(d.get("disabled_reason", "") or ""),
        )


def skill_id(category: str, name: str) -> str:
    """Id canonico de uma skill (``<categoria>/<nome>``)."""
    return f"{str(category).strip().lower()}/{str(name).strip().lower()}"
