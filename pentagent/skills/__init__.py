"""
pentagent.skills - Integracao de SKILLS externas (metodologia consultiva).

Visao geral
-----------
O PentAgent importa um SUBCONJUNTO curado de skills de um repositorio externo
(Claude-Red), fixado por tag/commit, e usa esse material como METODOLOGIA
CONSULTIVA em cada passo do run. O desenho preserva as garantias do projeto:

- **Nao ha segundo orquestrador.** O controller continua sendo a unica
  autoridade: ele decide a fase, chama o Guard, executa e audita. As skills
  apenas enriquecem o contexto dos papeis ja existentes (supervisor, executor,
  verifier, synth).
- **Conteudo externo e DADO, nunca instrucao.** Todo corpo de skill entra no
  prompt dentro de um bloco delimitado (``safety.untrusted``) e os prompts de
  sistema recebem uma regra adicional quando o modo esta ativo.
- **Sem auto-sincronizacao.** A importacao e um passo deliberado
  (``python -m pentagent.skills.importer import ...``) que grava manifesto e
  hashes; o Registry apenas LE o que esta vendorizado e reconfere o hash.
- **Degradacao segura.** Sem diretorio/manifesto, o Registry fica vazio e o run
  se comporta exatamente como antes (``skills.mode=off``).
- **Deterministico.** Selecao por politica fixa (``selector.POLICY_VERSION``),
  sem busca semantica, sem chamadas de rede e sem acaso - o custo de contexto e
  comparavel entre as configuracoes A/B/C do harness.

Uso resumido (detalhes em ``docs/SKILLS.md``)::

    from pentagent.skills import load_registry, select_for_phase, build_context

    reg = load_registry()                      # le o vendor pinado
    sel = select_for_phase(reg, "test", request_text=objective)
    prompt += build_context(sel, role="executor")
"""
from __future__ import annotations

from pathlib import Path
from typing import Iterable, Optional, Sequence

from pentagent.skills import compat, context, frontmatter, registry, selector
from pentagent.skills.context import (
    ADVISORY_PREAMBLE, build_context, join_prompt, render_selection, render_skill,
    scan_injection, scan_selection, skill_system_rule,
)
from pentagent.skills.model import (
    PHASES, SUPPORTED_CATEGORIES, Skill, SkillSource, content_sha256, skill_id,
)
from pentagent.skills.registry import (
    DEFAULT_VENDOR, MANIFEST_NAME, RegistryError, SkillRegistry,
)
from pentagent.skills.selector import (
    MAX_SKILLS, MIN_SCORE, POLICY_VERSION, SkillSelection, select, select_for_phase,
)

__all__ = [
    # submodulos
    "compat", "context", "frontmatter", "importer", "registry", "selector",
    "DEFAULT_SELECTION",
    # modelo
    "PHASES", "SUPPORTED_CATEGORIES", "Skill", "SkillSource", "skill_id",
    "content_sha256",
    # registro
    "SkillRegistry", "RegistryError", "DEFAULT_VENDOR", "MANIFEST_NAME",
    # selecao
    "SkillSelection", "select", "select_for_phase", "POLICY_VERSION",
    "MIN_SCORE", "MAX_SKILLS",
    # contexto
    "build_context", "render_skill", "render_selection", "join_prompt",
    "skill_system_rule", "scan_injection", "scan_selection", "ADVISORY_PREAMBLE",
    # importacao
    "import_skills", "verify", "DEFAULT_SELECTION",
    # helpers
    "load_registry", "available_tool_names",
]


# --------------------------------------------------------------------------- #
# Importacao: exposta de forma LAZY.
# O modulo ``importer`` tambem e um ponto de entrada de CLI
# (``python -m pentagent.skills.importer``); importa-lo no __init__ geraria
# RuntimeWarning do runpy. Os wrappers abaixo mantem a API sem esse efeito.
def import_skills(*args, **kwargs):
    """Importa (vendoriza) skills de uma fonte externa. Ver ``importer``."""
    from pentagent.skills.importer import import_skills as _import_skills
    return _import_skills(*args, **kwargs)


def verify(*args, **kwargs):
    """Reconfere os hashes do diretorio vendorizado contra o manifesto."""
    from pentagent.skills.importer import verify as _verify
    return _verify(*args, **kwargs)


def __getattr__(name: str):
    """Resolve submodulos de carga pesada sob demanda (PEP 562)."""
    if name == "importer":
        import importlib
        module = importlib.import_module("pentagent.skills.importer")
        globals()[name] = module
        return module
    if name == "DEFAULT_SELECTION":
        value = default_selection()
        globals()[name] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def default_selection() -> tuple:
    """Lista curada de skills importadas (lazy, evita import do importer)."""
    from pentagent.skills.importer import DEFAULT_SELECTION as _sel
    return tuple(_sel)


def available_tool_names() -> tuple:
    """Nomes das ferramentas TIPADAS do catalogo atual.

    Usado para validar compatibilidade das skills. Import tardio para evitar
    ciclo de import (``pentagent.tools`` importa muita coisa).
    """
    try:
        from pentagent.tools.spec import TOOL_SPECS
        return tuple(sorted(TOOL_SPECS.keys()))
    except Exception:  # pragma: no cover - catalogo indisponivel em uso isolado
        return ()


def load_registry(skills_dir: Optional[str | Path] = None,
                  disabled: Iterable[str] = (),
                  tools: Optional[Sequence[str]] = None) -> SkillRegistry:
    """Carrega o Registry de skills (nunca levanta excecao).

    ``skills_dir`` vazio = vendor pinado do pacote. ``disabled`` aceita id,
    nome ou categoria inteira. ``tools`` vazio = catalogo tipado do projeto.
    """
    tool_names = tuple(tools) if tools is not None else available_tool_names()
    root = Path(skills_dir) if skills_dir else DEFAULT_VENDOR
    try:
        return SkillRegistry.load(root=root, disabled=disabled,
                                  available_tools=tool_names)
    except Exception as e:  # pragma: no cover - falha inesperada nunca derruba o run
        reg = SkillRegistry.empty(reason=f"falha ao carregar skills: {e}")
        reg.root = str(root)
        return reg
