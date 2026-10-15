"""
pentagent.skills.frontmatter - Parser MINIMO de frontmatter YAML.

As skills do Claude-Red sao arquivos ``SKILL.md`` com frontmatter:

    ---
    name: offensive-api-security
    description: "Metodologia ..."
    ---

    <corpo em Markdown>

O parsing e deliberadamente tolerante e NUNCA executa nada do conteudo: e
tratado como texto (dado nao confiavel). Usa PyYAML quando disponivel (ja e
dependencia de runtime do projeto) e cai num parser ``chave: valor`` quando o
YAML nao estiver instalado ou o bloco for simples - mantendo a suite offline
funcional sem novas dependencias.

Falhas de parsing sao EXPLICITAS (``SkillParseError``) para que o importador
sinalize o arquivo malformado em vez de silenciosamente descarta-lo.
"""
from __future__ import annotations

from typing import Dict, Tuple


class SkillParseError(ValueError):
    """Frontmatter ausente ou malformado numa skill."""


_DELIM = "---"


def _simple_parse(block: str) -> Dict[str, str]:
    """Fallback ``chave: valor`` (sem listas/aninhamento).

    Suficiente para o frontmatter do Claude-Red (name/description, as vezes
    license/tags em linha). Linhas que nao casam o padrao sao ignoradas.
    """
    out: Dict[str, str] = {}
    for raw in block.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower()
        value = value.strip().strip('"').strip("'")
        if key:
            out[key] = value
    return out


def _yaml_parse(block: str) -> Dict[str, object]:
    import yaml  # dependencia de runtime (requirements.txt)

    data = yaml.safe_load(block)
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise SkillParseError(
            f"frontmatter YAML nao e um mapa (tipo={type(data).__name__})")
    return {str(k).lower(): v for k, v in data.items()}


def split_frontmatter(text: str) -> Tuple[Dict[str, object], str]:
    """Separa ``(meta, corpo)`` de um SKILL.md.

    Levanta ``SkillParseError`` quando o bloco existe mas esta malformado
    (delimitador de abertura sem fechamento, YAML invalido). Um arquivo SEM
    frontmatter e aceito: ``meta`` volta vazio e o corpo e o texto integral -
    o importador decide se isso e erro (skill sem ``name``) ou toleravel.
    """
    raw = str(text or "")
    # tolera BOM e CRLF (o repo externo tem final de linha CRLF em alguns arquivos)
    raw = raw.lstrip("\ufeff")
    lines = raw.splitlines()
    if not lines or lines[0].strip() != _DELIM:
        # Skill SEM frontmatter: o corpo e o arquivo inteiro. Normaliza CRLF aqui
        # tambem (o caminho com frontmatter ja devolve LF via ``splitlines``) para
        # que o hash e o corpo no prompt nao dependam do fim de linha do checkout.
        return {}, "\n".join(raw.splitlines())

    end = None
    for i in range(1, len(lines)):
        if lines[i].strip() == _DELIM:
            end = i
            break
    if end is None:
        raise SkillParseError("frontmatter aberto com '---' e nunca fechado")

    block = "\n".join(lines[1:end])
    body = "\n".join(lines[end + 1:]).lstrip("\n")
    try:
        meta = _yaml_parse(block)
    except SkillParseError:
        raise
    except Exception:
        # YAML invalido (ou PyYAML ausente): tenta o parser simples antes de
        # declarar o arquivo malformado.
        meta = _simple_parse(block)
        if not meta:
            raise SkillParseError("frontmatter YAML invalido ou vazio")
    return meta, body


def as_text(meta: Dict[str, object], key: str, default: str = "") -> str:
    """Le um campo textual do frontmatter de forma tolerante."""
    value = meta.get(key, default)
    if value is None:
        return default
    if isinstance(value, (list, tuple)):
        return ", ".join(str(v) for v in value)
    return str(value).strip()


def as_list(meta: Dict[str, object], key: str) -> Tuple[str, ...]:
    """Le um campo de lista do frontmatter (aceita string separada por virgula)."""
    value = meta.get(key)
    if value is None:
        return ()
    if isinstance(value, (list, tuple)):
        return tuple(str(v).strip() for v in value if str(v).strip())
    return tuple(p.strip() for p in str(value).split(",") if p.strip())
