"""
pentagent.skills.importer - Importacao VENDORIZADA de skills externas.

O PentAgent nao "descobre" skills em tempo de execucao nem sincroniza com
``main``/``HEAD`` de terceiros. A importacao e um passo DELIBERADO, feito por
uma pessoa, com versao FIXADA:

    python -m pentagent.skills.importer import --src /caminho/Claude-Red \\
        --ref v0.3.0 --commit 24d7968... --dest pentagent/skills/vendor/...

O que o importador faz:

1. le ``Skills/<categoria>/<nome>/SKILL.md`` do checkout informado;
2. extrai metadados (nome, titulo, descricao, tags) de forma TOLERANTE - parte
   das skills externas tem frontmatter YAML, outra parte usa uma secao
   ``## Metadata``/``## Description``;
3. normaliza fim de linha (CRLF -> LF) para que o hash seja estavel entre
   checkouts e sistemas operacionais;
4. copia o arquivo para o diretorio vendorizado e grava ``manifest.json`` com
   proveniencia (repo/tag/commit/licenca) + ``sha256`` do corpo de cada skill;
5. escreve ``NOTICE.md`` com a atribuicao da fonte.

O importador NUNCA executara nada do conteudo importado: e copia de texto.

Comandos:

    import   - importa as skills (default: a lista curada do PentAgent)
    verify   - reconfere os hashes do diretorio vendorizado contra o manifesto
    list     - lista as skills disponiveis no checkout de origem
"""
from __future__ import annotations

import argparse
import datetime
import json
import subprocess
import sys
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from pentagent.skills.frontmatter import (
    SkillParseError, as_list, as_text, split_frontmatter,
)
from pentagent.skills.model import content_sha256, skill_id

IMPORTER_VERSION = 1
VENDOR_ROOT = Path(__file__).resolve().parent / "vendor"
SKILLS_SUBDIR = "Skills"     # estrutura do Claude-Red
SKILL_FILE = "SKILL.md"

# Lista CURADA (curadoria humana): apenas categorias para as quais o PentAgent
# tem ferramenta correspondente no catalogo. Ver `skills/compat.py`.
DEFAULT_SELECTION: Tuple[Tuple[str, str], ...] = (
    ("web", "offensive-sqli"),
    ("web", "offensive-xss"),
    ("web", "offensive-idor"),
    ("web", "offensive-ssrf"),
    ("web", "offensive-file-upload"),
    ("web", "offensive-graphql"),
    ("api", "offensive-api-security"),
    ("api", "offensive-api-abuse"),
    ("auth", "offensive-jwt"),
    ("auth", "offensive-oauth"),
    ("recon", "offensive-osint"),
    ("recon", "offensive-osint-methodology"),
    ("utility", "offensive-reporting"),
    ("utility", "offensive-fast-checking"),
)

# Limite de tags extraidas da secao "Trigger Phrases".
MAX_TAGS = 12


class ImportError_(RuntimeError):
    """Falha de importacao (origem ausente/invalida)."""


# --------------------------------------------------------------------------- #
# Extracao de metadados
MAX_TITLE = 90


def _clean_h1(raw: str) -> str:
    """Limpa um H1 usado como titulo (remove o prefixo 'SKILL:')."""
    t = (raw or "").strip()
    if t.lower().startswith("skill:"):
        t = t.split(":", 1)[1].strip()
    return t


def _leading_title(body: str) -> str:
    """H1 do TOPO do corpo, ou '' se o corpo nao comecar com um H1.

    Deliberadamente NAO procura o primeiro H1 em qualquer lugar do documento:
    parte das skills externas nao tem H1 de topo e sim H2s (ex.: ``## Overview``)
    e, mais abaixo, H1s de SECAO (ex.: ``# Android - check SharedPreferences``
    dentro da skill de JWT). Usar um desses como titulo da skill produz um
    rotulo enganoso no menu/auditoria.
    """
    for line in (body or "").splitlines():
        s = line.strip()
        if not s:
            continue
        if s.startswith("# "):
            return _clean_h1(s[2:])
        return ""
    return ""


def _title_from_description(description: str) -> str:
    """Primeira frase da descricao, truncada em fronteira de palavra."""
    first = (description or "").strip().split(". ", 1)[0].strip().rstrip(".")
    if len(first) > MAX_TITLE:
        first = first[:MAX_TITLE].rsplit(" ", 1)[0] + "..."
    return first


def _title_from_name(name: str) -> str:
    """Ultimo recurso: nome da pasta humanizado ('offensive-jwt' -> 'Offensive Jwt')."""
    return " ".join(
        w.capitalize() for w in str(name or "").replace("_", "-").split("-") if w)


def _title_from_body(body: str, name: str, description: str = "") -> str:
    """Titulo da skill: H1 de topo -> 1a frase da descricao -> nome humanizado."""
    return (_leading_title(body)
            or _title_from_description(description)
            or _title_from_name(name))


def _section(text: str, heading: str, max_chars: int = 600) -> str:
    """Extrai o texto de uma secao Markdown ``## <heading>``."""
    lines = (text or "").splitlines()
    target = f"## {heading}".lower()
    out: List[str] = []
    collecting = False
    for line in lines:
        s = line.strip()
        if s.lower().startswith("## "):
            if collecting:
                break
            collecting = s.lower().startswith(target)
            continue
        if collecting:
            out.append(line)
    return "\n".join(out).strip()[:max_chars]


def _trigger_tags(text: str) -> Tuple[str, ...]:
    """Tags a partir da secao 'Trigger Phrases' (termos entre crases)."""
    block = _section(text, "Trigger Phrases", max_chars=2000)
    if not block:
        return ()
    if "`" in block:
        terms: List[str] = []
        for chunk in block.split("`")[1::2]:
            terms.extend(p.strip() for p in chunk.split(",") if p.strip())
    else:
        terms = [t.strip(" -`*") for t in block.replace("\n", ",").split(",")]
    seen, out = set(), []
    for t in terms:
        key = t.lower()
        if t and key not in seen:
            seen.add(key)
            out.append(t)
    return tuple(out[:MAX_TAGS])


def parse_skill_file(path: Path) -> dict:
    """Le um SKILL.md e devolve metadados + corpo normalizados.

    Levanta ``SkillParseError`` quando o arquivo nao tem como ser interpretado
    (sem nome, sem conteudo).
    """
    raw = Path(path).read_text(encoding="utf-8", errors="replace")
    raw = raw.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    try:
        meta, body = split_frontmatter(raw)
    except SkillParseError as e:
        raise SkillParseError(f"{path}: {e}") from e

    folder = Path(path).parent.name
    category = Path(path).parent.parent.name
    name = (as_text(meta, "name") or folder).split("/")[-1].strip()
    body = body.strip()
    if not body:
        raise SkillParseError(f"{path}: corpo vazio apos o frontmatter")

    description = as_text(meta, "description") or _section(raw, "Description", 800)
    if not description:
        # ultimo recurso: primeiro paragrafo textual do corpo
        for line in body.splitlines():
            s = line.strip()
            if s and not s.startswith("#") and not s.startswith("-"):
                description = s[:400]
                break

    tags = as_list(meta, "tags") + _trigger_tags(raw)
    seen, uniq = set(), []
    for t in tags:
        key = str(t).lower().strip()
        if key and key not in seen:
            seen.add(key)
            uniq.append(str(t))
    tags = tuple(uniq[:MAX_TAGS])

    title = as_text(meta, "title") or _title_from_body(body, name, description)
    return {
        "id": skill_id(category, name),
        "category": category.lower(),
        "name": name.lower(),
        "title": title,
        "description": description,
        "tags": list(tags),
        "body": body,
        "sha256": content_sha256(body),
        "chars": len(body),
        "source_path": str(Path(path).as_posix()),
    }


# --------------------------------------------------------------------------- #
# Descoberta na origem
def discover(src_root: Path, categories: Optional[Sequence[str]] = None) -> List[dict]:
    """Lista as skills disponiveis no checkout de origem (sem importar nada)."""
    base = Path(src_root)
    skills_dir = base / SKILLS_SUBDIR
    if not skills_dir.is_dir():
        # tolera checkout onde as skills estao na raiz
        skills_dir = base if any(base.glob(f"*/*/{SKILL_FILE}")) else skills_dir
    if not skills_dir.is_dir():
        raise ImportError_(f"diretorio de skills nao encontrado em {base}")
    cats = {str(c).lower() for c in (categories or ())}
    found: List[dict] = []
    for path in sorted(skills_dir.glob(f"*/*/{SKILL_FILE}")):
        category = path.parent.parent.name.lower()
        if cats and category not in cats:
            continue
        found.append({
            "category": category,
            "name": path.parent.name.lower(),
            "path": path,
        })
    return found


def git_ref_info(src_root: Path) -> Dict[str, str]:
    """Descobre tag/branch/commit do checkout (best-effort, nunca fatal)."""
    info = {"ref": "", "commit": ""}
    try:
        out = subprocess.run(
            ["git", "-C", str(src_root), "describe", "--tags", "--always"],
            capture_output=True, text=True, timeout=15, check=False,
            shell=False,
        )
        if out.returncode == 0:
            info["ref"] = out.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        out = subprocess.run(
            ["git", "-C", str(src_root), "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=15, check=False, shell=False,
        )
        if out.returncode == 0:
            info["commit"] = out.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return info


def _git_remote(src_root: Path) -> str:
    try:
        out = subprocess.run(
            ["git", "-C", str(src_root), "config", "--get", "remote.origin.url"],
            capture_output=True, text=True, timeout=15, check=False, shell=False,
        )
        if out.returncode == 0:
            return out.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return ""


def _license_name(src_root: Path) -> str:
    """Nome curto da licenca a partir do arquivo LICENSE (best-effort)."""
    lic = Path(src_root) / "LICENSE"
    if not lic.exists():
        lic = Path(src_root) / "LICENSE.md"
    if not lic.exists():
        return ""
    head = lic.read_text(encoding="utf-8", errors="replace")[:400].replace("\n", " ")
    if "MIT" in head:
        return "MIT"
    if "Apache License" in head:
        return "Apache-2.0"
    if "GNU GENERAL PUBLIC LICENSE" in head:
        return "GPL"
    return "ver LICENSE da fonte"


# --------------------------------------------------------------------------- #
# Importacao
def import_skills(
    src_root: Path,
    dest_root: Path,
    ref: str = "",
    commit: str = "",
    source_name: str = "claude-red",
    selection: Optional[Iterable[Tuple[str, str]]] = None,
    categories: Optional[Sequence[str]] = None,
    repo: str = "",
    license_name: str = "",
    write_manifest: bool = True,
) -> dict:
    """Copia as skills selecionadas e grava o manifesto de proveniencia.

    Retorna o manifesto (mesmo conteudo gravado em ``manifest.json``).
    """
    src = Path(src_root)
    dest = Path(dest_root)
    selection = tuple(selection or DEFAULT_SELECTION)

    available = {f"{d['category']}/{d['name']}": d for d in discover(src, categories)}
    chosen: List[dict] = []
    missing: List[str] = []
    for category, name in selection:
        if categories and category.lower() not in {c.lower() for c in categories}:
            continue
        key = f"{category.lower()}/{name.lower()}"
        entry = available.get(key)
        if entry is None:
            missing.append(key)
            continue
        chosen.append(entry)
    if not chosen:
        raise ImportError_(
            "nenhuma skill selecionada encontrada na origem "
            f"(faltando: {', '.join(missing) or 'lista vazia'})")

    if not ref or not commit:
        info = git_ref_info(src)
        ref = ref or info["ref"] or "desconhecido"
        commit = commit or info["commit"] or "desconhecido"
    repo = repo or _git_remote(src)
    license_name = license_name or _license_name(src)

    dest.mkdir(parents=True, exist_ok=True)
    skills_meta: List[dict] = []
    for entry in chosen:
        parsed = parse_skill_file(entry["path"])
        rel = Path(parsed["category"]) / parsed["name"] / SKILL_FILE
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        # grava com LF e sem BOM: hash reproduzivel entre sistemas
        target.write_text(parsed["body"] + "\n", encoding="utf-8", newline="\n")
        skills_meta.append({
            "id": parsed["id"],
            "category": parsed["category"],
            "name": parsed["name"],
            "title": parsed["title"],
            "description": parsed["description"],
            "tags": parsed["tags"],
            "path": rel.as_posix(),
            "sha256": parsed["sha256"],
            "chars": parsed["chars"],
        })

    manifest = {
        "manifest_version": 1,
        "importer_version": IMPORTER_VERSION,
        "imported_at": datetime.datetime.now(datetime.timezone.utc)
                              .replace(microsecond=0).isoformat(),
        "source": {
            "name": source_name,
            "repo": repo,
            "ref": ref,
            "commit": commit,
            "license": license_name,
            "homepage": repo,
        },
        "selection": {"categories": sorted({s["category"] for s in skills_meta}),
                      "count": len(skills_meta)},
        "missing": missing,
        "skills": skills_meta,
    }
    if write_manifest:
        (dest / "manifest.json").write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8", newline="\n")
        (dest / "NOTICE.md").write_text(_notice(manifest), encoding="utf-8",
                                       newline="\n")
    return manifest


def _notice(manifest: dict) -> str:
    """Atribuicao da fonte (licenca/proveniencia) do material vendorizado."""
    src = manifest.get("source", {})
    lines = [
        "# NOTICE - skills de terceiros vendorizadas",
        "",
        "Este diretorio contem material CONSULTIVO copiado de um projeto externo.",
        "O conteudo NAO faz parte do codigo do PentAgent e NAO e executado por ele:",
        "e lido como texto (dado nao confiavel) e nunca concede permissoes.",
        "",
        f"- Fonte: {src.get('name', '')}",
        f"- Repositorio: {src.get('repo', '') or '(nao informado)'}",
        f"- Versao fixada (ref): {src.get('ref', '') or '(nao informada)'}",
        f"- Commit: {src.get('commit', '') or '(nao informado)'}",
        f"- Licenca da fonte: {src.get('license', '') or '(nao identificada)'}",
        f"- Importado em: {manifest.get('imported_at', '')}",
        f"- Skills importadas: {manifest.get('selection', {}).get('count', 0)}",
        "",
        "Atualizar a fonte exige reimportacao deliberada (comando descrito em",
        "`docs/SKILLS.md`), que reescreve o manifesto e os hashes.",
        "",
        "A licenca original do projeto de origem continua valendo para este",
        "conteudo; consulte o repositorio acima.",
    ]
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- #
# Verificacao
def verify(dest_root: Path) -> Tuple[bool, List[str]]:
    """Reconfere ``sha256`` dos arquivos vendorizados contra o manifesto."""
    dest = Path(dest_root)
    manifest_path = dest / "manifest.json"
    problems: List[str] = []
    if not manifest_path.exists():
        return False, [f"manifest.json ausente em {dest}"]
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        return False, [f"manifest.json invalido: {e}"]

    for entry in manifest.get("skills", []):
        path = dest / str(entry.get("path", ""))
        if not path.exists():
            problems.append(f"arquivo ausente: {entry.get('path')}")
            continue
        raw = path.read_text(encoding="utf-8", errors="replace")
        got = content_sha256(raw)
        if got != entry.get("sha256"):
            problems.append(
                f"hash divergente: {entry.get('id')} "
                f"(manifesto={str(entry.get('sha256'))[:12]}... "
                f"arquivo={got[:12]}...)")
    return (not problems), problems


# --------------------------------------------------------------------------- #
def _cmd_import(args: argparse.Namespace) -> int:
    dest = Path(args.dest) if args.dest else (
        VENDOR_ROOT / args.source_name / (args.ref or "local"))
    manifest = import_skills(
        src_root=Path(args.src), dest_root=dest, ref=args.ref or "",
        commit=args.commit or "", source_name=args.source_name,
        categories=args.category or None,
    )
    src = manifest["source"]
    print(f"importadas {len(manifest['skills'])} skills de "
          f"{src['name']} {src['ref']} ({src['commit'][:8]})")
    print(f"destino: {dest}")
    if manifest.get("missing"):
        print(f"AVISO: nao encontradas na origem: {', '.join(manifest['missing'])}")
    ok, problems = verify(dest)
    print("verificacao de hash: " + ("OK" if ok else "FALHOU"))
    for p in problems:
        print("  - " + p)
    return 0 if ok else 2


def _cmd_verify(args: argparse.Namespace) -> int:
    dest = Path(args.dest) if args.dest else VENDOR_ROOT / "claude-red" / args.ref
    ok, problems = verify(dest)
    print(f"verificacao: {'OK' if ok else 'FALHOU'} ({dest})")
    for p in problems:
        print("  - " + p)
    return 0 if ok else 2


def _cmd_list(args: argparse.Namespace) -> int:
    for entry in discover(Path(args.src), args.category or None):
        print(f"{entry['category']}/{entry['name']}\t{entry['path']}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m pentagent.skills.importer",
        description="Importacao vendorizada e verificacao de skills externas.")
    sub = p.add_subparsers(dest="cmd", required=True)

    imp = sub.add_parser("import", help="copia skills para o diretorio vendorizado")
    imp.add_argument("--src", required=True, help="checkout da fonte (ex.: Claude-Red)")
    imp.add_argument("--dest", default="", help="destino vendorizado")
    imp.add_argument("--ref", default="", help="tag/versao fixada (ex.: v0.3.0)")
    imp.add_argument("--commit", default="", help="commit sha da origem")
    imp.add_argument("--source-name", default="claude-red", dest="source_name")
    imp.add_argument("--category", action="append", default=[],
                     help="restringe a estas categorias (repetivel)")
    imp.set_defaults(func=_cmd_import)

    ver = sub.add_parser("verify", help="reconfere hashes do diretorio vendorizado")
    ver.add_argument("--dest", default="", help="diretorio vendorizado")
    ver.add_argument("--ref", default="v0.3.0", help="ref usada no caminho default")
    ver.set_defaults(func=_cmd_verify)

    lst = sub.add_parser("list", help="lista skills do checkout de origem")
    lst.add_argument("--src", required=True)
    lst.add_argument("--category", action="append", default=[])
    lst.set_defaults(func=_cmd_list)
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(list(argv) if argv is not None else sys.argv[1:])
    try:
        return int(args.func(args))
    except ImportError_ as e:
        print(f"erro: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
