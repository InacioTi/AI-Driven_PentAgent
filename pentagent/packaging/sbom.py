"""
pentagent.packaging.sbom - SBOM (Software Bill of Materials) deterministico,
sem rede (Fase 23-E/F - empacotamento/hardening pos-ARTEX).

Motivacao: o ARTEX foi distribuido/forkado sem nenhum inventario auditavel de
dependencias - um dos fatores que dificultou a resposta a incidentes em quem
o rodava (FLASH-20261113-001 do FBI). Este modulo gera um SBOM no formato
CycloneDX 1.5 (JSON) a partir dos arquivos `requirements*.txt` JA PINADOS do
projeto (``==versao``) - nunca consulta o ambiente instalado nem a rede, o
que o torna 100% reproduzivel: o SBOM de um commit e sempre o mesmo,
independente de QUEM gerou ou ONDE.

Uso:
  python -m pentagent release sbom --out dist/sbom.json
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Dict, List, Tuple

from pentagent import __version__

SCHEMA_VERSION = "1.5"
# "-r outro.txt" (requirements-dev.txt inclui requirements.txt assim) e
# comentarios/linhas em branco sao ignorados; so capturamos pinos exatos
# ("nome==versao") - um range (">=", "~=") nao e reproduzivel o bastante
# para um SBOM e e deliberadamente IGNORADO (nunca inventamos uma versao).
_PIN_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([A-Za-z0-9][A-Za-z0-9._+!-]*)$")


def parse_pinned_requirements(path) -> List[Tuple[str, str]]:
    """Le um `requirements*.txt` e devolve `[(nome, versao), ...]` pinados.

    Segue `-r outro.txt` (resolvido relativo ao arquivo atual) e deduplica
    por nome (ultima ocorrencia vence, igual ao pip). Linhas sem pino exato
    (`>=`, `~=`, extras `[...]`, sem versao) sao ignoradas - nunca inventamos
    uma versao para o SBOM.
    """
    p = Path(path)
    out: Dict[str, str] = {}
    if not p.exists():
        return []
    for raw in p.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("-r "):
            nested = p.parent / line[3:].strip()
            for name, version in parse_pinned_requirements(nested):
                out[name] = version
            continue
        m = _PIN_RE.match(line)
        if m:
            out[m.group(1)] = m.group(2)
    return sorted(out.items())


def build_sbom(components: List[Tuple[str, str]], project_name: str = "pentagent",
               project_version: str = "") -> dict:
    """Monta o documento CycloneDX (dict) - deterministico: sem timestamp,
    sem UUID aleatorio, componentes ordenados por nome. Dois builds do MESMO
    `components` produzem bytes IDENTICOS (``json.dumps`` com as mesmas
    opcoes), o que torna o SBOM assinavel/comparavel entre builds.
    """
    comps = sorted(set(components))
    return {
        "bomFormat": "CycloneDX",
        "specVersion": SCHEMA_VERSION,
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": project_name,
                "version": project_version or __version__,
            },
        },
        "components": [
            {"type": "library", "name": name, "version": version,
             "purl": f"pkg:pypi/{name.lower()}@{version}"}
            for name, version in comps
        ],
    }


def sbom_for_project(project_root=None, project_version: str = "") -> dict:
    """SBOM dos `requirements*.txt` do projeto (runtime + dev)."""
    root = Path(project_root) if project_root else (
        Path(__file__).resolve().parent.parent.parent)
    components: Dict[str, str] = {}
    for fname in ("requirements.txt", "requirements-dev.txt"):
        for name, version in parse_pinned_requirements(root / fname):
            components[name] = version
    return build_sbom(sorted(components.items()), project_version=project_version)


def write_sbom(out_path, project_root=None, project_version: str = "") -> dict:
    """Gera e grava o SBOM (JSON determinístico, chaves ordenadas)."""
    sbom = sbom_for_project(project_root, project_version)
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(sbom, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                   encoding="utf-8")
    return sbom
