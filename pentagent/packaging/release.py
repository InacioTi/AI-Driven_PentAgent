"""
pentagent.packaging.release - assinatura de PACOTES de release (Fase 23-E/F).

Mesma ideia de ``pentagent.reporting.signature`` (hash SHA-256 por arquivo +
HMAC-SHA256 opcional sobre um digest agregado), aplicada a um DIRETORIO de
release (SBOM + codigo empacotado) em vez de um `report.md` de run. O objetivo
e o mesmo: provar INTEGRIDADE (nada mudou desde a assinatura) e ATRIBUICAO AO
PROCESSO - nao e PKI/assinatura de chave privada (para isso, assine o
manifesto por fora com GPG; o hash do manifesto e o dado a assinar).

Motivacao (pos-ARTEX): o repositorio do ARTEX foi removido do GitHub, mas
forks ("ARTEX PRO") continuam circulando sem NENHUMA forma de um operador
verificar se o que baixou bate com o que o autor original publicou. Um
release deste projeto que sai assinado permite ao operador detectar
adulteracao antes de instalar/rodar.
"""
from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import os
from pathlib import Path
from typing import Dict, List, Optional

from pentagent import __version__

MANIFEST_FILE = "release.signature.json"
SCHEMA = "pentagent.release-signature/1"


def hash_file(path) -> str:
    """SHA-256 (streamed) de um arquivo; "" se nao existir/nao for arquivo."""
    p = Path(path)
    if not p.exists() or not p.is_file():
        return ""
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def hash_tree(root, relative_paths: List[str]) -> List[dict]:
    """Hash de uma lista EXPLICITA de arquivos (relativos a `root`).

    Deliberadamente explicita (em vez de ``glob("**/*")``): o manifesto so
    cobre o que o empacotador DECLAROU que entra no release - nunca inclui um
    arquivo "a mais" por acidente (ex.: uma credencial esquecida no diretorio).
    Caminhos inexistentes sao OMITIDOS (nunca gravamos hash de arquivo
    ausente).
    """
    root = Path(root)
    out: List[dict] = []
    for rel in relative_paths:
        p = root / rel
        h = hash_file(p)
        if h:
            out.append({"path": rel.replace(os.sep, "/"), "sha256": h,
                       "size": p.stat().st_size})
    return sorted(out, key=lambda e: e["path"])


def _digest(entries: List[dict]) -> str:
    """SHA-256 sobre 'path:hash' ordenados (deterministico - mesma receita de
    ``pentagent.reporting.signature._digest``)."""
    h = hashlib.sha256()
    for e in sorted(entries, key=lambda x: x["path"]):
        h.update(f"{e['path']}:{e['sha256']}".encode("utf-8"))
    return h.hexdigest()


def _resolve_key(key: Optional[str]) -> str:
    if key:
        return key
    return os.getenv("PENTAGENT_SIGN_KEY", "") or ""


def _hmac(secret: str, digest: str) -> str:
    return hmac.new(secret.encode("utf-8"), digest.encode("utf-8"),
                    hashlib.sha256).hexdigest()


def sign_release(root, relative_paths: List[str], key: Optional[str] = None,
                 approver: str = "", signed_at: Optional[str] = None,
                 release_version: str = "") -> Dict[str, object]:
    """Gera o manifesto de assinatura de um diretorio de release.

    Levanta ``FileNotFoundError`` se NENHUM dos `relative_paths` existir (um
    release vazio nunca e assinado silenciosamente).
    """
    root = Path(root)
    entries = hash_tree(root, relative_paths)
    if not entries:
        raise FileNotFoundError(
            f"nenhum arquivo do release encontrado em {root} "
            f"(esperados: {relative_paths})")

    digest = _digest(entries)
    secret = _resolve_key(key)
    manifest: Dict[str, object] = {
        "schema": SCHEMA,
        "tool": "AI-Driven PentAgent",
        "toolVersion": __version__,
        "releaseVersion": release_version or __version__,
        "signedAt": signed_at or datetime.datetime.now().isoformat(timespec="seconds"),
        "approver": approver,
        "files": entries,
        "digest": digest,
        "hmacAlgorithm": "HMAC-SHA256" if secret else "",
        "hmac": _hmac(secret, digest) if secret else "",
    }
    return manifest


def write_manifest(root, manifest: dict, out_name: str = MANIFEST_FILE) -> Path:
    out = Path(root) / out_name
    out.write_text(json.dumps(manifest, ensure_ascii=False, indent=2,
                              sort_keys=True) + "\n", encoding="utf-8")
    return out


def verify_release(root, manifest: Optional[dict] = None,
                   manifest_path: Optional[str] = None,
                   key: Optional[str] = None) -> Dict[str, object]:
    """Recomputa os hashes do release e valida o HMAC (se houver).

    Fail-closed: manifesto ausente/invalido, arquivo faltando/alterado, ou
    HMAC invalido => ``valid=False`` com ``reason`` explicando o motivo.
    Nunca lanca por causa de adulteracao - essa e exatamente a condicao que
    a funcao existe para detectar.
    """
    root = Path(root)
    if manifest is None:
        mpath = Path(manifest_path) if manifest_path else root / MANIFEST_FILE
        if not mpath.exists():
            return {"valid": False, "reason": f"manifesto nao encontrado: {mpath}"}
        try:
            manifest = json.loads(mpath.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as e:
            return {"valid": False, "reason": f"manifesto ilegivel: {e}"}
    if not isinstance(manifest, dict) or manifest.get("schema") != SCHEMA:
        return {"valid": False, "reason": "schema do manifesto nao reconhecido"}

    declared = manifest.get("files") or []
    recomputed = hash_tree(root, [e.get("path", "") for e in declared])
    by_path = {e["path"]: e for e in recomputed}
    for entry in declared:
        path = entry.get("path", "")
        found = by_path.get(path)
        if not found:
            return {"valid": False, "reason": f"arquivo ausente: {path}"}
        if found["sha256"] != entry.get("sha256"):
            return {"valid": False, "reason": f"hash divergente: {path}"}

    digest = _digest(declared)
    if digest != manifest.get("digest"):
        return {"valid": False, "reason": "digest agregado nao bate "
                "(arquivo adicionado/removido do release)"}

    hmac_in_manifest = manifest.get("hmac") or ""
    if hmac_in_manifest:
        secret = _resolve_key(key)
        if not secret:
            return {"valid": False,
                    "reason": "manifesto exige chave HMAC (PENTAGENT_SIGN_KEY) "
                              "para verificar, nenhuma foi fornecida"}
        expected = _hmac(secret, digest)
        if not hmac.compare_digest(expected, hmac_in_manifest):
            return {"valid": False, "reason": "HMAC invalido - release "
                    "adulterado ou chave incorreta"}

    return {"valid": True, "reason": "ok", "files": len(declared),
            "signedAt": manifest.get("signedAt", "")}
