"""
pentagent.reporting.signature - Assinatura formal do relatorio
(hash + timestamp + aprovador) - Fase 14 / P3.6.

Problema tratado: o relatorio e gerado por IA, mas a RESPONSABILIDADE pela
emissao e humana (aula 36 do curso AI-Driven Pentest). O relatorio terminava
com uma linha "Pentester responsavel: ____" sem nenhum vinculo criptografico
entre o documento entregue e o momento/aprovador da emissao. Este modulo fecha
esse elo:

  1. calcula o **SHA-256** do `report.md` (e de um pequeno conjunto de
     artefatos - SARIF, indice de evidencia - quando existirem);
  2. grava um manifesto `report.signature.json` com: hash, tamanho, o
     **aprovador**, o **timestamp** de assinatura, run_id, ferramenta/versao;
  3. se uma chave estiver disponivel (parametro ou env ``PENTAGENT_SIGN_KEY``),
     acrescenta um **HMAC-SHA256** sobre o digest - tornando a adulteracao
     detectavel mesmo se so o hash tambem for alterado junto do arquivo.

`verify_signature(run_dir)` recomputa os hashes e valida o HMAC, devolvendo
`{"valid": bool, "reason": ..., ...}`. Fail-closed: ausencia de manifesto,
hash divergente ou HMAC invalido => `valid=False`.

Escopo honesto: isto prova INTEGRIDADE (o arquivo nao mudou desde a assinatura)
e ATRIBUICAO AO PROCESSO (quem/quando registrou). Nao e uma assinatura digital
com chave privada/PKI - para isso, use o HMAC com segredo compartilhado ou
assine o manifesto com GPG por fora (o hash do manifesto e o dado a assinar).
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

SIGNATURE_FILE = "report.signature.json"
SCHEMA = "pentagent.report-signature/1"
# Artefatos cujo hash entra no manifesto (so os que existirem contam).
BUNDLE = ["report.md", "report.sarif", "evidence/INDEX.md",
          "findings.defectdojo.json", "findings.faraday.json"]


def hash_file(path) -> str:
    """SHA-256 (streamed) de um arquivo; "" se nao existir."""
    p = Path(path)
    if not p.exists() or not p.is_file():
        return ""
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _digest(entries: List[dict]) -> str:
    """Digest do pacote: SHA-256 sobre 'path:hash' ordenados (deterministico)."""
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


def sign_report(run_dir, approver: str = "", key: Optional[str] = None,
                report_name: str = "report.md",
                signed_at: Optional[str] = None) -> Dict[str, object]:
    """Gera o manifesto de assinatura do relatorio. Devolve o manifesto."""
    run_dir = Path(run_dir)
    entries: List[dict] = []
    for rel in BUNDLE:
        p = run_dir / rel
        h = hash_file(p)
        if h:
            entries.append({"path": rel, "sha256": h, "size": p.stat().st_size})
    if not entries or not (run_dir / report_name).exists():
        raise FileNotFoundError(
            f"relatorio '{report_name}' nao encontrado em {run_dir}")

    digest = _digest(entries)
    secret = _resolve_key(key)
    manifest: Dict[str, object] = {
        "schema": SCHEMA,
        "tool": "AI-Driven PentAgent",
        "toolVersion": __version__,
        "runId": run_dir.name,
        "signedAt": signed_at or datetime.datetime.now().isoformat(timespec="seconds"),
        "approver": (approver or "").strip(),
        "algorithm": "hmac-sha256" if secret else "sha256",
        "digest": digest,
        "artifacts": entries,
        "note": ("Digest = SHA-256 sobre 'path:sha256' dos artefatos ordenados. "
                 "Hash do report.md em artifacts. Revalide com "
                 "'pentagent report verify'."),
    }
    if secret:
        manifest["hmac"] = _hmac(secret, digest)
    out = run_dir / SIGNATURE_FILE
    out.write_text(json.dumps(manifest, ensure_ascii=False, indent=2),
                   encoding="utf-8")
    return manifest


def read_signature(run_dir) -> Optional[dict]:
    p = Path(run_dir) / SIGNATURE_FILE
    if not p.exists():
        return None
    try:
        return dict(json.loads(p.read_text(encoding="utf-8")) or {})
    except (OSError, json.JSONDecodeError):
        return None


def verify_signature(run_dir, key: Optional[str] = None) -> Dict[str, object]:
    """Recomputa os hashes e valida o manifesto. Fail-closed."""
    run_dir = Path(run_dir)
    man = read_signature(run_dir)
    if not man:
        return {"valid": False, "reason": f"manifesto {SIGNATURE_FILE} ausente"}
    entries = man.get("artifacts") or []
    if not entries:
        return {"valid": False, "reason": "manifesto sem artefatos"}
    changed: List[str] = []
    for e in entries:
        cur = hash_file(run_dir / str(e.get("path", "")))
        if not cur:
            changed.append(f"{e.get('path')}: ausente")
        elif cur != e.get("sha256"):
            changed.append(f"{e.get('path')}: hash divergente")
    digest = _digest(entries)
    if digest != man.get("digest"):
        changed.append("digest do pacote inconsistente")
    algo = man.get("algorithm")
    if algo == "hmac-sha256":
        secret = _resolve_key(key)
        if not secret:
            return {"valid": False, "reason": "manifesto usa HMAC, mas nenhuma "
                                              "chave foi fornecida "
                                              "(PENTAGENT_SIGN_KEY) para validar"}
        if not hmac.compare_digest(str(man.get("hmac", "")), _hmac(secret, digest)):
            changed.append("HMAC invalido (conteudo ou chave diferentes)")
    if changed:
        return {"valid": False, "reason": "; ".join(changed),
                "approver": man.get("approver", ""),
                "signedAt": man.get("signedAt", "")}
    return {"valid": True, "reason": "integridade conferida",
            "approver": man.get("approver", ""),
            "signedAt": man.get("signedAt", ""),
            "algorithm": algo, "artifactCount": len(entries)}


def markdown_section(run_dir) -> str:
    """Secao Markdown com o resultado da verificacao (string vazia se nao ha
    manifesto)."""
    man = read_signature(run_dir)
    if not man:
        return ""
    v = verify_signature(run_dir)
    lines = ["## Assinatura do Relatorio (P3.6)", "",
             "| Campo | Valor |", "|-------|-------|",
             f"| Aprovador | {man.get('approver') or '_(nao informado)_'} |",
             f"| Assinado em | {man.get('signedAt', '')} |",
             f"| Algoritmo | {man.get('algorithm', '')} |",
             f"| Digest | `{str(man.get('digest', ''))[:16]}` |",
             f"| Artefatos cobertos | {len(man.get('artifacts') or [])} |",
             f"| Verificacao | {'OK (integridade conferida)' if v.get('valid') else 'FALHOU: ' + str(v.get('reason'))} |",
             ""]
    return "\n".join(lines)
