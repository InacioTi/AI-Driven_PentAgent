"""
pentagent.tools.cloud - Reconhecimento de recursos CLOUD (Fase 16).

Ferramenta nativa "cloud_s3_probe":

    cloud_s3_probe <bucket> [--region R] [--max-keys N]

Enumera, de forma ANONIMA (sem credenciais AWS - boto3 com
signature_version=UNSIGNED), os objetos de um bucket S3 publico. Serve para
validar se um bucket foi deixado com leitura publica (ACL ou bucket policy
mal configurada) - uma das falhas mais comuns em ambientes AWS, e a base do
desafio publico flAWS.cloud (hint2) usado para validar esta ferramenta.

Fluxo:
  1. Monta um client S3 "sem assinatura" (nao usa nenhuma credencial local);
  2. list_objects_v2 no bucket informado;
  3. reporta publico=sim/nao e os primeiros objetos encontrados.

Seguranca: SAFE por padrao (somente leitura, nao autenticado, nao gera
escrita nem efeitos colaterais no bucket-alvo). O bucket e tratado como
ALVO e precisa estar na allowlist de escopo do operador antes da execucao -
ver pentagent.safety.scope.CLOUD_RESOURCE_TOOLS (o bucket e verificado pelo
nome literal, independente de "parecer" um dominio).

Limitacao conhecida (fase inicial / primeiro incremento de cobertura cloud):
cobre apenas AWS S3 (leitura anonima). Azure Blob Storage, GCP Cloud Storage
e enumeracao de identidade/AD ficam para incrementos futuros - nao cobertos
por esta ferramenta ainda.
"""
from __future__ import annotations

import re
import shlex
from typing import Dict, List

import boto3
from botocore import UNSIGNED
from botocore.client import Config
from botocore.exceptions import ClientError, EndpointConnectionError

_UA = "pentagent-cloud_s3_probe/0.1"


def _parse_flags(toks: List[str]) -> Dict[str, str]:
    opts: Dict[str, str] = {}
    i = 0
    while i < len(toks):
        t = toks[i]
        if t.startswith("--"):
            key = t[2:].replace("-", "_").lower()
            if i + 1 < len(toks):
                opts[key] = toks[i + 1]
                i += 2
                continue
        i += 1
    return opts


def _first(opts: Dict[str, str], *names: str) -> str:
    for n in names:
        if opts.get(n):
            return opts[n]
    return ""


def cloud_s3_probe_cli(args: str, timeout: float = 15.0) -> str:
    """Enumera (ANONIMO) objetos de um bucket S3 e retorna texto citavel."""
    toks = shlex.split((args or "").strip())
    if not toks:
        return "[erro] uso: cloud_s3_probe <bucket> [--region R] [--max-keys N]"
    bucket = toks[0].strip().strip('"').strip("'")
    if not bucket:
        return "[erro] bucket vazio"
    opts = _parse_flags(toks[1:])
    region = _first(opts, "region") or "us-east-1"
    try:
        max_keys = int(_first(opts, "max_keys", "max-keys") or "50")
    except ValueError:
        max_keys = 50
    max_keys = max(1, min(max_keys, 1000))

    try:
        client = boto3.client(
            "s3", region_name=region,
            config=Config(signature_version=UNSIGNED, user_agent_extra=_UA,
                           connect_timeout=timeout, read_timeout=timeout),
        )
        resp = client.list_objects_v2(Bucket=bucket, MaxKeys=max_keys)
    except EndpointConnectionError as e:
        return f"[erro nativo] cloud_s3_probe: EndpointConnectionError: {e}"
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "Desconhecido")
        lines = [
            f"cloud_s3_probe: bucket={bucket} region={region}",
            f"  publico: NAO (acesso anonimo negado - {code})",
            f"  detalhe: {e}",
        ]
        return "\n".join(lines)
    except Exception as e:  # rede recusada, credenciais locais interferindo etc.
        return f"[erro nativo] cloud_s3_probe: {type(e).__name__}: {e}"

    contents = resp.get("Contents", []) or []
    keys = [str(o.get("Key", "")) for o in contents]
    truncated = bool(resp.get("IsTruncated", False))
    lines = [
        f"cloud_s3_probe: bucket={bucket} region={region}",
        "  publico: SIM (list_objects_v2 anonimo retornou 200)",
        f"  objetos_retornados: {len(keys)}{' (truncado)' if truncated else ''}",
        f"  chaves: {', '.join(keys) if keys else '-'}",
    ]
    return "\n".join(lines)


def parse_cloud_s3_probe(text: str) -> Dict[str, object]:
    """Parser estruturado de cloud_s3_probe para memoria/grafo."""
    out: Dict[str, object] = {"bucket": "", "region": "", "public": None,
                               "object_count": 0, "objects": [], "error": ""}
    m = re.search(r"cloud_s3_probe:\s*bucket=(\S+)\s+region=(\S+)", text or "")
    if m:
        out["bucket"] = m.group(1)
        out["region"] = m.group(2)
    m = re.search(r"^\s*publico:\s*(SIM|NAO)", text or "", re.M)
    if m:
        out["public"] = (m.group(1) == "SIM")
    m = re.search(r"^\s*objetos_retornados:\s*(\d+)", text or "", re.M)
    if m:
        out["object_count"] = int(m.group(1))
    m = re.search(r"^\s*chaves:\s*(.+)$", text or "", re.M)
    if m and m.group(1).strip() != "-":
        out["objects"] = [k.strip() for k in m.group(1).split(",")]
    m = re.search(r"^\s*detalhe:\s*(.+)$", text or "", re.M)
    if m:
        out["error"] = m.group(1).strip()
    return out
