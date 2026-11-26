"""
pentagent.tools.cloud - Reconhecimento de recursos CLOUD (Fase 16/17).

Tres ferramentas nativas, todas ANONIMAS (sem credenciais) e SAFE (somente
leitura, nao gera efeitos colaterais no recurso-alvo):

    cloud_s3_probe <bucket> [--region R] [--max-keys N]
        AWS S3 - list_objects_v2 sem assinatura (boto3 UNSIGNED).
        Validado contra o alvo publico flAWS.cloud (hint2).

    cloud_azure_blob_probe <account>/<container> [--max-results N]
        Azure Blob Storage - REST publico (?restype=container&comp=list),
        sem SDK (so httpx) - funciona quando o container tem acesso
        anonimo habilitado.

    cloud_gcs_probe <bucket> [--max-keys N]
        GCP Cloud Storage - API XML compativel com S3
        (https://storage.googleapis.com/<bucket>), sem SDK (so httpx) -
        funciona quando o bucket concede list a "allUsers".

Cada uma reporta publico=sim/nao e os primeiros objetos encontrados, em
texto citavel com linhas "chave: valor" estaveis (parseadas pelas funcoes
parse_cloud_*).

Escopo: o recurso (bucket, ou "account/container" no caso do Azure) e
tratado como ALVO e precisa estar na allowlist do operador antes da
execucao - ver pentagent.safety.scope.CLOUD_RESOURCE_TOOLS (verificado
pelo valor literal, independente de "parecer" um dominio).

Limitacao conhecida (incrementos ate aqui): cobre enumeracao ANONIMA de
armazenamento de objetos nos 3 provedores. Identidade/AD (Entra ID, IAM,
AD on-prem) e recursos cloud que exigem credenciais (mesmo de leitura)
ficam para incrementos futuros - nao cobertos por este modulo ainda.
"""
from __future__ import annotations

import re
import shlex
import xml.etree.ElementTree as ET
from typing import Dict, List

import boto3
import httpx
from botocore import UNSIGNED
from botocore.client import Config
from botocore.exceptions import ClientError, EndpointConnectionError

from pentagent.tools.useragent import apply_boto_user_agent, user_agent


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
            config=Config(signature_version=UNSIGNED,
                           connect_timeout=timeout, read_timeout=timeout),
        )
        apply_boto_user_agent(client, service="s3")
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


# --------------------------------------------------------------------------- #
# Helpers de XML sem namespace (Azure e GCS usam schemas diferentes, mas
# ambos sao XML "achatado" - comparar so o nome local da tag evita ter que
# declarar/registrar namespaces explicitamente).
def _local_tag(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _xml_error_code(xml_text: str) -> str:
    """Extrai <Code> de uma resposta de erro XML (Azure ou GCS/S3)."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return ""
    if _local_tag(root.tag) != "Error":
        return ""
    for child in root:
        if _local_tag(child.tag) == "Code":
            return child.text or ""
    return ""


# --------------------------------------------------------------------------- #
# Azure Blob Storage - listagem anonima via REST (sem SDK)
def cloud_azure_blob_probe_cli(args: str, timeout: float = 15.0) -> str:
    """Enumera (ANONIMO) blobs de um container Azure e retorna texto citavel.

    cloud_azure_blob_probe <account>/<container> [--max-results N]
    """
    toks = shlex.split((args or "").strip())
    if not toks:
        return ("[erro] uso: cloud_azure_blob_probe <account>/<container> "
                "[--max-results N]")
    target = toks[0].strip().strip('"').strip("'")
    if "/" not in target:
        return (f"[erro] formato esperado <account>/<container>, "
                f"recebido: {target}")
    account, container = target.split("/", 1)
    if not account or not container:
        return f"[erro] account ou container vazio em: {target}"
    opts = _parse_flags(toks[1:])
    try:
        max_results = int(_first(opts, "max_results", "max-results") or "50")
    except ValueError:
        max_results = 50
    max_results = max(1, min(max_results, 5000))

    url = (f"https://{account}.blob.core.windows.net/{container}"
           f"?restype=container&comp=list&maxresults={max_results}")
    try:
        with httpx.Client(timeout=timeout, headers={"User-Agent": user_agent()}) as client:
            resp = client.get(url)
    except httpx.HTTPError as e:
        return f"[erro nativo] cloud_azure_blob_probe: {type(e).__name__}: {e}"

    if resp.status_code != 200:
        code = _xml_error_code(resp.text) or str(resp.status_code)
        lines = [
            f"cloud_azure_blob_probe: account={account} container={container}",
            f"  publico: NAO (HTTP {resp.status_code} - {code})",
        ]
        return "\n".join(lines)

    names = _parse_azure_blob_names(resp.text)
    lines = [
        f"cloud_azure_blob_probe: account={account} container={container}",
        "  publico: SIM (listagem anonima retornou 200)",
        f"  objetos_retornados: {len(names)}",
        f"  chaves: {', '.join(names) if names else '-'}",
    ]
    return "\n".join(lines)


def _parse_azure_blob_names(xml_text: str) -> List[str]:
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return []
    names: List[str] = []
    for elem in root.iter():
        if _local_tag(elem.tag) == "Blob":
            for child in elem:
                if _local_tag(child.tag) == "Name":
                    names.append(child.text or "")
    return names


def parse_cloud_azure_blob_probe(text: str) -> Dict[str, object]:
    """Parser estruturado de cloud_azure_blob_probe para memoria/grafo."""
    out: Dict[str, object] = {"account": "", "container": "", "public": None,
                               "object_count": 0, "objects": [], "error": ""}
    m = re.search(r"cloud_azure_blob_probe:\s*account=(\S+)\s+container=(\S+)",
                  text or "")
    if m:
        out["account"] = m.group(1)
        out["container"] = m.group(2)
    m = re.search(r"^\s*publico:\s*(SIM|NAO)", text or "", re.M)
    if m:
        out["public"] = (m.group(1) == "SIM")
    m = re.search(r"^\s*objetos_retornados:\s*(\d+)", text or "", re.M)
    if m:
        out["object_count"] = int(m.group(1))
    m = re.search(r"^\s*chaves:\s*(.+)$", text or "", re.M)
    if m and m.group(1).strip() != "-":
        out["objects"] = [k.strip() for k in m.group(1).split(",")]
    if out["public"] is False:
        m = re.search(r"^\s*publico:\s*NAO\s*\(([^)]*)\)", text or "", re.M)
        if m:
            out["error"] = m.group(1).strip()
    return out


# --------------------------------------------------------------------------- #
# GCP Cloud Storage - listagem anonima via API XML compativel com S3 (sem SDK)
def cloud_gcs_probe_cli(args: str, timeout: float = 15.0) -> str:
    """Enumera (ANONIMO) objetos de um bucket GCS e retorna texto citavel.

    cloud_gcs_probe <bucket> [--max-keys N]
    """
    toks = shlex.split((args or "").strip())
    if not toks:
        return "[erro] uso: cloud_gcs_probe <bucket> [--max-keys N]"
    bucket = toks[0].strip().strip('"').strip("'")
    if not bucket:
        return "[erro] bucket vazio"
    opts = _parse_flags(toks[1:])
    try:
        max_keys = int(_first(opts, "max_keys", "max-keys") or "50")
    except ValueError:
        max_keys = 50
    max_keys = max(1, min(max_keys, 1000))

    url = f"https://storage.googleapis.com/{bucket}?max-keys={max_keys}"
    try:
        with httpx.Client(timeout=timeout, headers={"User-Agent": user_agent()}) as client:
            resp = client.get(url)
    except httpx.HTTPError as e:
        return f"[erro nativo] cloud_gcs_probe: {type(e).__name__}: {e}"

    if resp.status_code != 200:
        code = _xml_error_code(resp.text) or str(resp.status_code)
        lines = [
            f"cloud_gcs_probe: bucket={bucket}",
            f"  publico: NAO (HTTP {resp.status_code} - {code})",
        ]
        return "\n".join(lines)

    keys = _parse_gcs_keys(resp.text)
    lines = [
        f"cloud_gcs_probe: bucket={bucket}",
        "  publico: SIM (listagem anonima retornou 200)",
        f"  objetos_retornados: {len(keys)}",
        f"  chaves: {', '.join(keys) if keys else '-'}",
    ]
    return "\n".join(lines)


def _parse_gcs_keys(xml_text: str) -> List[str]:
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return []
    keys: List[str] = []
    for elem in root.iter():
        if _local_tag(elem.tag) == "Contents":
            for child in elem:
                if _local_tag(child.tag) == "Key":
                    keys.append(child.text or "")
    return keys


def parse_cloud_gcs_probe(text: str) -> Dict[str, object]:
    """Parser estruturado de cloud_gcs_probe para memoria/grafo."""
    out: Dict[str, object] = {"bucket": "", "public": None, "object_count": 0,
                               "objects": [], "error": ""}
    m = re.search(r"cloud_gcs_probe:\s*bucket=(\S+)", text or "")
    if m:
        out["bucket"] = m.group(1)
    m = re.search(r"^\s*publico:\s*(SIM|NAO)", text or "", re.M)
    if m:
        out["public"] = (m.group(1) == "SIM")
    m = re.search(r"^\s*objetos_retornados:\s*(\d+)", text or "", re.M)
    if m:
        out["object_count"] = int(m.group(1))
    m = re.search(r"^\s*chaves:\s*(.+)$", text or "", re.M)
    if m and m.group(1).strip() != "-":
        out["objects"] = [k.strip() for k in m.group(1).split(",")]
    if out["public"] is False:
        m = re.search(r"^\s*publico:\s*NAO\s*\(([^)]*)\)", text or "", re.M)
        if m:
            out["error"] = m.group(1).strip()
    return out
