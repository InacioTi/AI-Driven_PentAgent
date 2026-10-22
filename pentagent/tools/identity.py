"""
pentagent.tools.identity - Reconhecimento de IDENTIDADE/AD (Fase 18).

Ferramenta nativa "cloud_aad_tenant_probe":

    cloud_aad_tenant_probe <dominio>

Reconhecimento ANONIMO (sem credenciais) de tenant Azure AD / Microsoft
Entra ID a partir de um dominio, usando dois endpoints publicos e
nao-autenticados da propria Microsoft (documentados e usados por
ferramentas de recon como AADInternals/o365recon):

  1. https://login.microsoftonline.com/<dominio>/.well-known/openid-configuration
     - se o dominio estiver associado a um tenant Azure AD, o campo
       "issuer" contem o TENANT ID (GUID).
  2. https://login.microsoftonline.com/common/userrealm/<dominio>?api-version=2.1
     - revela NameSpaceType (Managed|Federated|Unknown): se "Federated",
       o dominio usa federacao (ex.: ADFS) com AD on-prem - FederationBrandName
       costuma indicar o provedor.

Seguranca: SAFE por padrao. NAO testa nenhum usuario/credencial especifico
(nao e enumeracao de conta) - so revela METADADOS PUBLICOS do tenant (se
existe, tipo de federacao). O dominio e o ALVO e precisa estar no escopo;
como e sempre um dominio (formato DNS), a extracao generica de hosts do
Scope (``_extract_hosts``) ja cobre - nao precisa de caso especial como
``CLOUD_RESOURCE_TOOLS`` (nomes de bucket podem nao ter pontos; dominio
sempre tem).

Limitacao conhecida (fase inicial de identidade/AD): cobre so RECON de
tenant Azure AD/Entra ID a partir do dominio. NAO cobertos ainda:
  - Enumeracao de USUARIOS especificos (GetCredentialType por e-mail) -
    tecnica mais invasiva (vazamento de "IfExistsResult" por conta), fica
    para um incremento futuro com classificacao de risco propria (CAUTION).
  - AD on-prem via LDAP (``ldapsearch``/bind anonimo) - exige alcance de
    rede ao controlador de dominio, normalmente so disponivel na rede do
    cliente (fora do alcance deste sandbox) e com uma politica de escopo
    de rede ja coberta por ``nmap_scan``/``cmd`` no tipo de pentest "infra".
  - Analise de politicas IAM da AWS (ex.: roles/policies excessivamente
    permissivas) - exige credenciais (mesmo de leitura), que o projeto
    ainda nao tem um fluxo seguro para gerenciar.
"""
from __future__ import annotations

import re
import shlex
from typing import Dict, List

import httpx

_UA = "pentagent-cloud_aad_tenant_probe/0.1"
_TENANT_GUID_RE = re.compile(
    r"/([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{12})/"
)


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


def cloud_aad_tenant_probe_cli(args: str, timeout: float = 15.0) -> str:
    """Reconhecimento ANONIMO de tenant Azure AD/Entra ID a partir do dominio."""
    toks = shlex.split((args or "").strip())
    if not toks:
        return "[erro] uso: cloud_aad_tenant_probe <dominio>"
    domain = toks[0].strip().strip('"').strip("'").lower()
    if not domain or "." not in domain:
        return f"[erro] dominio invalido: {domain}"

    oidc_url = (f"https://login.microsoftonline.com/{domain}/"
               f".well-known/openid-configuration")
    realm_url = (f"https://login.microsoftonline.com/common/userrealm/"
                f"{domain}?api-version=2.1")

    tenant_id = ""
    tenant_exists = False
    namespace_type = ""
    federation_brand = ""
    cloud_instance = ""
    try:
        with httpx.Client(timeout=timeout, headers={"User-Agent": _UA}) as client:
            r1 = client.get(oidc_url)
            if r1.status_code == 200:
                try:
                    data = r1.json()
                except ValueError:
                    data = {}
                issuer = str(data.get("issuer", ""))
                m = _TENANT_GUID_RE.search(issuer)
                if m:
                    tenant_id = m.group(1)
                    tenant_exists = True
            r2 = client.get(realm_url)
            if r2.status_code == 200:
                try:
                    data2 = r2.json()
                except ValueError:
                    data2 = {}
                namespace_type = str(data2.get("NameSpaceType", "") or "")
                federation_brand = str(data2.get("FederationBrandName", "") or "")
                cloud_instance = str(data2.get("CloudInstanceName", "") or "")
    except httpx.HTTPError as e:
        return f"[erro nativo] cloud_aad_tenant_probe: {type(e).__name__}: {e}"

    lines = [
        f"cloud_aad_tenant_probe: dominio={domain}",
        f"  tenant_azure_ad: {'SIM' if tenant_exists else 'NAO'}",
    ]
    if tenant_id:
        lines.append(f"  tenant_id: {tenant_id}")
    if namespace_type:
        lines.append(f"  tipo: {namespace_type}")
    if federation_brand:
        lines.append(f"  federacao: {federation_brand}")
    if cloud_instance:
        lines.append(f"  cloud_instance: {cloud_instance}")
    return "\n".join(lines)


def parse_cloud_aad_tenant_probe(text: str) -> Dict[str, object]:
    """Parser estruturado de cloud_aad_tenant_probe para memoria/grafo."""
    out: Dict[str, object] = {"domain": "", "tenant_exists": None,
                               "tenant_id": "", "namespace_type": "",
                               "federation_brand": "", "cloud_instance": ""}
    m = re.search(r"cloud_aad_tenant_probe:\s*dominio=(\S+)", text or "")
    if m:
        out["domain"] = m.group(1)
    m = re.search(r"^\s*tenant_azure_ad:\s*(SIM|NAO)", text or "", re.M)
    if m:
        out["tenant_exists"] = (m.group(1) == "SIM")
    m = re.search(r"^\s*tenant_id:\s*(\S+)", text or "", re.M)
    if m:
        out["tenant_id"] = m.group(1)
    m = re.search(r"^\s*tipo:\s*(\S+)", text or "", re.M)
    if m:
        out["namespace_type"] = m.group(1)
    m = re.search(r"^\s*federacao:\s*(.+)$", text or "", re.M)
    if m:
        out["federation_brand"] = m.group(1).strip()
    m = re.search(r"^\s*cloud_instance:\s*(\S+)", text or "", re.M)
    if m:
        out["cloud_instance"] = m.group(1)
    return out
