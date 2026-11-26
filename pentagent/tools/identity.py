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

Ferramenta nativa "cloud_aad_user_probe" (Fase 21):

    cloud_aad_user_probe <email-ou-UPN>

Enumeracao ANONIMA de USUARIO especifico via endpoint publico
``GetCredentialType`` (a mesma tecnica usada por o365creeper/MSOLSpray/
AADIntReconAsOutsider): um POST com {"Username": <email>} responde com
``IfExistsResult`` (0 = conta existe, 1 = nao existe, 5/6 = throttle/
desabilitada) SEM testar nenhuma senha - e so metadados publicos sobre a
EXISTENCIA da conta, igual em espirito ao cloud_aad_tenant_probe (so
muda o nivel: tenant vs usuario dentro do tenant). Revela tambem se a
conta e federada (ADFS) e a URL de redirecionamento, quando aplicavel.

Seguranca: classificada SAFE (mesma categoria do tenant probe - uma
unica consulta de leitura a um endpoint publico e nao-autenticado da
Microsoft, sem tentativa de autenticacao). Uso em LOTE/alto volume (
spray de muitos e-mails) e um padrao diferente - fica a cargo do
operador nao abusar da ferramenta; o Guard continua cobrindo
paralelismo alto via o padrao generico ja existente.

Limitacao conhecida (fase inicial de identidade/AD): cobre RECON de
tenant + existencia de usuario especifico no Azure AD/Entra ID. NAO
cobertos ainda:
  - AD on-prem via LDAP (``ldapsearch``/bind anonimo) - exige alcance de
    rede ao controlador de dominio, normalmente so disponivel na rede do
    cliente (fora do alcance deste sandbox) e com uma politica de escopo
    de rede ja coberta por ``nmap_scan``/``cmd`` no tipo de pentest "infra".
  - Analise de politicas IAM (AWS/Azure/GCP) - exige credenciais (mesmo
    de leitura), que o projeto ainda nao tem um fluxo seguro para
    gerenciar. Ver Fase 21 (``cloud_iam_policy_lint``) para a primeira
    cobertura (analise estatica/heuristica de um documento de policy
    fornecido pelo operador, sem exigir chamada de API).
"""
from __future__ import annotations

import re
import shlex
from typing import Dict, List

import httpx

from pentagent.tools.useragent import user_agent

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
        with httpx.Client(timeout=timeout, headers={"User-Agent": user_agent()}) as client:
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


# --------------------------------------------------------------------------- #
# Fase 21: enumeracao ANONIMA de usuario especifico (GetCredentialType).
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

# IfExistsResult da API GetCredentialType (documentado por ferramentas de
# recon publicas - a Microsoft nao publica uma tabela oficial, mas os
# valores abaixo sao estaveis e amplamente observados):
_IF_EXISTS_RESULT = {
    0: "existe",
    1: "nao existe",
    2: "existe (apenas federado)",
    4: "existe (sem senha - ex.: so MFA/SSO)",
    5: "throttle (muitas consultas - tente mais tarde)",
    6: "existe (conta desabilitada ou bloqueada)",
}


def cloud_aad_user_probe_cli(args: str, timeout: float = 15.0) -> str:
    """Enumeracao ANONIMA de usuario via GetCredentialType - NAO testa senha."""
    toks = shlex.split((args or "").strip())
    if not toks:
        return "[erro] uso: cloud_aad_user_probe <email-ou-UPN>"
    email = toks[0].strip().strip('"').strip("'")
    if not _EMAIL_RE.match(email):
        return f"[erro] email/UPN invalido: {email}"

    url = "https://login.microsoftonline.com/common/GetCredentialType"
    body = {"Username": email}
    try:
        with httpx.Client(timeout=timeout, headers={"User-Agent": user_agent(),
                                                     "Content-Type": "application/json"}) as client:
            r = client.post(url, json=body)
            if r.status_code != 200:
                return f"[erro] GetCredentialType HTTP {r.status_code}"
            try:
                data = r.json()
            except ValueError:
                return "[erro] resposta nao-JSON do GetCredentialType"
    except httpx.HTTPError as e:
        return f"[erro nativo] cloud_aad_user_probe: {type(e).__name__}: {e}"

    if_exists = data.get("IfExistsResult")
    is_federated = bool(data.get("IsFederatedNS") or data.get("FederationGlobalVersion", -1) != -1
                         or data.get("FederationRedirectUrl"))
    throttle = data.get("ThrottleStatus")
    fed_url = data.get("FederationRedirectUrl") or ""

    lines = [
        f"cloud_aad_user_probe: usuario={email}",
        f"  if_exists_result: {if_exists} ({_IF_EXISTS_RESULT.get(if_exists, 'desconhecido')})",
        f"  federado: {'SIM' if is_federated else 'NAO'}",
    ]
    if throttle:
        lines.append(f"  throttle_status: {throttle}")
    if fed_url:
        lines.append(f"  federation_redirect_url: {fed_url}")
    return "\n".join(lines)


def parse_cloud_aad_user_probe(text: str) -> Dict[str, object]:
    """Parser estruturado de cloud_aad_user_probe para memoria/grafo."""
    out: Dict[str, object] = {"email": "", "if_exists_result": None,
                               "exists": None, "federated": None,
                               "throttle_status": None,
                               "federation_redirect_url": ""}
    m = re.search(r"cloud_aad_user_probe:\s*usuario=(\S+)", text or "")
    if m:
        out["email"] = m.group(1)
    m = re.search(r"^\s*if_exists_result:\s*(\d+)", text or "", re.M)
    if m:
        v = int(m.group(1))
        out["if_exists_result"] = v
        out["exists"] = v in (0, 2, 4, 6)
    m = re.search(r"^\s*federado:\s*(SIM|NAO)", text or "", re.M)
    if m:
        out["federated"] = (m.group(1) == "SIM")
    m = re.search(r"^\s*throttle_status:\s*(\d+)", text or "", re.M)
    if m:
        out["throttle_status"] = int(m.group(1))
    m = re.search(r"^\s*federation_redirect_url:\s*(\S+)", text or "", re.M)
    if m:
        out["federation_redirect_url"] = m.group(1)
    return out
