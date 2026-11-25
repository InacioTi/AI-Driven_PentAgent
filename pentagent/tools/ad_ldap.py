"""
pentagent.tools.ad_ldap - Reconhecimento ANONIMO de Active Directory
on-premise via LDAP (Fase 24-C).

Ferramenta nativa "ad_ldap_probe":

    ad_ldap_probe <host[:porta]> [--ssl] [--base-dn DN]

Completa a cobertura de identidade/AD iniciada na Fase 18
(cloud_aad_tenant_probe/cloud_aad_user_probe, que so cobrem Azure AD/Entra
ID) com o caso ON-PREMISE: um bind ANONIMO (sem credenciais) contra um
controlador de dominio, igual em espirito aos probes de nuvem - METADADOS
PUBLICOS, nunca um usuario/senha especifico.

Duas etapas, ambas so-leitura e sem autenticacao:

  1. RootDSE: a maioria dos servidores LDAP (incluindo Active Directory)
     permite um bind anonimo LER o RootDSE - revela o dominio DNS, nivel
     funcional do dominio/floresta, hostname do DC e versoes de LDAP
     suportadas. Isto e comportamento PADRAO/esperado, nao uma falha.

  2. Teste de leitura anonima de OBJETOS (sAMAccountName de ate 5 contas):
     num AD corretamente configurado, isto e BLOQUEADO (resultado SAFE,
     esperado). Quando PERMITIDO, e uma falha real e conhecida ("acesso
     anonimo ao LDAP habilitado") que viabiliza enumeracao de usuarios sem
     credencial - reportado como ALERTA explicito. Nenhuma senha e
     testada em nenhum momento; so o NOME da conta (sAMAccountName) e
     lido, nunca atributos sensiveis (nunca hashes, nunca descricoes que
     possam conter senha, etc.).

Seguranca: SAFE por padrao (mesma categoria dos probes de nuvem da Fase
18/21 - leitura anonima e nao-autenticada, sem tentativa de credencial).
O host (controlador de dominio) e o alvo e precisa estar no escopo.

Limitacao conhecida: exige alcance de REDE ao controlador de dominio
(porta 389/636), normalmente so disponivel na rede do cliente durante um
engajamento real - fora do alcance deste sandbox (mesma limitacao ja
documentada para nmap_scan contra infraestrutura real). Nao cobre bind
autenticado, Kerberoasting, BloodHound ou qualquer tecnica que exija
credencial valida - isso continua fora do escopo "anonimo" desta
ferramenta por desenho.
"""
from __future__ import annotations

import re
import shlex
from typing import Dict, List, Tuple

try:
    from ldap3 import ALL, SUBTREE, Connection, Server
    from ldap3.core.exceptions import LDAPException
    _LDAP3_AVAILABLE = True
except ImportError:  # dependencia opcional-em-runtime (ver requirements.txt)
    _LDAP3_AVAILABLE = False


def _parse_flags(toks: List[str]) -> Dict[str, str]:
    opts: Dict[str, str] = {}
    i = 0
    while i < len(toks):
        t = toks[i]
        if t == "--ssl":
            opts["ssl"] = "1"
            i += 1
            continue
        if t.startswith("--"):
            key = t[2:].replace("-", "_").lower()
            if i + 1 < len(toks):
                opts[key] = toks[i + 1]
                i += 2
                continue
        i += 1
    return opts


def _split_host_port(raw: str, default_port: int) -> Tuple[str, int]:
    if ":" in raw and not raw.startswith("["):
        host, _, port_s = raw.rpartition(":")
        try:
            return host, int(port_s)
        except ValueError:
            return raw, default_port
    return raw, default_port


def _dn_to_dns_domain(dn: str) -> str:
    """'DC=corp,DC=local' -> 'corp.local'; tolerante a formato inesperado."""
    parts = [p.split("=", 1)[1] for p in dn.split(",") if p.strip().upper().startswith("DC=")]
    return ".".join(parts)


def _first(value) -> str:
    """ldap3 devolve listas para muitos atributos de RootDSE; pega o 1o."""
    if isinstance(value, (list, tuple)):
        return str(value[0]) if value else ""
    return str(value or "")


def ad_ldap_probe_cli(args: str, timeout: float = 15.0) -> str:
    """Bind ANONIMO + RootDSE de um controlador de dominio AD on-prem."""
    if not _LDAP3_AVAILABLE:
        return ("[erro] biblioteca 'ldap3' nao instalada - "
                "pip install -r requirements.txt (adicionada na Fase 24-C)")
    toks = shlex.split((args or "").strip())
    if not toks:
        return "[erro] uso: ad_ldap_probe <host[:porta]> [--ssl] [--base-dn DN]"
    raw_host = toks[0].strip().strip('"').strip("'")
    if not raw_host:
        return "[erro] host vazio"
    opts = _parse_flags(toks[1:])
    use_ssl = bool(opts.get("ssl"))
    host, port = _split_host_port(raw_host, 636 if use_ssl else 389)

    try:
        server = Server(host, port=port, use_ssl=use_ssl, get_info=ALL,
                        connect_timeout=timeout)
        conn = Connection(server, auto_bind=False, receive_timeout=timeout)
        bind_ok = conn.bind()
    except LDAPException as e:
        return f"[erro nativo] ad_ldap_probe: {type(e).__name__}: {e}"

    info = server.info
    if info is None:
        conn.unbind()
        return (f"ad_ldap_probe: host={host}:{port}\n"
                f"  bind_anonimo: {'SIM' if bind_ok else 'NAO'}\n"
                "  rootdse: NAO OBTIDO (servidor nao respondeu a leitura "
                "anonima do RootDSE - pode ser hardened ou nao-LDAP)")

    naming_contexts = list(info.naming_contexts or [])
    other = info.other or {}
    default_nc = opts.get("base_dn") or _first(other.get("defaultNamingContext"))
    dns_domain = _dn_to_dns_domain(default_nc) if default_nc else ""
    dns_hostname = _first(other.get("dnsHostName"))
    domain_func = _first(other.get("domainFunctionality"))
    forest_func = _first(other.get("forestFunctionality"))
    ldap_versions = ",".join(str(v) for v in (info.supported_ldap_versions or []))

    lines = [
        f"ad_ldap_probe: host={host}:{port}",
        f"  bind_anonimo: {'SIM' if bind_ok else 'NAO'}",
    ]
    if dns_domain:
        lines.append(f"  dominio_dns: {dns_domain}")
    if default_nc:
        lines.append(f"  naming_context_padrao: {default_nc}")
    if dns_hostname:
        lines.append(f"  dns_hostname: {dns_hostname}")
    if ldap_versions:
        lines.append(f"  versoes_ldap_suportadas: {ldap_versions}")
    if domain_func:
        lines.append(f"  domain_functionality: {domain_func}")
    if forest_func:
        lines.append(f"  forest_functionality: {forest_func}")
    if naming_contexts:
        lines.append(f"  naming_contexts: {', '.join(naming_contexts)}")

    # Etapa 2: teste de leitura anonima de objetos (so-leitura, max 5, so o
    # nome da conta - nunca atributo sensivel). So faz sentido se o bind
    # anonimo funcionou e ha um naming context para buscar.
    if bind_ok and default_nc:
        try:
            conn.search(default_nc, "(objectClass=user)", search_scope=SUBTREE,
                       attributes=["sAMAccountName"], size_limit=5)
            users = [str(e.sAMAccountName.value) for e in conn.entries
                    if "sAMAccountName" in e and e.sAMAccountName.value]
        except LDAPException:
            users = []
        if users:
            lines.append("  leitura_anonima_de_objetos: PERMITIDA - ALERTA: "
                         "configuracao insegura (enumeracao de usuario sem "
                         "credencial)")
            lines.append(f"  usuarios_visiveis_anonimamente (ate 5): "
                         f"{', '.join(users)}")
        else:
            lines.append("  leitura_anonima_de_objetos: BLOQUEADA "
                         "(comportamento padrao esperado)")
    else:
        lines.append("  leitura_anonima_de_objetos: NAO TESTADA (bind "
                     "anonimo indisponivel ou naming context desconhecido)")

    conn.unbind()
    return "\n".join(lines)


def parse_ad_ldap_probe(text: str) -> Dict[str, object]:
    """Parser estruturado de ad_ldap_probe para memoria/grafo."""
    out: Dict[str, object] = {
        "host": "", "bind_anonimo": None, "dominio_dns": "",
        "naming_context_padrao": "", "dns_hostname": "",
        "domain_functionality": "", "forest_functionality": "",
        "leitura_anonima_permitida": None,
        "usuarios_visiveis_anonimamente": [],
    }
    m = re.search(r"ad_ldap_probe:\s*host=(\S+)", text or "")
    if m:
        out["host"] = m.group(1)
    m = re.search(r"^\s*bind_anonimo:\s*(SIM|NAO)", text or "", re.M)
    if m:
        out["bind_anonimo"] = (m.group(1) == "SIM")
    m = re.search(r"^\s*dominio_dns:\s*(\S+)", text or "", re.M)
    if m:
        out["dominio_dns"] = m.group(1)
    m = re.search(r"^\s*naming_context_padrao:\s*(.+)$", text or "", re.M)
    if m:
        out["naming_context_padrao"] = m.group(1).strip()
    m = re.search(r"^\s*dns_hostname:\s*(\S+)", text or "", re.M)
    if m:
        out["dns_hostname"] = m.group(1)
    m = re.search(r"^\s*domain_functionality:\s*(\S+)", text or "", re.M)
    if m:
        out["domain_functionality"] = m.group(1)
    m = re.search(r"^\s*forest_functionality:\s*(\S+)", text or "", re.M)
    if m:
        out["forest_functionality"] = m.group(1)
    if re.search(r"^\s*leitura_anonima_de_objetos:\s*PERMITIDA", text or "", re.M):
        out["leitura_anonima_permitida"] = True
    elif re.search(r"^\s*leitura_anonima_de_objetos:\s*BLOQUEADA", text or "", re.M):
        out["leitura_anonima_permitida"] = False
    m = re.search(r"^\s*usuarios_visiveis_anonimamente.*?:\s*(.+)$", text or "", re.M)
    if m:
        out["usuarios_visiveis_anonimamente"] = [u.strip() for u in m.group(1).split(",") if u.strip()]
    return out
