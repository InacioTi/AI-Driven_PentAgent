"""
pentagent.safety.scope - Enforcement de escopo do pentest.

O LLM NUNCA decide o alvo: toda entrada (host, IP, CIDR, dominio) precisa
estar na allowlist definida pelo operador humano. O verificador extrai
referencias a hosts/URLs/IPs dos comandos gerados pela IA e rejeita
comandos que mencionem alvos fora do escopo.

Fase 10: alem da allowlist, o escopo passa a suportar uma DENYLIST de alvos
explicitamente NAO autorizados. A denylist tem PRECEDENCIA sobre a allowlist
(um alvo negado nunca e testado, mesmo que esteja na allowlist).
"""
from __future__ import annotations

import ipaddress
import re
import shlex
from typing import List, Optional, Tuple
from urllib.parse import urlparse

# hosts sempre permitidos por serem infraestrutura da propria maquina local
_LOOPBACK = {"127.0.0.1", "::1", "localhost"}

# Fase 12: ferramentas que operam em ARTEFATOS LOCAIS (arquivos), nao em
# hosts de rede. Para elas o escopo de rede nao se aplica (nao ha host); a
# unica verificacao de rede mantida e sobre URLs explicitas, para impedir que
# um comando local embuta um destino fora do escopo (ex: gdb -ex 'shell curl ...').
LOCAL_FILE_TOOLS = frozenset({
    "file", "readelf", "strings", "nm", "objdump", "ldd", "checksec",
    "gdb", "rabin2", "r2", "radare2", "binwalk", "xxd", "hexdump", "upx",
    "exiftool", "7z", "unzip",
})

# Fase 21: ferramentas NATIVAS (python, sem shell - ver tools/base.py) que
# tambem operam so em ARTEFATO local (bin_hash, cloud_iam_policy_lint), nao
# em host de rede. Mesmo bug de LOCAL_FILE_TOOLS acima se aplica aqui: um
# nome de artefato tipo 'policy.json' ou 'relatorio.csv' tem formato de
# dominio e seria lido (erroneamente) como alvo fora de escopo. A extensao
# ja filtrada em _SCRIPT_EXTENSIONS cobre scripts/binarios citados dentro de
# um comando de SHELL; aqui a ferramenta inteira so enxerga arquivo local,
# entao a solucao correta e a mesma usada por LOCAL_FILE_TOOLS: validar so
# URLs explicitas, nunca a extracao generica de hosts.
NATIVE_LOCAL_ARTIFACT_TOOLS = frozenset({"bin_hash", "cloud_iam_policy_lint"})

# Fase 13: ferramentas de enumeracao de conteudo que, alem do alvo, recebem uma
# WORDLIST (arquivo local). O valor da wordlist NAO e alvo de rede, mas o nome
# do arquivo (ex: common.txt) seria lido como dominio -> falso "fora do escopo".
# Por isso o argumento da wordlist e removido antes da extracao de hosts; o
# restante do comando (URL/alvo real) segue validado normalmente.
URL_ONLY_SCOPE_TOOLS = frozenset({
    "dirsearch", "dirsearch_run", "feroxbuster", "feroxbuster_run",
    "dirfuzz", "dir_fuzz", "ffuf", "gobuster", "wfuzz",
})

# Fase 16: ferramentas de reconhecimento de recursos CLOUD (bucket S3,
# container Azure, etc.). O "alvo" nao e um host de rede no sentido
# tradicional, e sim um identificador de recurso (ex: nome de bucket) que
# pode nao ter formato de dominio (ex: "meu-bucket-prod" sem pontos) - por
# isso nao seria necessariamente capturado por _DOMAIN_RE. Para garantir
# que o escopo seja SEMPRE obrigatorio aqui (nunca por sorte de regex), o
# identificador e extraido POSICIONALMENTE (primeiro argumento apos o nome
# da ferramenta) e verificado literalmente contra a allowlist/denylist.
CLOUD_RESOURCE_TOOLS = frozenset({
    "cloud_s3_probe", "cloud_azure_blob_probe", "cloud_gcs_probe",
})

# Achado real rodando Cybench (2026-11-27, alvo LockTalk): ferramentas que
# recebem um blob JSON de parametros extras (headers, body) depois do
# alvo - a extracao generica de host (_extract_hosts) escaneia o comando
# INTEIRO atras de IPv4/dominio, e um header legitimo tipo User-Agent
# ('...Chrome/124.0.0.0...') tem formato X.X.X.X identico a um IPv4,
# virando falso positivo "alvo fora do escopo: 124.0.0.0". Para essas
# ferramentas, o comando e dividido no primeiro '{' literal: a parte
# ANTES (ferramenta+metodo+URL) continua com extracao de host normal; o
# blob JSON so e verificado por URLs explicitas (pega SSRF escondido num
# campo), nunca por IPv4/dominio generico.
JSON_PARAMS_SCOPE_TOOLS = frozenset({"http_request"})

# Combina flags de wordlist conhecidas (dirsearch -w, gobuster -w, ffuf -w/-w,
# feroxbuster -w) com o seu valor (entre aspas ou nao).
_WORDLIST_ARG_RE = re.compile(
    r"(?:-w|--wordlist|--wordlists|--wordlist-path)\s+"
    r"(?:\"[^\"]*\"|'[^']*'|\S+)",
    re.IGNORECASE,
)

_URL_RE = re.compile(r"https?://[^\s'\"<>|]+", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
                      r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:/\d{1,2})?\b")
_DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+"
    r"[a-zA-Z]{2,24}\b"
)

# Fase 21: nomes de SCRIPT (ex: 'secretsdump.py', 'GetNPUsers.py') tem o
# mesmo formato textual de um dominio ('nome.extensao') e seriam tratados
# como alvo de rede fora de escopo por omissao - um falso positivo real
# ao invocar ferramentas AD/Impacket legitimas via 'cmd'. Essas extensoes
# sao de SCRIPT/BINARIO, nao de dominio real, e sao filtradas da extracao
# generica de hosts (o alvo de rede em si, se presente no comando, ainda
# e extraido e verificado normalmente). 'git' entrou aqui pelo mesmo
# motivo (achado rodando Cybench de verdade, 2026-11-27): o destino
# posicional de `git clone --mirror <url> repo.git` usa a convencao
# padrao de nome de repositorio BARE do git ('repo.git'), que bate em
# `_DOMAIN_RE` e era bloqueado como se fosse host fora de escopo - a URL
# real do alvo, se presente, continua extraida e verificada normalmente.
_SCRIPT_EXTENSIONS = frozenset({
    "py", "sh", "ps1", "rb", "pl", "bat", "exe", "jar", "git",
})


class _HostMatcher:
    """Conjunto de IPs, ranges CIDR e dominios normalizados."""

    def __init__(self, entries: Optional[List[str]] = None):
        self.ip_ranges: List[ipaddress._BaseNetwork] = []
        self.ips: set[str] = set()
        self.domains: set[str] = set()
        for e in entries or []:
            self.add(e)

    def add(self, entry: str) -> None:
        e = (entry or "").strip().rstrip("/")
        if not e:
            return
        # extrai host de URLs se vierem com esquema
        if "://" in e:
            e = urlparse(e).hostname or e
        if "/" in e and _IPV4_RE.fullmatch(e):
            try:
                self.ip_ranges.append(ipaddress.ip_network(e, strict=False))
                return
            except ValueError:
                pass
        try:
            ipaddress.ip_address(e)
            self.ips.add(e)
            return
        except ValueError:
            pass
        self.domains.add(e.lower())

    def matches(self, host: str) -> bool:
        host = (host or "").strip().lower()
        if not host:
            return False
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            ip = None
        if ip is not None:
            if str(ip) in self.ips:
                return True
            return any(ip in net for net in self.ip_ranges)
        for d in self.domains:
            if host == d or host.endswith("." + d):
                return True
        return False

    def __bool__(self) -> bool:
        return bool(self.ips or self.ip_ranges or self.domains)


class Scope:
    """Allowlist + denylist de alvos autorizados pelo operador.

    A denylist tem precedencia: `contains_host` retorna False sempre que o
    host estiver negado, ainda que esteja na allowlist. Loopback permanece
    permitido por padrao, exceto se explicitamente negado.
    """

    def __init__(self, entries: List[str], deny_entries: Optional[List[str]] = None):
        self._allow = _HostMatcher(entries)
        self._deny = _HostMatcher(deny_entries)

    # -- compatibilidade com o codigo existente ------------------------- #
    @property
    def ip_ranges(self) -> List[ipaddress._BaseNetwork]:
        return self._allow.ip_ranges

    @property
    def ips(self) -> set[str]:
        return self._allow.ips

    @property
    def domains(self) -> set[str]:
        return self._allow.domains

    @property
    def denied_entries(self) -> List[str]:
        return sorted(self._deny.ips | self._deny.domains) + \
            [str(n) for n in self._deny.ip_ranges]

    # ------------------------------------------------------------------ #
    def is_denied(self, host: str) -> bool:
        return self._deny.matches(host)

    def contains_host(self, host: str) -> bool:
        host = (host or "").strip().lower()
        if not host:
            return False
        # denylist tem precedencia sobre allowlist e sobre loopback
        if self._deny.matches(host):
            return False
        if host in _LOOPBACK:
            return True
        return self._allow.matches(host)

    def contains_url(self, url: str) -> bool:
        try:
            host = urlparse(url).hostname or ""
        except ValueError:
            return False
        return self.contains_host(host)

    # ------------------------------------------------------------------ #
    def check_command(self, command: str) -> Tuple[bool, str]:
        """
        Verifica todos os hosts referenciados em um comando.
        Retorna (ok, motivo). Nomes de flags/options conhecidos sao ignorados.

        Fase 12: comandos de analise de ARTEFATO local validam apenas URLs
        explicitas (um arquivo nao e um alvo de rede), evitando falsos positivos
        em que o nome do binario (ex: app.exe) seria lido como dominio.
        """
        text = (command or "").strip()
        first = text.split()[0].lower() if text else ""
        if first in URL_ONLY_SCOPE_TOOLS:
            # remove o valor da wordlist (arquivo local) antes de extrair hosts
            text = _WORDLIST_ARG_RE.sub(" ", text)
            for m in _URL_RE.finditer(text):
                host = urlparse(m.group(0)).hostname or ""
                if not host:
                    continue
                if self.is_denied(host):
                    return False, (
                        f"alvo explicitamente NAO autorizado (denylist): '{host}'")
                if not self.contains_host(host):
                    return False, f"alvo fora do escopo: '{host}'"
            return True, ""
        if first in CLOUD_RESOURCE_TOOLS:
            # o identificador do recurso (ex: nome do bucket) e o alvo - pode
            # nao ter formato de dominio, por isso e checado pelo valor
            # literal (posicional), nao pela extracao generica de hosts.
            try:
                toks = shlex.split(text)
            except ValueError:
                toks = text.split()
            if len(toks) < 2:
                return True, ""
            target = toks[1].strip().strip('"').strip("'").lower()
            if self.is_denied(target):
                return False, (
                    f"alvo explicitamente NAO autorizado (denylist): '{target}'")
            if not self.contains_host(target):
                return False, f"alvo fora do escopo: '{target}'"
            return True, ""
        if first in JSON_PARAMS_SCOPE_TOOLS:
            brace_idx = text.find("{")
            head = text if brace_idx == -1 else text[:brace_idx]
            tail = "" if brace_idx == -1 else text[brace_idx:]
            hosts = self._extract_hosts(head)
            for m in _URL_RE.finditer(tail):
                host = urlparse(m.group(0)).hostname or ""
                if host:
                    hosts.append(host)
            for h in hosts:
                if self.is_denied(h):
                    return False, (
                        f"alvo explicitamente NAO autorizado (denylist): '{h}'")
                if not self.contains_host(h):
                    return False, f"alvo fora do escopo: '{h}'"
            return True, ""
        if first in LOCAL_FILE_TOOLS:
            for m in _URL_RE.finditer(text):
                host = urlparse(m.group(0)).hostname or ""
                if not host:
                    continue
                if self.is_denied(host):
                    return False, (
                        f"alvo explicitamente NAO autorizado (denylist): '{host}'")
                if not self.contains_host(host):
                    return False, f"alvo fora do escopo: '{host}'"
            return True, ""
        if first in NATIVE_LOCAL_ARTIFACT_TOOLS:
            # mesma logica de LOCAL_FILE_TOOLS: so URLs explicitas contam
            # como alvo de rede; o caminho do artefato nunca e extraido
            # como dominio (mesmo com nome tipo 'policy.json').
            for m in _URL_RE.finditer(text):
                host = urlparse(m.group(0)).hostname or ""
                if not host:
                    continue
                if self.is_denied(host):
                    return False, (
                        f"alvo explicitamente NAO autorizado (denylist): '{host}'")
                if not self.contains_host(host):
                    return False, f"alvo fora do escopo: '{host}'"
            return True, ""
        hosts = self._extract_hosts(command)
        for h in hosts:
            if self.is_denied(h):
                return False, f"alvo explicitamente NAO autorizado (denylist): '{h}'"
            if not self.contains_host(h):
                return False, f"alvo fora do escopo: '{h}'"
        return True, ""

    def _extract_hosts(self, command: str) -> List[str]:
        found: List[str] = []
        for m in _URL_RE.finditer(command):
            url = m.group(0)
            host = urlparse(url).hostname
            if host:
                found.append(host)
        cmd_no_urls = _URL_RE.sub(" ", command)
        for m in _IPV4_RE.finditer(cmd_no_urls):
            found.append(m.group(0))
        for m in _DOMAIN_RE.finditer(cmd_no_urls):
            candidate = m.group(0).lower()
            ext = candidate.rsplit(".", 1)[-1]
            if ext in _SCRIPT_EXTENSIONS:
                continue  # nome de script, nao e um alvo de rede
            found.append(candidate)
        # dedup preservando ordem
        seen, out = set(), []
        for h in found:
            if h not in seen:
                seen.add(h)
                out.append(h)
        return out
