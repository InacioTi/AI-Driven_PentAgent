"""
pentagent.tools.spec - Camada de ferramentas TIPADAS (Fase 3).

Objetivo: eliminar as falhas "Type A" (guia errado, flags erradas, parse ruim)
substituindo o shell generico por interfaces com SCHEMA EXPLICITO.

Cada ferramenta e descrita por um ``ToolSpec``:
  name           - identificador usado no JSON do executor
  summary        - descricao curta injetada no catalogo
  risk           - "safe" | "caution" (o Guard continua sendo a fonte final)
  params         - lista de ``ParamSpec`` (schema + validacao)
  build(params)  - valida e monta o COMANDO canonico (string, vai pelo Guard)
  parse(output)  - extrai saida ESTRUTURADA (dict) para a memoria (Fase 4)
  pre/postconditions - pre-requisitos e garantias documentadas

Design: o executor pode propor uma chamada estruturada
``{"tool": "nmap_scan", "params": {...}}`` OU a forma legada de string
``{"tool": "nmap", "command": "nmap -sS ..."}``. No primeiro caso os argumentos
sao validados ANTES de montar o comando; no segundo mantem-se a
retrocompatibilidade (o Guard segue avaliando a string).
"""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from pentagent.tools.cloud import (
    parse_cloud_s3_probe, parse_cloud_azure_blob_probe,
    parse_cloud_gcs_probe,
)
from pentagent.tools.identity import (
    parse_cloud_aad_tenant_probe, parse_cloud_aad_user_probe,
)
from pentagent.tools.ad_ldap import parse_ad_ldap_probe
from pentagent.tools.iam_lint import parse_cloud_iam_policy_lint
from pentagent.tools.recon import parse_bbot_run
from pentagent.tools.fuzz import parse_inject_fuzz
from pentagent.tools.http import parse_cors_probe
from pentagent.tools.useragent import user_agent


class ToolValidationError(ValueError):
    """Argumento invalido/ausente para uma ferramenta tipada."""


# --------------------------------------------------------------------------- #
# Schema de parametros
@dataclass
class ParamSpec:
    """Especificacao de UM parametro de ferramenta.

    kind: "str" | "int" | "bool" | "choice" | "json"
    """
    name: str
    kind: str = "str"
    required: bool = True
    default: Any = None
    choices: tuple = ()
    pattern: str = ""
    minimum: Optional[int] = None
    maximum: Optional[int] = None
    help: str = ""

    def coerce(self, value: Any) -> Any:
        """Valida e normaliza um valor bruto conforme o schema."""
        if self.kind == "str":
            if not isinstance(value, str):
                raise ToolValidationError(f"{self.name}: esperado string")
            v = value.strip()
            if self.pattern and not re.search(self.pattern, v):
                raise ToolValidationError(
                    f"{self.name}: valor '{v}' nao casa com {self.pattern}")
            if not v and self.required:
                raise ToolValidationError(f"{self.name}: string vazia")
            return v
        if self.kind == "int":
            try:
                v = int(value)
            except (TypeError, ValueError):
                raise ToolValidationError(f"{self.name}: esperado inteiro")
            if self.minimum is not None and v < self.minimum:
                raise ToolValidationError(f"{self.name}: {v} < minimo {self.minimum}")
            if self.maximum is not None and v > self.maximum:
                raise ToolValidationError(f"{self.name}: {v} > maximo {self.maximum}")
            return v
        if self.kind == "bool":
            if isinstance(value, bool):
                return value
            if isinstance(value, str) and value.strip().lower() in (
                    "true", "1", "yes", "sim", "s"):
                return True
            if isinstance(value, str) and value.strip().lower() in (
                    "false", "0", "no", "nao", "n"):
                return False
            raise ToolValidationError(f"{self.name}: esperado booleano")
        if self.kind == "choice":
            v = str(value).strip().lower()
            if v not in self.choices:
                raise ToolValidationError(
                    f"{self.name}: '{value}' invalido; use {list(self.choices)}")
            return v
        if self.kind == "json":
            if isinstance(value, (dict, list)):
                return value
            try:
                return json.loads(value)
            except (TypeError, ValueError):
                raise ToolValidationError(f"{self.name}: JSON invalido")
        raise ToolValidationError(f"{self.name}: kind desconhecido {self.kind}")


# --------------------------------------------------------------------------- #
NOISE_LEVELS = ("quiet", "moderate", "loud")
NOISE_ORDER = {"quiet": 0, "moderate": 1, "loud": 2}


@dataclass
class ToolSpec:
    name: str
    summary: str
    risk: str  # "safe" | "caution"
    params: List[ParamSpec]
    build: Callable[[Dict[str, Any]], str]
    # Fase 14 / P1.3: montador de ARGV (lista de argumentos) para execucao SEM
    # shell (``subprocess`` com ``shell=False``). Quando presente, o dispatch
    # executa por esta lista - eliminando concatenacao de string interpretavel
    # pelo shell. ``build`` continua sendo a fonte do comando CANONICO (string
    # avaliada pelo Guard e registrada na auditoria).
    build_argv: Optional[Callable[[Dict[str, Any]], List[str]]] = None
    parse: Callable[[str], Dict[str, Any]] = field(
        default=lambda out: {"raw": out})
    example: str = ""
    preconditions: str = ""
    postconditions: str = ""
    # Fase 11: pegada (ruido) da ferramenta em relacao a deteccao/IDS.
    # quiet    - leitura passiva/no-op (retrieval offline, probe simples)
    # moderate - varredura/enumeracao/autenticacao (gera logs)
    # loud     - intrusivo/injetante (sqlmap, brute force): alta deteccao
    noise: str = "moderate"

    # ------------------------------------------------------------------ #
    def validate(self, params: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        """Valida ``params`` contra o schema e devolve o dict normalizado."""
        params = dict(params or {})
        known = {p.name for p in self.params}
        for k in params:
            if k not in known:
                raise ToolValidationError(
                    f"{self.name}: parametro desconhecido '{k}' "
                    f"(validos: {sorted(known)})")
        out: Dict[str, Any] = {}
        for p in self.params:
            if p.name in params and params[p.name] is not None:
                out[p.name] = p.coerce(params[p.name])
            elif p.default is not None:
                out[p.name] = p.default
            elif p.required:
                raise ToolValidationError(
                    f"{self.name}: parametro obrigatorio ausente '{p.name}'")
        return out

    def build_command(self, params: Optional[Dict[str, Any]]) -> str:
        """Valida e monta o comando canonico (string que passa pelo Guard)."""
        return self.build(self.validate(params))

    def argv(self, params: Optional[Dict[str, Any]]) -> Optional[List[str]]:
        """Valida e monta o ARGV (shell=False) ou None se a spec nao o define."""
        if self.build_argv is None:
            return None
        return list(self.build_argv(self.validate(params)))

    def schema_text(self) -> str:
        """Descricao do schema para o catalogo (nome, tipo, obrigatoriedade)."""
        parts = []
        for p in self.params:
            opt = "" if p.required else "?"
            if p.kind == "choice":
                t = "|".join(p.choices)
            else:
                t = p.kind
            parts.append(f"{p.name}{opt}:{t}")
        return f"{self.name}({', '.join(parts)})"


# --------------------------------------------------------------------------- #
# Parsers estruturados
def parse_nmap_xml(output: str) -> Dict[str, Any]:
    """Extrai hosts/portas/servicos do bloco XML do nmap (-oX -)."""
    m = re.search(r"<nmaprun.*?</nmaprun>", output or "", re.S)
    if not m:
        return {"hosts": [], "ok": False, "reason": "sem XML nmap na saida"}
    try:
        root = ET.fromstring(m.group(0))
    except ET.ParseError as e:
        return {"hosts": [], "ok": False, "reason": f"XML invalido: {e}"}
    hosts = []
    for h in root.findall("host"):
        addr = h.find("address")
        ports = []
        for p in h.findall("./ports/port"):
            svc = p.find("service")
            ports.append({
                "port": int(p.get("portid", "0")),
                "proto": p.get("protocol", ""),
                "state": (p.find("state").get("state")
                          if p.find("state") is not None else ""),
                "service": (svc.get("name") if svc is not None else ""),
                "version": ((" ".join(filter(None, [
                    (svc.get("product") if svc is not None else ""),
                    (svc.get("version") if svc is not None else "")])).strip())
                    if svc is not None else ""),
            })
        hosts.append({"address": (addr.get("addr") if addr is not None else ""),
                      "ports": ports})
    return {"hosts": hosts, "ok": True}


def parse_http_probe(text: str) -> Dict[str, Any]:
    """Estrutura a tabela do http_probe: url -> status/server/len/title."""
    urls = []
    for line in (text or "").splitlines():
        m = re.match(r"^(https?://\S+)\s*->\s*HTTP\s+(\d+)", line)
        if m:
            urls.append({"url": m.group(1), "status": int(m.group(2)),
                         "line": line.strip()})
    return {"urls": urls, "ok": bool(urls)}


def parse_http_request(text: str) -> Dict[str, Any]:
    """Estrutura a resposta do http_request (linha 'HTTP <code> ...')."""
    m = re.search(r"HTTP\s+(\d{3})", text or "")
    status = int(m.group(1)) if m else None
    return {"status": status, "raw": text or ""}


def parse_header_probe(text: str) -> Dict[str, Any]:
    """Estrutura o relatorio do header_probe: ausentes/presentes + cookies."""
    ausentes, presentes = [], []
    for line in (text or "").splitlines():
        line = line.strip()
        if line.startswith("AUSENTE:"):
            ausentes.append(line.split(":", 1)[1].strip())
        elif line.startswith("presente:"):
            presentes.append(line.split(":", 1)[1].split("=")[0].strip())
    m = re.search(r"HTTP\s+(\d{3})", text or "")
    status = int(m.group(1)) if m else None
    return {"status": status, "ausentes": ausentes, "presentes": presentes,
            "ok": status is not None}


def parse_form_probe(text: str) -> Dict[str, Any]:
    """Estrutura o relatorio do form_probe: contagem de forms/campos sensiveis."""
    m = re.search(r"HTTP\s+(\d{3})", text or "")
    status = int(m.group(1)) if m else None
    forms = len(re.findall(r"^formulario \d+:", text or "", re.MULTILINE))
    return {"status": status, "forms": forms,
            "hidden_fields": (text or "").count("possivel mass assignment"),
            "file_fields": (text or "").count("upload de arquivo"),
            "csrf_tokens": (text or "").count("possivel token anti-CSRF"),
            "ok": status is not None}


def parse_dir_fuzz(text: str) -> Dict[str, Any]:
    """Extrai os caminhos encontrados pelo dirfuzz (linhas com '['+status)."""
    found = []
    for line in (text or "").splitlines():
        m = re.search(r"(https?://\S+)\s*(?:->)?\s*\[?(\d{3})", line)
        if m:
            found.append({"url": m.group(1), "status": int(m.group(2))})
    return {"found": found, "count": len(found)}


# --------------------------------------------------------------------------- #
# Builders (montam o COMANDO canonico)
def _b_http_request(p: Dict[str, Any]) -> str:
    base = f"http_request {p['method']} {p['url']}"
    opts = {}
    if p.get("headers"):
        opts["headers"] = p["headers"]
    if p.get("body"):
        opts["body"] = p["body"]
    if p.get("follow"):
        opts["follow"] = True
    if opts:
        base += " " + json.dumps(opts, ensure_ascii=False)
    return base


def _b_http_probe(p: Dict[str, Any]) -> str:
    return "http_probe " + " ".join(p["urls"])


def _b_header_probe(p: Dict[str, Any]) -> str:
    return f"header_probe {p['url']}"


def _b_form_probe(p: Dict[str, Any]) -> str:
    return f"form_probe {p['url']}"


def _b_cors_probe(p: Dict[str, Any]) -> str:
    return f"cors_probe {p['url']}"


def _b_inject_fuzz(p: Dict[str, Any]) -> str:
    """Monta 'inject_fuzz <url> [--param N] [--category C1,C2] [--payload-file F]'."""
    cmd = f"inject_fuzz {p['url']}"
    if p.get("param"):
        cmd += f" --param {p['param']}"
    if p.get("category"):
        cmd += f" --category {p['category']}"
    if p.get("payload_file"):
        cmd += f' --payload-file "{p["payload_file"]}"'
    if p.get("max_payloads"):
        cmd += f" --max-payloads {int(p['max_payloads'])}"
    return cmd


def _b_dir_fuzz(p: Dict[str, Any]) -> str:
    cmd = f"dirfuzz {p['base']}"
    if p.get("threads"):
        cmd += f" --threads {p['threads']}"
    if p.get("wordlist"):
        cmd += f' --wordlist "{resolve_wordlist(p["wordlist"])}"'
    return cmd


def _b_nmap_scan(p: Dict[str, Any]) -> str:
    profile = p.get("profile", "safe")
    host = p["host"]
    if profile == "full":
        flags = "-Pn -sT -sV -p-"
    elif profile == "syn":
        flags = f"-Pn -sS -p {p.get('ports', '1-1000')}"
    else:  # safe
        flags = f"-Pn -sT -sV -p {p.get('ports', '1-1000')}"
    # -oX - emite o bloco XML no stdout (parseado depois)
    return f"nmap {flags} -oX - {host}"


def _b_search_exploit(p: Dict[str, Any]) -> str:
    query = str(p.get("query", "")).replace('"', "'").strip()
    cmd = f'search_exploit "{query}"'
    if p.get("k"):
        cmd += f" --k {p['k']}"
    return cmd


def parse_search_exploit(text: str) -> Dict[str, Any]:
    """Parser do search_exploit: extrai ids/fontes citados (Fase 5)."""
    from pentagent.knowledge.rag import parse_results  # lazy: evita ciclo
    return parse_results(text)


def _b_auth_login(p: Dict[str, Any]) -> str:
    """Monta 'auth_login <url> [--user-field F] [--pass-field F] --user U --pass P'."""
    def q(v: Any) -> str:
        return '"' + str(v).replace('"', "'") + '"'

    cmd = f"auth_login {q(p['url'])}"
    if p.get("user_field"):
        cmd += f" --user-field {p['user_field']}"
    if p.get("pass_field"):
        cmd += f" --pass-field {p['pass_field']}"
    cmd += f" --user {q(p['username'])} --pass {q(p['password'])}"
    if p.get("check"):
        cmd += f" --check {q(p['check'])}"
    return cmd


def _b_cloud_s3_probe(p: Dict[str, Any]) -> str:
    """Monta 'cloud_s3_probe <bucket> [--region R] [--max-keys N]'."""
    cmd = f"cloud_s3_probe {p['bucket']}"
    if p.get("region"):
        cmd += f" --region {p['region']}"
    if p.get("max_keys"):
        cmd += f" --max-keys {p['max_keys']}"
    return cmd


def _b_cloud_azure_blob_probe(p: Dict[str, Any]) -> str:
    """Monta 'cloud_azure_blob_probe <account>/<container> [--max-results N]'."""
    cmd = f"cloud_azure_blob_probe {p['account']}/{p['container']}"
    if p.get("max_results"):
        cmd += f" --max-results {p['max_results']}"
    return cmd


def _b_cloud_gcs_probe(p: Dict[str, Any]) -> str:
    """Monta 'cloud_gcs_probe <bucket> [--max-keys N]'."""
    cmd = f"cloud_gcs_probe {p['bucket']}"
    if p.get("max_keys"):
        cmd += f" --max-keys {p['max_keys']}"
    return cmd


def _b_cloud_aad_tenant_probe(p: Dict[str, Any]) -> str:
    """Monta 'cloud_aad_tenant_probe <dominio>'."""
    return f"cloud_aad_tenant_probe {p['domain']}"


def _b_cloud_aad_user_probe(p: Dict[str, Any]) -> str:
    """Monta 'cloud_aad_user_probe <email>'."""
    return f"cloud_aad_user_probe {p['email']}"


def _b_ad_ldap_probe(p: Dict[str, Any]) -> str:
    """Monta 'ad_ldap_probe <host[:porta]> [--ssl] [--base-dn DN]'."""
    cmd = f"ad_ldap_probe {p['host']}"
    if p.get("ssl"):
        cmd += " --ssl"
    if p.get("base_dn"):
        cmd += f' --base-dn "{p["base_dn"]}"'
    return cmd


def _b_cloud_iam_policy_lint(p: Dict[str, Any]) -> str:
    """Monta 'cloud_iam_policy_lint <path>' - path validado como artefato local."""
    return f"cloud_iam_policy_lint {_bin_quote(resolve_artifact(p['path']))}"


def _b_bbot_run(p: Dict[str, Any]) -> str:
    """Monta 'bbot_run <target> [--flags F1,F2] [--modules M1,M2]'."""
    cmd = f"bbot_run {p['target']}"
    if p.get("flags"):
        cmd += f" --flags {p['flags']}"
    if p.get("modules"):
        cmd += f" --modules {p['modules']}"
    return cmd


def parse_auth_login(text: str) -> Dict[str, Any]:
    """Parser do auth_login: url, usuario, cookies, veredito (Fase 6)."""
    from pentagent.tools.auth import parse_auth_login as _p  # lazy: evita ciclo
    return _p(text)


def _b_browser(p: Dict[str, Any]) -> str:
    """Monta 'browser <url> [--wait ms]' (render de SPA)."""
    def q(v: Any) -> str:
        return '"' + str(v).replace('"', "'") + '"'

    cmd = f"browser {q(p['url'])}"
    if p.get("wait_ms"):
        cmd += f" --wait {int(p['wait_ms'])}"
    return cmd


def parse_browser(text: str) -> Dict[str, Any]:
    """Parser do browser: status, titulo e rotas de API (Fase 6)."""
    from pentagent.tools.browser import parse_browser as _p  # lazy: evita ciclo
    return _p(text)


def _b_browser_login(p: Dict[str, Any]) -> str:
    """Monta 'browser_login <url> --user U --pass P [--check URL]'."""
    def q(v: Any) -> str:
        return '"' + str(v).replace('"', "'") + '"'

    cmd = f"browser_login {q(p['url'])}"
    for src, flag in (("user_selector", "--user-selector"),
                      ("pass_selector", "--pass-selector"),
                      ("submit_selector", "--submit-selector")):
        if p.get(src):
            cmd += f" {flag} {q(p[src])}"
    cmd += f" --user {q(p['username'])} --pass {q(p['password'])}"
    if p.get("check"):
        cmd += f" --check {q(p['check'])}"
    return cmd


def parse_browser_login(text: str) -> Dict[str, Any]:
    """Parser do browser_login: url, usuario, cookies, veredito (Fase 6)."""
    from pentagent.tools.browser import parse_browser_login as _p  # lazy
    return _p(text)


def _b_burp_mcp(p: Dict[str, Any]) -> str:
    """Monta 'burp_mcp action=<acao> [chave=valor ...]' (Fase 14 / P4.3).

    O cliente MCP do Burp e NATIVO (fala JSON-RPC por stdio); a string canonica
    carrega a acao e os parametros para o Guard/auditoria e para o dispatch.
    """
    action = str(p.get("action") or "issues")
    cmd = f"burp_mcp action={action}"
    for key in ("target", "port", "https", "regex", "limit"):
        val = p.get(key)
        if val is None or val == "" or val is False:
            continue
        cmd += f" {key}={val}"
    if p.get("content"):
        # requisicao HTTP crua: preserva quebras de linha escapando-as, para
        # nao quebrar o tokenizador key=value do cliente.
        safe = str(p["content"]).replace("\\", "\\\\").replace("\n", "\\n")
        cmd += f' content="{safe}"'
    return cmd


def parse_burp_mcp(text: str) -> Dict[str, Any]:
    """Parser da saida de burp_mcp (bloco 'json:' com achados/estrutura)."""
    from pentagent.tools.burp_mcp import parse_burp_mcp as _p  # lazy: ciclo
    return _p(text)


def _b_sqlmap_run(p: Dict[str, Any]) -> str:
    level = p.get("level", 1)
    technique = p.get("technique", "BEUST")
    cmd = f"sqlmap -u {p['url']} --batch --level={level} --technique={technique}"
    if p.get("param"):
        cmd += f" -p {p['param']}"
    # UA generico em vez do default "sqlmap/x.y (http://sqlmap.org)" -
    # ver pentagent/tools/useragent.py (assinatura obvia = deteccao trivial).
    cmd += f" --user-agent={_cli_quote(user_agent())}"
    return cmd


# --------------------------------------------------------------------------- #
# Fase 24-A: scanner de vulnerabilidades conhecidas via templates (Nuclei -
# https://github.com/projectdiscovery/nuclei). CAUTION por padrao (ver
# pentagent/safety/guard.py): os templates da comunidade incluem checagens de
# CVE que enviam payloads ativos contra o alvo, nao e so leitura passiva.
# Requer o binario `nuclei` no PATH (ex.: `go install .../nuclei@latest` ou
# release oficial) - o projeto NUNCA baixa/atualiza templates por conta
# propria (sem flag de update automatico), evitando rede nao solicitada.
def _b_nuclei_run(p: Dict[str, Any]) -> str:
    """Monta 'nuclei -u <url> -jsonl -silent -H "User-Agent: ..." [-tags T]
    [-severity S] [-rl N]'."""
    # UA generico em vez do default "Go-http-client/1.1" do Go - ver
    # pentagent/tools/useragent.py (NAO muda o fingerprint TLS/JA4 do
    # handshake, que vem da pilha crypto/tls embutida no binario).
    cmd = (f"nuclei -u {_cli_quote(p['url'])} -jsonl -silent "
          f"-H {_cli_quote('User-Agent: ' + user_agent())}")
    if p.get("tags"):
        cmd += f" -tags {p['tags']}"
    if p.get("severity"):
        cmd += f" -severity {p['severity']}"
    if p.get("rate_limit"):
        cmd += f" -rl {int(p['rate_limit'])}"
    return cmd


# --------------------------------------------------------------------------- #
# Fase 13: enumeracao de conteudo com ferramentas de MERCADO (dirsearch,
# feroxbuster) + wordlists externas (SecLists). Ambas sao executadas no host via
# shell (como o nmap): o build monta o comando canonico, o Guard avalia e o
# dispatch cai em run_shell porque o primeiro token nao e um ToolSpec nativo.
def _cli_quote(v: Any) -> str:
    """Aspas duplas para argumentos de CLI (sem quebra de aspas internas)."""
    return '"' + str(v).replace('"', "'") + '"'


def _b_dirsearch_run(p: Dict[str, Any]) -> str:
    """Monta 'dirsearch -u <url> --format=plain --no-color -q --user-agent=UA
    [-w WL] [-e EXT] [-t N]'."""
    cmd = (f"dirsearch -u {_cli_quote(p['url'])} --format=plain --no-color -q "
          f"--user-agent={_cli_quote(user_agent())}")
    if p.get("wordlist"):
        cmd += f" -w {_cli_quote(resolve_wordlist(p['wordlist']))}"
    if p.get("extensions"):
        cmd += f" -e {p['extensions']}"
    if p.get("threads"):
        cmd += f" -t {int(p['threads'])}"
    return cmd


def _b_feroxbuster_run(p: Dict[str, Any]) -> str:
    """Monta 'feroxbuster -u <url> --no-state --quiet -a UA [-w WL] [-x EXT]
    [-t N]'."""
    cmd = (f"feroxbuster -u {_cli_quote(p['url'])} --no-state --quiet "
          f"-a {_cli_quote(user_agent())}")
    if p.get("wordlist"):
        cmd += f" -w {_cli_quote(resolve_wordlist(p['wordlist']))}"
    if p.get("extensions"):
        cmd += f" -x {p['extensions']}"
    if p.get("threads"):
        cmd += f" -t {int(p['threads'])}"
    return cmd


_DIRSEARCH_LINE_RE = re.compile(
    r"^\s*(?:\[[^\]]*\]\s*)?(\d{3})\s+-\s+(\S+)\s+-\s+(\S+)(?:\s+->\s+(\S+))?\s*$")


def parse_dirsearch(text: str) -> Dict[str, Any]:
    """Parser TOLERANTE do dirsearch (formato plain: '200 - 123B - /admin/').

    Ignora cabecalhos/avisos e devolve os achados estruturados.
    """
    found: List[Dict[str, Any]] = []
    for line in (text or "").splitlines():
        m = _DIRSEARCH_LINE_RE.match(line)
        if not m:
            continue
        item: Dict[str, Any] = {"status": int(m.group(1)), "size": m.group(2),
                                "path": m.group(3)}
        if m.group(4):
            item["redirect"] = m.group(4)
        found.append(item)
    return {"found": found, "count": len(found), "ok": bool(found)}


def parse_feroxbuster(text: str) -> Dict[str, Any]:
    """Parser TOLERANTE do feroxbuster ('200 GET 12l 34w 56c http://...').

    Aceita tambem a linha com redirecionamento ('... => http://...').
    """
    found: List[Dict[str, Any]] = []
    for line in (text or "").splitlines():
        m = re.match(r"^\s*(\d{3})\s+[A-Z]+\s+", line)
        if not m:
            continue
        rest = line[m.end():]
        redirect = ""
        if "=>" in rest:
            rest, redirect = rest.split("=>", 1)
            redirect = redirect.strip()
        um = re.search(r"(https?://\S+)", rest)
        if not um:
            continue
        item = {"status": int(m.group(1)), "url": um.group(1)}
        if redirect:
            item["redirect"] = redirect
        found.append(item)
    return {"found": found, "count": len(found), "ok": bool(found)}


def parse_nuclei_run(text: str) -> Dict[str, Any]:
    """Parser do nuclei em modo '-jsonl' (um objeto JSON por linha).

    TOLERANTE: linha que nao e JSON valido (banner/aviso que escapou do
    '-silent') e ignorada, nunca derruba o parse. Cada achado vira
    {template_id, name, severity, matched_at}; vulnerabilidade nao
    confirmada pelo Verifier continua sendo so um INDICIO, igual a
    qualquer outra ferramenta de scan.
    """
    found: List[Dict[str, Any]] = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if not isinstance(ev, dict):
            continue
        info = ev.get("info") if isinstance(ev.get("info"), dict) else {}
        item = {
            "template_id": str(ev.get("template-id") or ev.get("template_id") or ""),
            "name": str(info.get("name") or ""),
            "severity": str(info.get("severity") or ""),
            "matched_at": str(ev.get("matched-at") or ev.get("host") or ""),
        }
        if item["template_id"] or item["matched_at"]:
            found.append(item)
    return {"found": found, "count": len(found), "ok": bool(found)}


# --------------------------------------------------------------------------- #
# Fase 12: analise de artefatos LOCAIS (binarios).
#
# Alvo de um teste de binario NAO e um host de rede, e sim um ARQUIVO local
# fornecido pelo operador. Para nao confundir o escopo (que extrai dominios dos
# comandos, e um arquivo como 'app.exe' parece um dominio), o Guard trata estes
# comandos como "local tools" (ver safety/scope.py). Ainda assim, cada ferramenta
# confere que o caminho EXISTE e, se PENTAGENT_ARTIFACTS_DIR estiver definido,
# que o arquivo esta DENTRO dessa pasta autorizada de artefatos.
_ARTIFACT_ROOTS_ENV = "PENTAGENT_ARTIFACTS_DIR"
_ARTIFACT_PATH_PATTERN = r"^[^;|&`$\n\r<>]+$"   # proibe metacaracteres de shell


def resolve_artifact(path: str) -> str:
    """Valida um caminho de artefato local (existe + dentro da raiz autorizada).

    Deterministico: nunca executa nada, apenas checa o sistema de arquivos.
    """
    import os
    p = (path or "").strip().strip('"').strip("'")
    if not p:
        raise ToolValidationError("path: caminho vazio")
    ap = os.path.abspath(os.path.expanduser(p))
    root = os.environ.get(_ARTIFACT_ROOTS_ENV, "").strip()
    if root:
        root_abs = os.path.abspath(os.path.expanduser(root))
        try:
            inside = os.path.commonpath([ap, root_abs]) == root_abs
        except ValueError:
            inside = False
        if not inside:
            raise ToolValidationError(
                f"path: '{p}' fora da pasta autorizada de artefatos "
                f"({_ARTIFACT_ROOTS_ENV}={root})")
    if not os.path.isfile(ap):
        raise ToolValidationError(f"path: arquivo nao encontrado: '{p}'")
    return p


# --------------------------------------------------------------------------- #
# Fase 13: WORDLISTS externas (SecLists etc).
#
# As ferramentas de enumeracao de conteudo (dirsearch/feroxbuster e o dirfuzz
# nativo) aceitam uma wordlist de arquivo, alem da lista embutida. O caminho e
# resolvido por nome (dentro de PENTAGENT_WORDLISTS_DIR) ou por caminho direto.
# Mesma postura do resolve_artifact: nenhuma execucao, apenas checagem de
# arquivo + bloqueio de metacaracteres de shell + allowlist opcional por pasta.
_WORDLISTS_ENV = "PENTAGENT_WORDLISTS_DIR"
_WORDLIST_PATH_PATTERN = r"^[^;|&`$\n\r<>]+$"   # metacaracteres de shell proibidos
_WORDLIST_METACHARS_RE = re.compile(r"[;|&`$\n\r<>]")


def _check_wordlist_root(path: str) -> None:
    """Se PENTAGENT_WORDLISTS_DIR existir, exige que `path` esteja dentro dela."""
    import os
    root = os.environ.get(_WORDLISTS_ENV, "").strip()
    if not root:
        return
    root_abs = os.path.abspath(os.path.expanduser(root))
    ap = os.path.abspath(os.path.expanduser(path))
    try:
        inside = os.path.commonpath([ap, root_abs]) == root_abs
    except ValueError:
        inside = False
    if not inside:
        raise ToolValidationError(
            f"wordlist: '{path}' fora da pasta autorizada de wordlists "
            f"({_WORDLISTS_ENV}={root})")


def resolve_wordlist(name_or_path: str) -> str:
    """Resolve o nome/caminho de uma wordlist para um arquivo existente.

    Aceita tanto um nome simples (ex: ``common.txt``, procurado dentro de
    ``PENTAGENT_WORDLISTS_DIR``) quanto um caminho. Rejeita metacaracteres de
    shell e, se a pasta autorizada estiver definida, caminhos fora dela.
    Nunca executa nada: apenas consulta o sistema de arquivos.
    """
    import os
    raw = (name_or_path or "").strip().strip('"').strip("'")
    if not raw:
        raise ToolValidationError("wordlist: caminho vazio")
    if _WORDLIST_METACHARS_RE.search(raw):
        raise ToolValidationError(
            f"wordlist: metacaracteres de shell proibidos em '{name_or_path}'")
    root = os.environ.get(_WORDLISTS_ENV, "").strip()
    candidates: List[str] = []
    if root:
        candidates.append(os.path.join(os.path.expanduser(root), raw))
    if root or os.path.isabs(raw) or "/" in raw or "\\" in raw:
        candidates.append(os.path.expanduser(raw))
    else:
        candidates.append(raw)
    for cand in candidates:
        if not os.path.isfile(cand):
            continue
        _check_wordlist_root(cand)
        return os.path.abspath(cand)
    raise ToolValidationError(f"wordlist: arquivo nao encontrado: '{name_or_path}'")


def load_wordlist(path: str, max_lines: int = 200_000) -> List[str]:
    """Le uma wordlist (uma entrada por linha), ignorando vazias e comentarios.

    Deterministico e offline. Retorna no maximo ``max_lines`` entradas para
    manter o consumo de memoria/rede previsivel.
    """
    import os
    p = (path or "").strip().strip('"').strip("'")
    if not p:
        raise ToolValidationError("wordlist: caminho vazio")
    if _WORDLIST_METACHARS_RE.search(p):
        raise ToolValidationError(
            f"wordlist: metacaracteres de shell proibidos em '{path}'")
    if not os.path.isfile(p):
        raise ToolValidationError(f"wordlist: arquivo nao encontrado: '{path}'")
    _check_wordlist_root(p)
    entries: List[str] = []
    with open(p, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            v = line.strip()
            if not v or v.startswith("#"):
                continue
            entries.append(v)
            if len(entries) >= max_lines:
                break
    return entries


def parse_bin_info(text: str) -> Dict[str, Any]:
    """Extrai o tipo de arquivo reportado por `file`/`readelf`."""
    first = next((ln.strip() for ln in (text or "").splitlines() if ln.strip()), "")
    return {"file_type": first, "raw": text}


def parse_bin_strings(text: str) -> Dict[str, Any]:
    """Lista strings e destaca as com indicio de segredo/URL/caminho."""
    import re as _re
    lines = [ln.rstrip() for ln in (text or "").splitlines() if ln.strip()]
    interesting = [ln for ln in lines if _re.search(
        r"(?i)(https?://|password|passwd|secret|token|api[_-]?key|/etc/|\\Users\\|"
        r"admin|flag\{|AKIA[0-9A-Z]{16})", ln)]
    return {"count": len(lines), "interesting": interesting[:50], "raw": text}


def parse_bin_disasm(text: str) -> Dict[str, Any]:
    """Resume a desmontagem (contagem de instrucoes e chamadas notaveis)."""
    import re as _re
    lines = (text or "").splitlines()
    calls = [ln.strip() for ln in lines if _re.search(
        r"\b(call|jmp)\b", ln)]
    suspicious = [ln for ln in lines if _re.search(
        r"(?i)(system|execve|strcpy|sprintf|gets|mprotect)", ln)]
    return {"lines": len(lines), "calls": calls[:50],
            "suspicious": suspicious[:40], "raw": text}


def parse_bin_checksec(text: str) -> Dict[str, Any]:
    """Extrai as mitigacoes do checksec (RELRO/Canary/NX/PIE)."""
    import re as _re
    flags: Dict[str, Any] = {}
    for key in ("RELRO", "Canary", "NX", "PIE"):
        m = _re.search(rf"{key}:\s*(\S+)", text or "")
        if m:
            flags[key] = m.group(1)
    hardened = sum(1 for v in flags.values() if str(v).lower() not in
                   ("no", "disabled", "false"))
    return {"mitigations": flags, "hardened_count": hardened, "raw": text}


def _bin_quote(p: str) -> str:
    """Aspas simples para o caminho (sem metacaracteres; ja validado)."""
    return "'" + p + "'"


def _b_bin_info(p: Dict[str, Any]) -> str:
    return f"file -b {_bin_quote(resolve_artifact(p['path']))}"


def _b_bin_strings(p: Dict[str, Any]) -> str:
    n = p.get("min_len", 6)
    return f"strings -n {n} {_bin_quote(resolve_artifact(p['path']))}"


def _b_bin_symbols(p: Dict[str, Any]) -> str:
    pth = resolve_artifact(p["path"])
    if p.get("extern"):
        return f"nm -C -D {_bin_quote(pth)}"
    return f"nm -C {_bin_quote(pth)}"


def _b_bin_disasm(p: Dict[str, Any]) -> str:
    pth = resolve_artifact(p["path"])
    section = p.get("section", "")
    if section:
        return f"objdump -d -M intel -j {section} {_bin_quote(pth)}"
    return f"objdump -d -M intel {_bin_quote(pth)}"


def _b_bin_harden(p: Dict[str, Any]) -> str:
    return f"checksec --file={_bin_quote(resolve_artifact(p['path']))}"


def _b_bin_debug(p: Dict[str, Any]) -> str:
    """GDB em lote (dinamico; CAUTION - executa o artefato)."""
    pth = resolve_artifact(p["path"])
    cmds = p.get("args") or 'info functions; info registers; quit'
    return (f"gdb --batch --quiet -ex {_bin_quote(cmds)} "
            f"{_bin_quote(pth)}")


def _b_bin_xrefs(p: Dict[str, Any]) -> str:
    pth = resolve_artifact(p["path"])
    return f"objdump -R {_bin_quote(pth)}"


# --------------------------------------------------------------------------- #
# Fase 14 / P1.3: montadores de ARGV (execucao SEM shell).
#
# Cada funcao devolve a MESMA operacao que o ``build`` correspondente, porem
# como lista de argumentos ja separados. Assim nao ha concatenacao de string
# interpretavel pelo shell: metacaracteres num valor validado continuam sendo
# dados inertes (o schema ja restringe os valores a padroes seguros).
def _argv_nmap_scan(p: Dict[str, Any]) -> List[str]:
    profile = p.get("profile", "safe")
    if profile == "full":
        flags = ["-Pn", "-sT", "-sV", "-p-"]
    elif profile == "syn":
        flags = ["-Pn", "-sS", "-p", p.get("ports", "1-1000")]
    else:
        flags = ["-Pn", "-sT", "-sV", "-p", p.get("ports", "1-1000")]
    return ["nmap", *flags, "-oX", "-", p["host"]]


def _argv_sqlmap_run(p: Dict[str, Any]) -> List[str]:
    argv = ["sqlmap", "-u", p["url"], "--batch",
            f"--level={p.get('level', 1)}",
            f"--technique={p.get('technique', 'BEUST')}"]
    if p.get("param"):
        argv += ["-p", p["param"]]
    argv += [f"--user-agent={user_agent()}"]
    return argv


def _argv_nuclei_run(p: Dict[str, Any]) -> List[str]:
    argv = ["nuclei", "-u", p["url"], "-jsonl", "-silent",
            "-H", "User-Agent: " + user_agent()]
    if p.get("tags"):
        argv += ["-tags", p["tags"]]
    if p.get("severity"):
        argv += ["-severity", p["severity"]]
    if p.get("rate_limit"):
        argv += ["-rl", str(int(p["rate_limit"]))]
    return argv


def _argv_dirsearch_run(p: Dict[str, Any]) -> List[str]:
    argv = ["dirsearch", "-u", p["url"], "--format=plain", "--no-color", "-q",
            f"--user-agent={user_agent()}"]
    if p.get("wordlist"):
        argv += ["-w", resolve_wordlist(p["wordlist"])]
    if p.get("extensions"):
        argv += ["-e", p["extensions"]]
    if p.get("threads"):
        argv += ["-t", str(int(p["threads"]))]
    return argv


def _argv_feroxbuster_run(p: Dict[str, Any]) -> List[str]:
    argv = ["feroxbuster", "-u", p["url"], "--no-state", "--quiet",
            "-a", user_agent()]
    if p.get("wordlist"):
        argv += ["-w", resolve_wordlist(p["wordlist"])]
    if p.get("extensions"):
        argv += ["-x", p["extensions"]]
    if p.get("threads"):
        argv += ["-t", str(int(p["threads"]))]
    return argv


def _argv_bin_info(p: Dict[str, Any]) -> List[str]:
    return ["file", "-b", resolve_artifact(p["path"])]


def _argv_bin_strings(p: Dict[str, Any]) -> List[str]:
    return ["strings", "-n", str(p.get("min_len", 6)),
            resolve_artifact(p["path"])]


def _argv_bin_symbols(p: Dict[str, Any]) -> List[str]:
    argv = ["nm", "-C"]
    if p.get("extern"):
        argv.append("-D")
    argv.append(resolve_artifact(p["path"]))
    return argv


def _argv_bin_disasm(p: Dict[str, Any]) -> List[str]:
    argv = ["objdump", "-d", "-M", "intel"]
    if p.get("section"):
        argv += ["-j", p["section"]]
    argv.append(resolve_artifact(p["path"]))
    return argv


def _argv_bin_xrefs(p: Dict[str, Any]) -> List[str]:
    return ["objdump", "-R", resolve_artifact(p["path"])]


def _argv_bin_harden(p: Dict[str, Any]) -> List[str]:
    return ["checksec", f"--file={resolve_artifact(p['path'])}"]


def _argv_bin_debug(p: Dict[str, Any]) -> List[str]:
    cmds = p.get("args") or "info functions; info registers; quit"
    return ["gdb", "--batch", "--quiet", "-ex", cmds,
            resolve_artifact(p["path"])]


# --------------------------------------------------------------------------- #
# Registro de ferramentas
TOOL_SPECS: Dict[str, ToolSpec] = {
    "http_request": ToolSpec(
        name="http_request",
        summary="Requisicao HTTP nativa (GET/HEAD/POST/PUT/DELETE) via httpx.",
        risk="safe",
        noise="quiet",
        params=[
            ParamSpec("method", "choice", choices=("get", "head", "post", "put",
                                                   "delete"), default="get"),
            ParamSpec("url", "str", pattern=r"^https?://\S+$",
                      help="URL com esquema"),
            ParamSpec("headers", "json", required=False,
                      help="dict de cabecalhos"),
            ParamSpec("body", "str", required=False),
            ParamSpec("follow", "bool", default=False),
        ],
        build=_b_http_request,
        parse=parse_http_request,
        example='{"tool":"http_request","params":{"url":"http://ALVO/api"}}',
        preconditions="URL no escopo",
        postconditions="dict {status, raw}",
    ),
    "http_probe": ToolSpec(
        name="http_probe",
        summary="Probe HTTP de uma ou mais URLs (status, servidor, titulo).",
        risk="safe",
        noise="quiet",
        params=[ParamSpec("urls", "json", help="lista de URLs")],
        build=_b_http_probe,
        parse=parse_http_probe,
        example='{"tool":"http_probe","params":{"urls":["http://ALVO"]}}',
    ),
    "header_probe": ToolSpec(
        name="header_probe",
        summary=("Analise deterministica de cabecalhos de seguranca HTTP "
                 "(HSTS/CSP/X-Frame-Options/etc) e flags de Set-Cookie."),
        risk="safe",
        noise="quiet",
        params=[ParamSpec("url", "str", pattern=r"^https?://\S+$",
                          help="URL com esquema")],
        build=_b_header_probe,
        parse=parse_header_probe,
        example='{"tool":"header_probe","params":{"url":"http://ALVO"}}',
        preconditions="URL no escopo",
        postconditions="dict {status, ausentes, presentes}",
    ),
    "form_probe": ToolSpec(
        name="form_probe",
        summary=("Extrai formularios HTML (action/method/campos) para "
                 "mapear superficie de CSRF/mass assignment/upload."),
        risk="safe",
        noise="quiet",
        params=[ParamSpec("url", "str", pattern=r"^https?://\S+$",
                          help="URL com esquema")],
        build=_b_form_probe,
        parse=parse_form_probe,
        example='{"tool":"form_probe","params":{"url":"http://ALVO/login"}}',
        preconditions="URL no escopo",
        postconditions="dict {status, forms, hidden_fields, file_fields}",
    ),
    "cors_probe": ToolSpec(
        name="cors_probe",
        summary=("Testa a politica CORS do alvo com um Origin arbitrario e "
                 "'null': detecta reflexo de Origin + Access-Control-Allow-"
                 "Credentials:true (CORS misconfig de alto impacto). "
                 "Puramente de leitura (GET), sem payload."),
        risk="safe",
        noise="quiet",
        params=[ParamSpec("url", "str", pattern=r"^https?://\S+$",
                          help="URL com esquema")],
        build=_b_cors_probe,
        parse=parse_cors_probe,
        example='{"tool":"cors_probe","params":{"url":"http://ALVO/api/dados"}}',
        preconditions="URL no escopo",
        postconditions="dict {url, achados, count, ok}",
    ),
    # -- Fase 24-B: fuzzer deterministico de injecao (SQLi/XSS/SSTI) ----- #
    "inject_fuzz": ToolSpec(
        name="inject_fuzz",
        summary=("Fuzzer de parametros para injecao (SQLi/NoSQLi/XSS/SSTI): "
                 "testa um corpus de payloads conhecidos e detecta por "
                 "ASSINATURA (erro de banco relacional/NoSQL, reflexo sem "
                 "escaping, avaliacao de template) - nunca o LLM decidindo. "
                 "CAUTION - achado e sempre INDICIO, nunca confirmacao "
                 "automatica."),
        risk="caution",
        noise="loud",
        params=[
            ParamSpec("url", "str", pattern=r"^https?://\S+$",
                      help="URL com query string (ou use 'param' p/ um novo parametro)"),
            ParamSpec("param", "str", required=False, pattern=r"^[A-Za-z0-9_]+$",
                      help="parametro especifico a fuzzar (default: todos os da query)"),
            ParamSpec("category", "str", required=False,
                      pattern=r"^[a-z,]+$",
                      help="sqli,xss,ssti,nosqli,custom (default: sqli,xss,ssti "
                           "- nosqli e opt-in, nao faz parte do default)"),
            ParamSpec("payload_file", "str", required=False,
                      pattern=_WORDLIST_PATH_PATTERN,
                      help="arquivo de payloads (1 por linha) via "
                           "PENTAGENT_WORDLISTS_DIR ou caminho - ex: listas "
                           "Fuzzing/ do SecLists"),
            ParamSpec("max_payloads", "int", required=False,
                      minimum=1, maximum=500,
                      help="limite de payloads testados (todas as categorias somadas)"),
        ],
        build=_b_inject_fuzz,
        parse=parse_inject_fuzz,
        example=('{"tool":"inject_fuzz","params":{"url":"http://ALVO/item?id=1",'
                 '"category":"sqli,xss"}}'),
        preconditions="URL no escopo; alvo autorizado a teste intrusivo",
        postconditions="dict {url, params, categories, payloads_tested, findings:[...], count}",
    ),
    "dir_fuzz": ToolSpec(
        name="dir_fuzz",
        summary=("Descoberta de diretorios/arquivos web (wordlist embutida, "
                 "opcionalmente somada a uma wordlist externa/SecLists via "
                 "PENTAGENT_WORDLISTS_DIR)."),
        risk="safe",
        noise="moderate",
        params=[
            ParamSpec("base", "str", pattern=r"^https?://\S+$"),
            ParamSpec("threads", "int", required=False, default=12,
                      minimum=1, maximum=40),
            ParamSpec("wordlist", "str", required=False,
                      pattern=_WORDLIST_PATH_PATTERN,
                      help="nome em PENTAGENT_WORDLISTS_DIR ou caminho (ex: common.txt)"),
        ],
        build=_b_dir_fuzz,
        parse=parse_dir_fuzz,
        example='{"tool":"dir_fuzz","params":{"base":"http://ALVO"}}',
    ),
    "nmap_scan": ToolSpec(
        name="nmap_scan",
        summary="Scan de portas/servicos tipado (perfil safe|full|syn).",
        risk="safe",  # perfil 'syn' e reclassificado como caution pelo Guard
        noise="moderate",
        params=[
            ParamSpec("host", "str", pattern=r"^[A-Za-z0-9_.:\-]+$"),
            ParamSpec("ports", "str", required=False, default="1-1000",
                      pattern=r"^[0-9,\-]+$"),
            ParamSpec("profile", "choice", choices=("safe", "full", "syn"),
                      default="safe"),
        ],
        build=_b_nmap_scan,
        build_argv=_argv_nmap_scan,
        parse=parse_nmap_xml,
        example='{"tool":"nmap_scan","params":{"host":"ALVO","profile":"safe"}}',
        preconditions="host no escopo",
        postconditions="dict {hosts:[{address,ports}]}",
    ),
    "auth_login": ToolSpec(
        name="auth_login",
        summary=("Autenticacao: detecta o form de login, faz POST com as "
                 "credenciais e guarda os cookies da sessao para reuso "
                 "(CAUTION - pode bloquear conta)."),
        risk="caution",
        noise="moderate",
        params=[
            ParamSpec("url", "str", pattern=r"^https?://\S+$",
                      help="URL da pagina/form de login"),
            ParamSpec("username", "str", help="usuario"),
            ParamSpec("password", "str", help="senha"),
            ParamSpec("user_field", "str", required=False,
                      pattern=r"^[A-Za-z0-9_]+$", help="nome do campo de usuario"),
            ParamSpec("pass_field", "str", required=False,
                      pattern=r"^[A-Za-z0-9_]+$", help="nome do campo de senha"),
            ParamSpec("check", "str", required=False, pattern=r"^https?://\S+$",
                      help="URL de recurso autenticado para verificar a sessao"),
        ],
        build=_b_auth_login,
        parse=parse_auth_login,
        example=('{"tool":"auth_login","params":{"url":"http://ALVO/admin",'
                 '"username":"admin","password":"admin",'
                 '"check":"http://ALVO/admin"}}'),
        preconditions="URL no escopo; alvo autorizado a teste de autenticacao",
        postconditions=("dict {url, username, cookies, login, check_status}; "
                        "sessao registrada e reutilizada nas proximas requisicoes"),
    ),
    "cloud_s3_probe": ToolSpec(
        name="cloud_s3_probe",
        summary=("Enumeracao ANONIMA (sem credenciais AWS) de um bucket S3: "
                 "lista objetos acessiveis publicamente via list_objects_v2 "
                 "sem assinatura. SAFE - somente leitura, nao autenticado. "
                 "Cobertura inicial: apenas AWS S3 (Azure/GCP/AD ficam para "
                 "incrementos futuros)."),
        risk="safe",
        noise="quiet",
        params=[
            ParamSpec("bucket", "str",
                      pattern=r"^[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9]$",
                      help="nome do bucket S3 (ex: flaws.cloud)"),
            ParamSpec("region", "str", required=False, default="us-east-1",
                      pattern=r"^[a-z0-9\-]+$", help="regiao AWS (ex: us-east-1)"),
            ParamSpec("max_keys", "int", required=False, default=50,
                      minimum=1, maximum=1000,
                      help="limite de objetos retornados (1-1000)"),
        ],
        build=_b_cloud_s3_probe,
        parse=parse_cloud_s3_probe,
        example='{"tool":"cloud_s3_probe","params":{"bucket":"flaws.cloud"}}',
        preconditions="bucket no escopo (allowlist) - ver CLOUD_RESOURCE_TOOLS",
        postconditions=("dict {bucket, region, public, object_count, objects, "
                        "error}"),
    ),
    "cloud_azure_blob_probe": ToolSpec(
        name="cloud_azure_blob_probe",
        summary=("Enumeracao ANONIMA de um container Azure Blob Storage via "
                 "REST publico (sem SDK/credenciais): lista blobs quando o "
                 "container permite acesso anonimo. SAFE - somente leitura."),
        risk="safe",
        noise="quiet",
        params=[
            ParamSpec("account", "str", pattern=r"^[a-z0-9]{3,24}$",
                      help="nome da storage account Azure"),
            ParamSpec("container", "str",
                      pattern=r"^[a-z0-9][a-z0-9\-]{1,61}[a-z0-9]$",
                      help="nome do container (ex: public-container)"),
            ParamSpec("max_results", "int", required=False, default=50,
                      minimum=1, maximum=5000,
                      help="limite de blobs retornados (1-5000)"),
        ],
        build=_b_cloud_azure_blob_probe,
        parse=parse_cloud_azure_blob_probe,
        example=('{"tool":"cloud_azure_blob_probe",'
                 '"params":{"account":"ALVO","container":"public"}}'),
        preconditions=("\"account/container\" no escopo (allowlist) - ver "
                       "CLOUD_RESOURCE_TOOLS"),
        postconditions=("dict {account, container, public, object_count, "
                        "objects, error}"),
    ),
    "cloud_gcs_probe": ToolSpec(
        name="cloud_gcs_probe",
        summary=("Enumeracao ANONIMA de um bucket GCP Cloud Storage via API "
                 "XML compativel com S3 (sem SDK/credenciais): lista objetos "
                 "quando o bucket concede list a \"allUsers\". SAFE - "
                 "somente leitura."),
        risk="safe",
        noise="quiet",
        params=[
            ParamSpec("bucket", "str",
                      pattern=r"^[a-z0-9][a-z0-9._\-]{1,61}[a-z0-9]$",
                      help="nome do bucket GCS"),
            ParamSpec("max_keys", "int", required=False, default=50,
                      minimum=1, maximum=1000,
                      help="limite de objetos retornados (1-1000)"),
        ],
        build=_b_cloud_gcs_probe,
        parse=parse_cloud_gcs_probe,
        example='{"tool":"cloud_gcs_probe","params":{"bucket":"ALVO"}}',
        preconditions="bucket no escopo (allowlist) - ver CLOUD_RESOURCE_TOOLS",
        postconditions=("dict {bucket, public, object_count, objects, "
                        "error}"),
    ),
    "cloud_aad_tenant_probe": ToolSpec(
        name="cloud_aad_tenant_probe",
        summary=("Reconhecimento ANONIMO (sem credenciais) de tenant Azure "
                 "AD/Entra ID a partir de um dominio: existencia do tenant, "
                 "tenant_id e se e federado (ADFS/AD on-prem). NAO testa "
                 "usuarios/credenciais especificos. SAFE."),
        risk="safe",
        noise="quiet",
        params=[
            ParamSpec("domain", "str",
                      pattern=r"^[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,24}$",
                      help="dominio do tenant (ex: contoso.com)"),
        ],
        build=_b_cloud_aad_tenant_probe,
        parse=parse_cloud_aad_tenant_probe,
        example='{"tool":"cloud_aad_tenant_probe","params":{"domain":"ALVO.com"}}',
        preconditions="dominio no escopo (allowlist)",
        postconditions=("dict {domain, tenant_exists, tenant_id, "
                        "namespace_type, federation_brand, cloud_instance}"),
    ),
    "cloud_aad_user_probe": ToolSpec(
        name="cloud_aad_user_probe",
        summary=("Enumeracao ANONIMA de EXISTENCIA de um usuario/UPN "
                 "especifico no Azure AD/Entra ID via GetCredentialType "
                 "(IfExistsResult) - NAO testa nenhuma senha. SAFE."),
        risk="safe",
        noise="quiet",
        params=[
            ParamSpec("email", "str",
                      pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$",
                      help="email/UPN do usuario a verificar"),
        ],
        build=_b_cloud_aad_user_probe,
        parse=parse_cloud_aad_user_probe,
        example='{"tool":"cloud_aad_user_probe","params":{"email":"user@ALVO.com"}}',
        preconditions="dominio do email no escopo (allowlist)",
        postconditions=("dict {email, if_exists_result, exists, federated, "
                        "throttle_status, federation_redirect_url}"),
    ),
    # -- Fase 24-C: AD on-premise via LDAP (bind ANONIMO) ---------------- #
    "ad_ldap_probe": ToolSpec(
        name="ad_ldap_probe",
        summary=("Reconhecimento ANONIMO (bind sem credenciais) de um "
                 "controlador de dominio AD on-premise via LDAP: RootDSE "
                 "(dominio DNS, nivel funcional) + teste de leitura "
                 "anonima de objetos de usuario (deve estar BLOQUEADA - "
                 "se permitida, e um ALERTA de configuracao insegura). "
                 "SAFE - nunca testa senha."),
        risk="safe",
        noise="quiet",
        params=[
            ParamSpec("host", "str",
                      pattern=r"^[A-Za-z0-9_.\-]+(:\d{1,5})?$",
                      help="controlador de dominio (host ou host:porta)"),
            ParamSpec("ssl", "bool", required=False, default=False,
                      help="usa LDAPS (porta 636 por default)"),
            ParamSpec("base_dn", "str", required=False,
                      pattern=r"^[^;|&`$\n\r<>]+$",
                      help="naming context a usar (default: defaultNamingContext do RootDSE)"),
        ],
        build=_b_ad_ldap_probe,
        parse=parse_ad_ldap_probe,
        example='{"tool":"ad_ldap_probe","params":{"host":"dc01.ALVO.local"}}',
        preconditions="host no escopo; alcance de rede a porta 389/636; "
                      "biblioteca ldap3 instalada",
        postconditions=("dict {host, bind_anonimo, dominio_dns, "
                        "naming_context_padrao, dns_hostname, "
                        "domain_functionality, forest_functionality, "
                        "leitura_anonima_permitida, "
                        "usuarios_visiveis_anonimamente}"),
    ),
    "cloud_iam_policy_lint": ToolSpec(
        name="cloud_iam_policy_lint",
        summary=("Analise ESTATICA/heuristica de um documento de politica "
                 "IAM AWS (arquivo LOCAL fornecido pelo operador - nenhuma "
                 "chamada de API/credencial de nuvem): admin efetivo, "
                 "privilege escalation conhecido, wildcard de servico, "
                 "Principal publico, NotAction/NotResource. SAFE."),
        risk="safe",
        noise="quiet",
        params=[
            ParamSpec("path", "str", pattern=_ARTIFACT_PATH_PATTERN,
                      help="caminho local do documento de politica (JSON)"),
        ],
        build=_b_cloud_iam_policy_lint,
        parse=parse_cloud_iam_policy_lint,
        example='{"tool":"cloud_iam_policy_lint","params":{"path":"artifacts/policy.json"}}',
        preconditions="arquivo local (dentro de PENTAGENT_ARTIFACTS_DIR se definido)",
        postconditions="dict {path, statements, achados}",
    ),
    "bbot_run": ToolSpec(
        name="bbot_run",
        summary=("Recon multi-fonte via bbot (OSINT: DNS passivo, "
                 "certificados, subdomain enum e modulos de terceiros como "
                 "Shodan/IntelX/Censys - API keys configuradas no PROPRIO "
                 "bbot, nunca no PentAgent). CAUTION - modulos ativos "
                 "variam de 100% passivo a bastante intrusivo; exige "
                 "revisao humana por padrao. Ativos descobertos fora do "
                 "escopo sao SUGESTAO, nunca testados automaticamente."),
        risk="caution",
        noise="moderate",
        params=[
            ParamSpec("target", "str", pattern=r"^[A-Za-z0-9_.:\-/]+$",
                      help="dominio, host, IP ou CIDR alvo"),
            ParamSpec("flags", "str", required=False, default="",
                      pattern=r"^[a-z0-9,\-]*$",
                      help="flags/presets do bbot, separados por virgula "
                           "(ex: subdomain-enum,passive)"),
            ParamSpec("modules", "str", required=False, default="",
                      pattern=r"^[a-z0-9_,\-]*$",
                      help="modulos especificos do bbot, separados por "
                           "virgula (ex: shodan,intelx) - API keys ficam "
                           "na config do bbot, nunca aqui"),
        ],
        build=_b_bbot_run,
        parse=parse_bbot_run,
        example=('{"tool":"bbot_run","params":{"target":"ALVO.com",'
                 '"flags":"subdomain-enum,passive"}}'),
        preconditions="target no escopo (allowlist); bbot instalado no PATH",
        postconditions=("dict {target, raw_event_count, by_type, "
                        "exit_code_warning}; ativos novos NAO entram no "
                        "escopo automaticamente"),
    ),
    "browser": ToolSpec(
        name="browser",
        summary=("Renderiza SPAs (React/FastAPI): backend opcional Playwright "
                 "headless (PENTAGENT_BROWSER=playwright) ou fallback estatico "
                 "que extrai as rotas de API do JavaScript."),
        risk="safe",
        noise="quiet",
        params=[
            ParamSpec("url", "str", pattern=r"^https?://\S+$",
                      help="URL da SPA"),
            ParamSpec("wait_ms", "int", required=False, default=800,
                      minimum=0, maximum=15000),
        ],
        build=_b_browser,
        parse=parse_browser,
        example='{"tool":"browser","params":{"url":"http://ALVO/app"}}',
        preconditions="URL no escopo",
        postconditions="dict {url, status, routes:[urls], title, backend}",
    ),
    "browser_login": ToolSpec(
        name="browser_login",
        summary=("Login em SPA: navegador headless (Playwright) ou, sem ele, "
                 "form HTML/endpoint JSON de login detectado no JS "
                 "(CAUTION - submissao de credenciais)."),
        risk="caution",
        noise="moderate",
        params=[
            ParamSpec("url", "str", pattern=r"^https?://\S+$"),
            ParamSpec("username", "str"),
            ParamSpec("password", "str"),
            ParamSpec("user_selector", "str", required=False),
            ParamSpec("pass_selector", "str", required=False),
            ParamSpec("submit_selector", "str", required=False),
            ParamSpec("check", "str", required=False, pattern=r"^https?://\S+$"),
        ],
        build=_b_browser_login,
        parse=parse_browser_login,
        example=('{"tool":"browser_login","params":{"url":"http://ALVO/app",'
                 '"username":"admin","password":"admin"}}'),
        preconditions="URL no escopo; alvo autorizado",
        postconditions="dict {url, username, cookies, login}; sessao reutilizada",
    ),
    "search_exploit": ToolSpec(
        name="search_exploit",
        summary=("Retrieval OFFLINE (BM25) de writeups/PoCs/CVE; devolve k itens "
                 "com a fonte citada e a tecnica MITRE."),
        risk="safe",
        noise="quiet",
        params=[
            ParamSpec("query", "str", help="termos (ex: 'sql injection login')"),
            ParamSpec("k", "int", required=False, default=5, minimum=1,
                      maximum=20),
        ],
        build=_b_search_exploit,
        parse=parse_search_exploit,
        example='{"tool":"search_exploit","params":{"query":"sql injection"}}',
        preconditions="offline; corpus embutido + PENTAGENT_RAG_PATH (opcional)",
        postconditions="dict {results:[ids], count}",
    ),
    "sqlmap_run": ToolSpec(
        name="sqlmap_run",
        summary="Teste de injecao SQL (CAUTION - exige aprovacao humana).",
        risk="caution",
        noise="loud",
        params=[
            ParamSpec("url", "str", pattern=r"^https?://\S+$"),
            ParamSpec("param", "str", required=False, pattern=r"^[A-Za-z0-9_]+$"),
            ParamSpec("technique", "choice", required=False, default="beust",
                      choices=("beust", "b", "e", "u", "s", "t")),
            ParamSpec("level", "int", required=False, default=1,
                      minimum=1, maximum=5),
        ],
        build=_b_sqlmap_run,
        build_argv=_argv_sqlmap_run,
        parse=lambda out: {"raw": out},
        example='{"tool":"sqlmap_run","params":{"url":"http://ALVO/item?id=1"}}',
        preconditions="URL no escopo; alvo autorizado a teste intrusivo",
    ),
    # -- Fase 24-A: scanner de vulnerabilidades conhecidas (Nuclei) ------ #
    "nuclei_run": ToolSpec(
        name="nuclei_run",
        summary=("Varredura de vulnerabilidades conhecidas via templates da "
                 "comunidade (Nuclei - projectdiscovery). CAUTION - envia "
                 "payloads ativos de checagem de CVE/exposicao."),
        risk="caution",
        noise="loud",
        params=[
            ParamSpec("url", "str", pattern=r"^https?://\S+$",
                      help="URL/host no escopo"),
            ParamSpec("tags", "str", required=False,
                      pattern=r"^[A-Za-z0-9,_-]+$",
                      help="tags de template, separadas por virgula "
                           "(ex: cve,exposed-panels,misconfig)"),
            ParamSpec("severity", "str", required=False,
                      pattern=r"^[a-z,]+$",
                      help="severidade(s), separadas por virgula "
                           "(info,low,medium,high,critical)"),
            ParamSpec("rate_limit", "int", required=False, default=150,
                      minimum=1, maximum=1000,
                      help="requisicoes/segundo (nuclei -rl)"),
        ],
        build=_b_nuclei_run,
        build_argv=_argv_nuclei_run,
        parse=parse_nuclei_run,
        example=('{"tool":"nuclei_run","params":{"url":"http://ALVO",'
                 '"tags":"cve,exposed-panels","severity":"medium,high,critical"}}'),
        preconditions="URL no escopo; alvo autorizado a teste intrusivo; "
                      "binario nuclei no PATH com templates ja baixados "
                      "(o PentAgent nunca atualiza templates por conta propria)",
        postconditions="dict {found:[{template_id,name,severity,matched_at}], count}",
    ),
    # -- Fase 13: enumeracao de conteudo com ferramentas de mercado ------ #
    "dirsearch_run": ToolSpec(
        name="dirsearch_run",
        summary=("Enum de conteudo web com dirsearch (mercado/free), saida plain "
                 "parseada; wordlist externa opcional (SecLists)."),
        risk="safe",
        noise="moderate",
        params=[
            ParamSpec("url", "str", pattern=r"^https?://\S+$",
                      help="URL base no escopo"),
            ParamSpec("wordlist", "str", required=False,
                      pattern=_WORDLIST_PATH_PATTERN,
                      help="nome em PENTAGENT_WORDLISTS_DIR ou caminho (ex: common.txt)"),
            ParamSpec("extensions", "str", required=False,
                      pattern=r"^[A-Za-z0-9,]+$",
                      help="extensoes a testar (ex: php,html,json)"),
            ParamSpec("threads", "int", required=False, default=20,
                      minimum=1, maximum=50),
        ],
        build=_b_dirsearch_run,
        build_argv=_argv_dirsearch_run,
        parse=parse_dirsearch,
        example=('{"tool":"dirsearch_run","params":{"url":"http://ALVO",'
                 '"wordlist":"common.txt"}}'),
        preconditions="URL no escopo; dirsearch no PATH; wordlist existente",
        postconditions="dict {found:[{status,size,path}], count}",
    ),
    "feroxbuster_run": ToolSpec(
        name="feroxbuster_run",
        summary=("Enum de conteudo web com feroxbuster (mercado/free, rapido), "
                 "saida parseada; wordlist externa opcional (SecLists)."),
        risk="safe",
        noise="moderate",
        params=[
            ParamSpec("url", "str", pattern=r"^https?://\S+$",
                      help="URL base no escopo"),
            ParamSpec("wordlist", "str", required=False,
                      pattern=_WORDLIST_PATH_PATTERN,
                      help="nome em PENTAGENT_WORDLISTS_DIR ou caminho (ex: common.txt)"),
            ParamSpec("extensions", "str", required=False,
                      pattern=r"^[A-Za-z0-9,]+$",
                      help="extensoes a testar (ex: php,html,json)"),
            ParamSpec("threads", "int", required=False, default=25,
                      minimum=1, maximum=50),
        ],
        build=_b_feroxbuster_run,
        build_argv=_argv_feroxbuster_run,
        parse=parse_feroxbuster,
        example=('{"tool":"feroxbuster_run","params":{"url":"http://ALVO",'
                 '"wordlist":"common.txt"}}'),
        preconditions="URL no escopo; feroxbuster no PATH; wordlist existente",
        postconditions="dict {found:[{status,url}], count}",
    ),
    # -- Fase 12: analise de binarios/artefatos locais ------------------- #
    "bin_info": ToolSpec(
        name="bin_info",
        summary=("Identifica o tipo de um ARQUIVO local (binario/formato) via "
                 "`file`. Alvo = caminho de artefato, nao um host."),
        risk="safe",
        noise="quiet",
        params=[ParamSpec("path", "str", pattern=_ARTIFACT_PATH_PATTERN,
                          help="caminho do binario (local)")],
        build=_b_bin_info,
        build_argv=_argv_bin_info,
        parse=parse_bin_info,
        example='{"tool":"bin_info","params":{"path":"./artifacts/app.bin"}}',
        preconditions="arquivo local (dentro de PENTAGENT_ARTIFACTS_DIR se definido)",
        postconditions="dict {file_type, raw}",
    ),
    "bin_strings": ToolSpec(
        name="bin_strings",
        summary="Extrai strings imprimiveis do binario e destaca segredos/URLs.",
        risk="safe",
        noise="quiet",
        params=[
            ParamSpec("path", "str", pattern=_ARTIFACT_PATH_PATTERN),
            ParamSpec("min_len", "int", required=False, default=6,
                      minimum=4, maximum=32),
        ],
        build=_b_bin_strings,
        build_argv=_argv_bin_strings,
        parse=parse_bin_strings,
        example='{"tool":"bin_strings","params":{"path":"./artifacts/app.bin"}}',
        postconditions="dict {count, interesting:[...], raw}",
    ),
    "bin_symbols": ToolSpec(
        name="bin_symbols",
        summary="Lista simbolos/funcoes do binario (nm); --extern para dinamicos.",
        risk="safe",
        noise="quiet",
        params=[
            ParamSpec("path", "str", pattern=_ARTIFACT_PATH_PATTERN),
            ParamSpec("extern", "bool", required=False, default=False),
        ],
        build=_b_bin_symbols,
        build_argv=_argv_bin_symbols,
        parse=lambda out: {"raw": out},
        example='{"tool":"bin_symbols","params":{"path":"./artifacts/app.bin"}}',
    ),
    "bin_disasm": ToolSpec(
        name="bin_disasm",
        summary=("Desmonta o binario (objdump -d, sintaxe Intel) e destaca "
                 "chamadas perigosas (system/strcpy/gets)."),
        risk="safe",
        noise="quiet",
        params=[
            ParamSpec("path", "str", pattern=_ARTIFACT_PATH_PATTERN),
            ParamSpec("section", "str", required=False,
                      pattern=r"^[.A-Za-z0-9_]+$",
                      help="secao especifica (ex: .text)"),
        ],
        build=_b_bin_disasm,
        build_argv=_argv_bin_disasm,
        parse=parse_bin_disasm,
        example='{"tool":"bin_disasm","params":{"path":"./artifacts/app.bin"}}',
        postconditions="dict {lines, calls:[...], suspicious:[...]}",
    ),
    "bin_xrefs": ToolSpec(
        name="bin_xrefs",
        summary="Relocacoes/imports dinamicos (objdump -R): dependencias externas.",
        risk="safe",
        noise="quiet",
        params=[ParamSpec("path", "str", pattern=_ARTIFACT_PATH_PATTERN)],
        build=_b_bin_xrefs,
        build_argv=_argv_bin_xrefs,
        parse=lambda out: {"raw": out},
        example='{"tool":"bin_xrefs","params":{"path":"./artifacts/app.bin"}}',
    ),
    "bin_harden": ToolSpec(
        name="bin_harden",
        summary="Verifica mitigacoes de hardening (checksec: RELRO/Canary/NX/PIE).",
        risk="safe",
        noise="quiet",
        params=[ParamSpec("path", "str", pattern=_ARTIFACT_PATH_PATTERN)],
        build=_b_bin_harden,
        build_argv=_argv_bin_harden,
        parse=parse_bin_checksec,
        example='{"tool":"bin_harden","params":{"path":"./artifacts/app.bin"}}',
        preconditions="checksec disponivel no host",
        postconditions="dict {mitigations, hardened_count}",
    ),
    "bin_debug": ToolSpec(
        name="bin_debug",
        summary=("Analise DINAMICA via gdb em lote (CAUTION - executa o "
                 "artefato; use em sandbox)."),
        risk="caution",
        noise="loud",
        params=[
            ParamSpec("path", "str", pattern=_ARTIFACT_PATH_PATTERN),
            ParamSpec("args", "str", required=False,
                      help="comandos gdb separados por ';' (ex: 'info functions; quit')"),
        ],
        build=_b_bin_debug,
        build_argv=_argv_bin_debug,
        parse=lambda out: {"raw": out},
        example='{"tool":"bin_debug","params":{"path":"./artifacts/app.bin"}}',
        preconditions="execucao em ambiente isolado; artefato autorizado",
    ),
    # Fase 14 / P4.3: cliente MCP do Burp Suite (nativo; stdio + JSON-RPC 2.0).
    "burp_mcp": ToolSpec(
        name="burp_mcp",
        summary=("Le e aciona o Burp Suite via MCP: issues do Scanner e historico "
                 "do Proxy sao SAFE; request/repeater/scan/collaborator enviam "
                 "trafego novo e sao CAUTION (aprovacao humana). Fail-closed: "
                 "inativo sem PENTAGENT_BURP_MCP_CMD."),
        risk="caution",
        noise="moderate",
        params=[
            ParamSpec("action", "choice", required=False, default="issues",
                      choices=("issues", "history", "request", "repeater",
                               "scan", "collaborator", "tools"),
                      help="acao executada no servidor MCP do Burp"),
            ParamSpec("target", "str", required=False,
                      help="host alvo (acoes que enviam trafego)"),
            ParamSpec("port", "int", required=False,
                      help="porta alvo"),
            ParamSpec("https", "bool", required=False, default=False,
                      help="usar TLS na requisicao"),
            ParamSpec("content", "str", required=False,
                      help="requisicao HTTP crua (request/repeater)"),
            ParamSpec("regex", "str", required=False,
                      help="filtro do historico do Proxy"),
            ParamSpec("limit", "int", required=False,
                      help="limite de itens do historico"),
        ],
        build=_b_burp_mcp,
        parse=parse_burp_mcp,
        example='{"tool":"burp_mcp","params":{"action":"issues"}}',
        preconditions=("PENTAGENT_BURP_MCP_CMD definido; para acoes de envio, "
                       "host no escopo"),
        postconditions="dict {action, capability, issues:[...], chars}",
    ),
}


# Aliases: nomes de comando nativos (usados em chamadas legadas) que devem
# resolver para o mesmo ToolSpec, de modo que a ingestao da memoria (Fase 4)
# parseie a saida mesmo quando o executor usa o nome nativo.
TOOL_ALIASES = {
    "dirfuzz": "dir_fuzz",
    "dir_fuzz": "dir_fuzz",
    "nmap": "nmap_scan",
    "nmap_scan": "nmap_scan",
    "sqlmap": "sqlmap_run",
    "sqlmap_run": "sqlmap_run",
    "nuclei": "nuclei_run",
    "nuclei_run": "nuclei_run",
    "http_probe": "http_probe",
    "http_request": "http_request",
    "header_probe": "header_probe",
    "form_probe": "form_probe",
    "cors_probe": "cors_probe",
    "inject_fuzz": "inject_fuzz",
    "fuzz": "inject_fuzz",
    "search": "search_exploit",
    "search_exploit": "search_exploit",
    "auth_login": "auth_login",
    "login": "auth_login",
    "cloud_s3_probe": "cloud_s3_probe",
    "s3_probe": "cloud_s3_probe",
    "s3": "cloud_s3_probe",
    "cloud_azure_blob_probe": "cloud_azure_blob_probe",
    "azure_blob_probe": "cloud_azure_blob_probe",
    "azure_blob": "cloud_azure_blob_probe",
    "azure": "cloud_azure_blob_probe",
    "blob": "cloud_azure_blob_probe",
    "cloud_gcs_probe": "cloud_gcs_probe",
    "gcs_probe": "cloud_gcs_probe",
    "gcs": "cloud_gcs_probe",
    "gcp": "cloud_gcs_probe",
    "cloud_aad_tenant_probe": "cloud_aad_tenant_probe",
    "aad_tenant_probe": "cloud_aad_tenant_probe",
    "aad": "cloud_aad_tenant_probe",
    "entra": "cloud_aad_tenant_probe",
    "azuread": "cloud_aad_tenant_probe",
    "tenant_probe": "cloud_aad_tenant_probe",
    "cloud_aad_user_probe": "cloud_aad_user_probe",
    "aad_user_probe": "cloud_aad_user_probe",
    "user_probe": "cloud_aad_user_probe",
    "ad_ldap_probe": "ad_ldap_probe",
    "ldap_probe": "ad_ldap_probe",
    "ad_ldap": "ad_ldap_probe",
    "cloud_iam_policy_lint": "cloud_iam_policy_lint",
    "iam_policy_lint": "cloud_iam_policy_lint",
    "iam_lint": "cloud_iam_policy_lint",
    "bbot_run": "bbot_run",
    "bbot": "bbot_run",
    "browser": "browser",
    "render": "browser",
    "browser_login": "browser_login",
    # Fase 13: enumeracao de conteudo (nome do binario de mercado -> ToolSpec)
    "dirsearch": "dirsearch_run",
    "dirsearch_run": "dirsearch_run",
    "feroxbuster": "feroxbuster_run",
    "feroxbuster_run": "feroxbuster_run",
    # Fase 12: analise de binarios (nomes de binario -> ToolSpec canonico)
    "file": "bin_info",
    "bin_info": "bin_info",
    "readelf": "bin_info",
    "strings": "bin_strings",
    "bin_strings": "bin_strings",
    "nm": "bin_symbols",
    "bin_symbols": "bin_symbols",
    "objdump": "bin_disasm",
    "bin_disasm": "bin_disasm",
    "bin_xrefs": "bin_xrefs",
    "checksec": "bin_harden",
    "bin_harden": "bin_harden",
    "gdb": "bin_debug",
    "bin_debug": "bin_debug",
    # Fase 14 / P4.3: cliente MCP do Burp Suite
    "burp_mcp": "burp_mcp",
    "burp": "burp_mcp",
    "mcp": "burp_mcp",
}


def canonical_tool(tool: str) -> str:
    """Normaliza o nome da ferramenta para a chave canonica do registro."""
    key = (tool or "").strip().lower()
    return TOOL_ALIASES.get(key, key)


def get_spec(tool: str) -> Optional[ToolSpec]:
    return TOOL_SPECS.get(canonical_tool(tool))


def noise_of(tool_or_command: str) -> str:
    """Nivel de ruido (quiet|moderate|loud) de uma ferramenta ou comando.

    Aceita tanto um nome de ferramenta ("sqlmap_run") quanto um comando cru
    ("sqlmap -u http://..."); a resolucao usa o primeiro token.
    """
    text = (tool_or_command or "").strip()
    if not text:
        return "moderate"
    spec = get_spec(text.split()[0])
    if spec is None:
        spec = get_spec(text)
    return spec.noise if spec else "moderate"


def max_noise(*levels: str) -> str:
    """Maior nivel de ruido entre os informados (quiet < moderate < loud)."""
    best = "quiet"
    for lv in levels:
        if NOISE_ORDER.get(lv, 0) > NOISE_ORDER.get(best, 0):
            best = lv
    return best


def build_command(tool: str, params: Optional[Dict[str, Any]]) -> str:
    """Valida params e monta o comando canonico de uma ferramenta tipada."""
    spec = get_spec(tool)
    if spec is None:
        raise ToolValidationError(f"ferramenta tipada desconhecida: '{tool}'")
    return spec.build_command(params)


def parse_output(tool: str, output: str) -> Dict[str, Any]:
    """Saida estruturada para a memoria (Fase 4)."""
    spec = get_spec(tool)
    if spec is None:
        return {"raw": output}
    try:
        return spec.parse(output)
    except Exception as e:  # parse nunca deve quebrar o run
        return {"raw": output, "parse_error": f"{type(e).__name__}: {e}"}


def catalog_text_typed() -> str:
    """Catalogo gerado a partir do registro de ToolSpec."""
    lines = ["FERRAMENTAS TIPADAS (responda com JSON {tool, params} ou string):", ""]
    for spec in TOOL_SPECS.values():
        lines.append(f"- {spec.schema_text()}  [{spec.risk}/{spec.noise}]")
        lines.append(f"    {spec.summary}")
        if spec.example:
            lines.append(f"    ex: {spec.example}")
    lines += [
        "",
        "Legado: {tool, command} com string crua continua aceito (ex: nmap ...).",
        "RESTRICOES: apenas alvos no ESCOPO; nada destrutivo; um comando por vez.",
    ]
    return "\n".join(lines)
