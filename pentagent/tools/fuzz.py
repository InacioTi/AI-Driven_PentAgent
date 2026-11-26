"""
pentagent.tools.fuzz - Fuzzer de parametros para injecao (Fase 24-B;
categoria NoSQLi adicionada na Fase 46).

Ferramenta nativa "inject_fuzz":

    inject_fuzz <url> [--param NOME] [--category sqli,xss,ssti,nosqli]
                [--payload-file ARQUIVO] [--max-payloads N]

Motivacao: o catalogo historico de ferramentas do Executor era forte em
RECONHECIMENTO/ENUMERACAO (http_probe, dirfuzz, header_probe, form_probe...)
mas dependia da "criatividade" do LLM a cada passo para montar payloads de
injecao (SQLi/XSS/SSTI) via `http_request`/`cmd`. Esta ferramenta fecha
parte desse gap com um fuzzer DETERMINISTICO: testa um corpus de payloads
conhecidos contra um ou mais parametros de query string e aplica deteccao
por ASSINATURA (erro de banco relacional ou NoSQL conhecido, reflexo sem
escaping, avaliacao de template) - nunca o LLM "decidindo" se algo e
vulneravel.

IMPORTANTE - isto e um SCANNER, nao um EXPLOIT CONFIRMADO: todo achado aqui
e um INDICIO heuristico (mesma postura de cloud_iam_policy_lint/nuclei_run),
sempre sujeito a falso positivo e a revisao humana/Verifier antes de entrar
no relatorio como "confirmado".

CAUTION por padrao (ver pentagent/safety/guard.py - padrao `inject_fuzz`):
envia payloads de injecao ativos contra o alvo.

Payloads externos: aceita um arquivo com UM payload por linha (comentarios
`#` e linhas vazias ignorados), resolvido pela MESMA infraestrutura de
wordlists da Fase 13 (`PENTAGENT_WORDLISTS_DIR`/caminho direto) - permite
apontar para listas de mercado como as pastas `Fuzzing/` do SecLists.
"""
from __future__ import annotations

import re
import secrets
import shlex
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from pentagent.tools.session import SESSION
from pentagent.tools.httpclient import HttpClient, HttpClientError
from pentagent.safety.throttle import THROTTLE

# --------------------------------------------------------------------------- #
# Corpus embutido (pequeno, deterministico, sem payload baseado em tempo
# (SLEEP/WAITFOR) - deteccao por timing nao e confiavel/reprodutivel aqui).
_SQLI_PAYLOADS = [
    "'",
    "\"",
    "' OR '1'='1",
    "' OR 1=1 --",
    "' ORDER BY 1--",
    "'; SELECT 1--",
]

_SQLI_ERROR_SIGNATURES = [
    r"sql syntax", r"mysql_fetch", r"unclosed quotation mark",
    r"sqlite3\.OperationalError", r"ORA-\d{5}", r"pg_query\(\)",
    r"SQLSTATE\[", r"Warning: mysql_", r"odbc_exec", r"Microsoft OLE DB Provider",
    r"SQLiteException", r"PostgreSQL.*ERROR", r"valid MySQL result",
    r"System\.Data\.SqlClient",
]

_SSTI_PAYLOADS = ["{{7*7}}", "${7*7}", "#{7*7}", "<%= 7*7 %>", "@(7*7)"]

# NoSQLi (Fase 46): operadores de consulta Mongo/NoSQL injetados como VALOR
# de um parametro existente - cobre o caso comum de apps que aceitam
# sintaxe tipo-JSON ou bracket notation no mesmo campo que recebe um valor
# escalar. So deteccao por assinatura (erro do driver/parser vazando no
# corpo) - igual ao SQLi, nunca por timing (nao reprodutivel aqui).
_NOSQLI_PAYLOADS = [
    '{"$ne": null}',
    '{"$gt": ""}',
    "' || '1'=='1",
    "[$ne]=1",
    "'; return true; var x='",
]

_NOSQLI_ERROR_SIGNATURES = [
    r"MongoError", r"MongoServerError", r"BSONError", r"CastError",
    r"ValidationError:", r"MongooseError", r"E11000 duplicate key",
    r"unknown operator", r"couchdb_error", r"SyntaxError: Unexpected token",
    r"com\.mongodb\.MongoException",
]


def _xss_payloads(canary: str) -> List[str]:
    return [
        f"<script>{canary}</script>",
        f"\"><svg onload={canary}>",
        f"'><img src=x onerror={canary}>",
    ]


# --------------------------------------------------------------------------- #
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


def _split_csv(value: str) -> List[str]:
    return [v.strip() for v in (value or "").split(",") if v.strip()]


def _query_params(url: str) -> List[str]:
    return [k for k, _v in parse_qsl(urlparse(url).query, keep_blank_values=True)]


def _url_with_param(url: str, param: str, value: str) -> str:
    """Devolve `url` com `param` igual a `value` (adiciona se nao existir)."""
    parsed = urlparse(url)
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    found = False
    new_pairs: List[Tuple[str, str]] = []
    for k, v in pairs:
        if k == param:
            new_pairs.append((k, value))
            found = True
        else:
            new_pairs.append((k, v))
    if not found:
        new_pairs.append((param, value))
    return urlunparse(parsed._replace(query=urlencode(new_pairs)))


def _load_custom_payloads(payload_file: str) -> List[str]:
    from pentagent.tools.spec import load_wordlist  # lazy: evita ciclo com spec.py
    return load_wordlist(payload_file)


def _get(url: str, timeout: float) -> Tuple[int, str]:
    headers = SESSION.headers_for(url)
    with HttpClient(timeout=timeout, follow_redirects=True, verify=False,
                    headers=headers or None) as client:
        THROTTLE.wait(url)
        r = client.get(url)
        THROTTLE.observe(url, r.status_code)
        return r.status_code, r.text


def _check_sqli(body: str) -> Optional[str]:
    for pat in _SQLI_ERROR_SIGNATURES:
        if re.search(pat, body, re.I):
            return f"assinatura de erro SQL no corpo ({pat})"
    return None


def _check_nosqli(body: str) -> Optional[str]:
    for pat in _NOSQLI_ERROR_SIGNATURES:
        if re.search(pat, body, re.I):
            return f"assinatura de erro NoSQL no corpo ({pat})"
    return None


def _check_xss(body: str, payload: str) -> Optional[str]:
    if payload in body:
        return "payload refletido sem escaping (presente verbatim no corpo)"
    # html-escapado (&lt;script&gt;...) nao conta como reflexo sem escaping
    return None


def _check_ssti(body: str, payload: str) -> Optional[str]:
    if payload in body:
        return None  # ecoado cru = NAO avaliado (so refletido como texto)
    if re.search(r"(?<!\d)49(?!\d)", body):
        return ("possivel avaliacao de template: '49' presente no corpo e o "
               "payload NAO foi ecoado cru (heuristico - confirmar manualmente)")
    return None


# --------------------------------------------------------------------------- #
def inject_fuzz_cli(args: str, timeout: float = 15.0) -> str:
    """Executa o fuzzer de injecao contra uma URL e devolve relatorio citavel."""
    toks = shlex.split((args or "").strip())
    if not toks:
        return ("[erro] uso: inject_fuzz <url> [--param NOME] "
                "[--category sqli,xss,ssti,nosqli] [--payload-file ARQUIVO] "
                "[--max-payloads N]")
    url = toks[0].strip().strip('"').strip("'")
    if not url.startswith(("http://", "https://")):
        return f"[erro] URL sem esquema: {url}"
    opts = _parse_flags(toks[1:])

    params = [opts["param"]] if opts.get("param") else _query_params(url)
    if not params:
        return ("[erro] nenhum parametro para fuzzar - informe --param ou "
                "use uma URL com query string (ex: http://alvo/item?id=1)")

    categories = _split_csv(opts.get("category", "")) or ["sqli", "xss", "ssti"]
    for c in categories:
        if c not in ("sqli", "xss", "ssti", "nosqli", "custom"):
            return (f"[erro] categoria desconhecida: {c} "
                    "(use sqli,xss,ssti,nosqli,custom)")

    max_payloads = 0
    if opts.get("max_payloads"):
        try:
            max_payloads = int(opts["max_payloads"])
        except ValueError:
            return f"[erro] max_payloads invalido: {opts['max_payloads']}"

    canary = "pentagentXSS" + secrets.token_hex(4)
    payload_sets: List[Tuple[str, str]] = []  # (category, payload)
    if "sqli" in categories:
        payload_sets += [("sqli", p) for p in _SQLI_PAYLOADS]
    if "xss" in categories:
        payload_sets += [("xss", p) for p in _xss_payloads(canary)]
    if "ssti" in categories:
        payload_sets += [("ssti", p) for p in _SSTI_PAYLOADS]
    if "nosqli" in categories:
        payload_sets += [("nosqli", p) for p in _NOSQLI_PAYLOADS]
    if "custom" in categories or opts.get("payload_file"):
        if not opts.get("payload_file"):
            return "[erro] categoria 'custom' exige --payload-file"
        try:
            custom = _load_custom_payloads(opts["payload_file"])
        except Exception as e:  # ToolValidationError ou IO
            return f"[erro] payload-file: {type(e).__name__}: {e}"
        payload_sets += [("custom", p) for p in custom]

    if max_payloads:
        payload_sets = payload_sets[:max_payloads]

    findings: List[Dict[str, str]] = []
    total = 0
    try:
        for param in params:
            for category, payload in payload_sets:
                total += 1
                test_url = _url_with_param(url, param, payload)
                try:
                    status, body = _get(test_url, timeout)
                except HttpClientError as e:
                    findings.append({"category": "erro", "param": param,
                                     "payload": payload,
                                     "reason": f"{type(e).__name__}: {e}"})
                    continue
                reason: Optional[str] = None
                if category in ("sqli", "custom"):
                    reason = _check_sqli(body)
                if reason is None and category in ("xss", "custom"):
                    reason = _check_xss(body, payload)
                if reason is None and category in ("ssti", "custom"):
                    reason = _check_ssti(body, payload)
                if reason is None and category in ("nosqli", "custom"):
                    reason = _check_nosqli(body)
                if reason:
                    findings.append({"category": category, "param": param,
                                     "payload": payload, "reason": reason,
                                     "status": str(status)})
    except HttpClientError as e:
        return f"[erro] {type(e).__name__}: {e}"

    lines = [f"inject_fuzz: url={url} params={params} categorias={categories} "
            f"payloads_testados={total}"]
    if not findings:
        lines.append("  nenhum indicio encontrado")
    for f in findings:
        if f["category"] == "erro":
            lines.append(f"  [ERRO][param={f['param']}] payload={f['payload']!r}: "
                         f"{f['reason']}")
        else:
            lines.append(
                f"  [{f['category'].upper()}][param={f['param']}] indicio: "
                f"payload={f['payload']!r} status={f.get('status', '')} "
                f"motivo=\"{f['reason']}\"")
    lines.append(
        "  nota: cada indicio aqui e HEURISTICO (deteccao por assinatura/"
        "reflexo) - SEMPRE revisar manualmente / confirmar via Verifier "
        "antes de reportar como vulnerabilidade confirmada.")
    return "\n".join(lines)


def parse_inject_fuzz(text: str) -> Dict[str, Any]:
    """Parser estruturado de inject_fuzz para memoria/grafo."""
    out: Dict[str, Any] = {"url": "", "params": [], "categories": [],
                           "payloads_tested": 0, "findings": [], "count": 0,
                           "ok": False}
    m = re.search(
        r"^inject_fuzz:\s*url=(\S+)\s+params=(\[.*?\])\s+categorias=(\[.*?\])\s+"
        r"payloads_testados=(\d+)", text or "", re.M)
    if m:
        out["url"] = m.group(1)
        out["params"] = [s.strip(" '\"") for s in m.group(2).strip("[]").split(",") if s.strip()]
        out["categories"] = [s.strip(" '\"") for s in m.group(3).strip("[]").split(",") if s.strip()]
        out["payloads_tested"] = int(m.group(4))
    for fm in re.finditer(
            r"^\s*\[(SQLI|XSS|SSTI|NOSQLI|CUSTOM)\]\[param=([^\]]+)\]\s+indicio:\s+"
            r"payload=(.+?)\s+status=(\S*)\s+motivo=\"(.+)\"\s*$", text or "", re.M):
        out["findings"].append({
            "category": fm.group(1).lower(), "param": fm.group(2),
            "payload": fm.group(3), "status": fm.group(4), "reason": fm.group(5),
        })
    out["count"] = len(out["findings"])
    out["ok"] = out["count"] > 0
    return out
