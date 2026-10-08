"""
pentagent.engagements.api_spec - ALVO POR SPEC (Fase 14 / P2.2).

Novo tipo de alvo que NAO depende de descoberta ativa: o agente le o CONTRATO da
API (OpenAPI 2/3 ou colecao Postman v2.1) e produz a lista de endpoints
DECLARADOS, cada um validado contra a allowlist ANTES de virar passo.

Guardrails preservados (o contrato e conveniencia, nao autorizacao):

  * C1 - Todo endpoint resolvido passa por ``Scope.contains_url``. Endpoint de
    host fora da allowlist fica ``in_scope=False`` e NUNCA e executado (evento
    ``spec_endpoint_skipped_out_of_scope``).
  * C2 - O risco vem do METODO, nao do texto do contrato: GET/HEAD/OPTIONS sao
    SAFE; POST/PUT/PATCH/DELETE sao CAUTION (aprovacao humana).
  * C3 - Um host declarado no ``servers`` do contrato que nao esteja na allowlist
    e IGNORADO (fail-closed). O ``base_url`` autorizado tem precedencia.
  * C4 - Spec sem host resolvivel -> endpoint marcado ``unparseable`` com motivo;
    nunca inventamos um host.

O parser e 100% deterministico e nao usa LLM.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, List, Optional

# metodos cujos riscos sao derivados deterministicamente
SAFE_METHODS = frozenset({"get", "head", "options"})
_ALL_METHODS = ("get", "put", "post", "delete", "options", "head", "patch",
                "trace")


class ApiSpecError(RuntimeError):
    """Contrato de API invalido/ilegivel."""


# motivo canonico de endpoint sem host resolvivel (C4)
_UNRESOLVABLE = "sem host resolvivel (base_url/servers ausentes)"


def _is_unresolvable(ep: "ApiEndpoint") -> bool:
    return bool(ep.skip_reason) and ep.skip_reason == _UNRESOLVABLE


@dataclass
class ApiEndpoint:
    id: str
    method: str
    path: str
    params: List[str] = field(default_factory=list)
    auth: str = ""
    host: str = ""
    resolved_url: str = ""
    risk: str = "safe"            # derivado do metodo (C2)
    in_scope: bool = True
    skip_reason: str = ""

    def to_dict(self) -> dict:
        return {
            "id": self.id, "method": self.method, "path": self.path,
            "params": list(self.params), "auth": self.auth,
            "resolved_url": self.resolved_url, "risk": self.risk,
            "in_scope": self.in_scope, "skip_reason": self.skip_reason,
        }


@dataclass
class ApiSpec:
    source: str = ""
    source_sha256: str = ""
    base_url: str = ""
    endpoints: List[ApiEndpoint] = field(default_factory=list)
    issues: List[str] = field(default_factory=list)

    # -- estatisticas de parse ------------------------------------------ #
    @property
    def total(self) -> int:
        return len(self.endpoints)

    @property
    def testable(self) -> int:
        return sum(1 for e in self.endpoints if e.in_scope and not e.skip_reason)

    @property
    def skipped_out_of_scope(self) -> int:
        return sum(1 for e in self.endpoints
                   if not e.in_scope and not _is_unresolvable(e))

    @property
    def unparseable(self) -> int:
        return sum(1 for e in self.endpoints if _is_unresolvable(e))

    def parse_stats(self) -> dict:
        return {"total": self.total, "testable": self.testable,
                "skipped_out_of_scope": self.skipped_out_of_scope,
                "unparseable": self.unparseable}

    def to_state_dict(self) -> dict:
        return {
            "source": self.source, "source_sha256": self.source_sha256,
            "base_url": self.base_url, "parse": self.parse_stats(),
            "endpoints": [e.to_dict() for e in self.endpoints],
            "issues": list(self.issues),
        }


# --------------------------------------------------------------------------- #
# Deteccao de formato
def detect_kind(data: Any) -> str:
    if not isinstance(data, dict):
        return "unknown"
    if "openapi" in data and str(data.get("openapi", "")).startswith("3"):
        return "openapi3"
    if "swagger" in data:
        return "openapi2"
    info = data.get("info") if isinstance(data.get("info"), dict) else {}
    schema = str(info.get("schema") or "")
    if "getpostman" in schema or "_postman_id" in info or (
            "item" in data and isinstance(data.get("item"), list)):
        return "postman"
    return "unknown"


# --------------------------------------------------------------------------- #
# Parsers
def _base_url_of(data: dict, kind: str) -> str:
    if kind == "openapi3":
        servers = data.get("servers") or []
        if servers and isinstance(servers[0], dict):
            return str(servers[0].get("url") or "").rstrip("/")
        return ""
    if kind == "openapi2":
        host = str(data.get("host") or "")
        base = str(data.get("basePath") or "")
        schemes = data.get("schemes") or ["https"]
        if host:
            return f"{schemes[0]}://{host}{base}".rstrip("/")
    return ""


def _params_of(operation: dict) -> List[str]:
    out = []
    for p in operation.get("parameters") or []:
        if isinstance(p, dict) and p.get("name"):
            out.append(str(p["name"]))
    return out


def _auth_of(operation: dict) -> str:
    sec = operation.get("security")
    if not sec:
        return ""
    if isinstance(sec, list) and sec and isinstance(sec[0], dict):
        return ",".join(sec[0].keys())
    return ""


def parse_openapi(data: dict, kind: str) -> List[ApiEndpoint]:
    endpoints: List[ApiEndpoint] = []
    paths = data.get("paths") or {}
    if not isinstance(paths, dict):
        raise ApiSpecError("OpenAPI: 'paths' deve ser um objeto")
    n = 0
    for path, item in paths.items():
        if not isinstance(item, dict):
            continue
        for method in _ALL_METHODS:
            op = item.get(method)
            if not isinstance(op, dict):
                continue
            n += 1
            endpoints.append(ApiEndpoint(
                id=f"ep-{n}", method=method.upper(), path=str(path),
                params=_params_of(op), auth=_auth_of(op),
                risk="safe" if method in SAFE_METHODS else "caution"))
    return endpoints


def _postman_url(req: dict):
    url = req.get("url")
    if isinstance(url, str):
        return url, ""
    if isinstance(url, dict):
        raw = url.get("raw") or ""
        if not raw:
            host = url.get("host") or []
            path = url.get("path") or []
            if isinstance(host, list):
                host = ".".join(host)
            if isinstance(path, list):
                path = "/".join(path)
            raw = f"https://{host}/{path}" if host else ""
        return str(raw), ""
    return "", ""


def parse_postman(data: dict) -> List[ApiEndpoint]:
    endpoints: List[ApiEndpoint] = []
    n = 0

    def walk(items):
        nonlocal n
        for it in items:
            if not isinstance(it, dict):
                continue
            if isinstance(it.get("item"), list):
                walk(it["item"])
                continue
            req = it.get("request")
            if not isinstance(req, dict):
                continue
            method = str(req.get("method") or "GET").upper()
            url, _ = _postman_url(req)
            n += 1
            endpoints.append(ApiEndpoint(
                id=f"ep-{n}", method=method, path=url,
                params=[], auth="",
                risk="safe" if method.lower() in SAFE_METHODS else "caution"))

    walk(data.get("item") or [])
    return endpoints


# --------------------------------------------------------------------------- #
# Carregamento + escopo
def load_spec(path, kind: Optional[str] = None, base_url: str = "") -> ApiSpec:
    """Le um contrato (OpenAPI 2/3 ou Postman) e devolve um ``ApiSpec``.

    NAO aplica escopo (isso e feito por ``scope_spec``), o que permite reusar o
    parse em contextos read-only. Levanta ``ApiSpecError`` em contrato ilegivel.
    """
    p = Path(path)
    if not p.exists():
        raise ApiSpecError(f"spec nao encontrado: {p}")
    raw = p.read_text(encoding="utf-8")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as e:
        raise ApiSpecError(f"spec nao e JSON valido: {e}") from e
    kind = kind or detect_kind(data)
    if kind not in ("openapi2", "openapi3", "postman"):
        raise ApiSpecError(f"formato de spec nao suportado: {kind!r}")
    if kind == "postman":
        endpoints = parse_postman(data)
    else:
        endpoints = parse_openapi(data, kind)
    spec_url = base_url or _base_url_of(data, kind)
    return ApiSpec(
        source=kind,
        source_sha256=hashlib.sha256(raw.encode("utf-8")).hexdigest(),
        base_url=spec_url.rstrip("/"),
        endpoints=endpoints,
    )


def _join(base_url: str, path: str) -> str:
    if path.startswith(("http://", "https://")):
        return path
    if not base_url:
        return ""
    if not path.startswith("/"):
        path = "/" + path
    return base_url.rstrip("/") + path


def scope_spec(spec: ApiSpec, scope, audit=None) -> ApiSpec:
    """Aplica a allowlist a cada endpoint do contrato (C1/C2/C3/C4).

    Modifica e devolve o MESMO ``ApiSpec`` com ``in_scope``/``resolved_url``
    preenchidos. Endpoints de host fora da allowlist ficam ``in_scope=False``.
    """
    for ep in spec.endpoints:
        resolved = _join(spec.base_url, ep.path)
        ep.resolved_url = resolved
        if not resolved:
            ep.in_scope = False
            ep.skip_reason = _UNRESOLVABLE
            if audit is not None:
                audit.log("spec_endpoint_skipped_out_of_scope",
                          endpoint_id=ep.id, method=ep.method, url=ep.path,
                          reason=ep.skip_reason, severity="warning")
            continue
        if scope.contains_url(resolved):
            continue
        ep.in_scope = False
        ep.skip_reason = "host fora da allowlist"
        if audit is not None:
            audit.log("spec_endpoint_skipped_out_of_scope",
                      endpoint_id=ep.id, method=ep.method, url=resolved,
                      reason=ep.skip_reason, severity="warning")
    return spec


def load_and_scope(path, scope, kind: Optional[str] = None, base_url: str = "",
                   audit=None) -> ApiSpec:
    """Fluxo completo: carrega, aplica escopo e emite os eventos de auditoria."""
    try:
        spec = load_spec(path, kind=kind, base_url=base_url)
    except ApiSpecError as e:
        if audit is not None:
            audit.log("spec_parse_degraded", stage="api_spec", reason=str(e),
                      source=str(path), severity="warning")
        raise
    scope_spec(spec, scope, audit=audit)
    if audit is not None:
        audit.log("spec_loaded", kind=spec.source, source=str(path),
                  sha256=spec.source_sha256, base_url=spec.base_url,
                  **spec.parse_stats(), issues=list(spec.issues))
    return spec
