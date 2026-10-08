"""
pentagent.retest.cases - Fase 14 / P5.2: reconstrucao do passo de reteste.

Transforma um ``RetestCase`` (extraido do laudo) em um passo EXECUTAVEL no
formato do registry tipado (``pentagent.tools.spec``):

    {"tool": "...", "params": {...}} -> comando canonico validado

Regras de honestidade (sem inferencia de classe de vulnerabilidade):

* caso insuficiente  -> ``inconclusivo`` (motivo = campos ausentes);
* sem ToolSpec equivalente -> ``inconclusivo`` (nao inventamos ferramenta);
* parametros obrigatorios ausentes/invalidos -> ``inconclusivo``;
* ferramentas que exigem credenciais (auth_login/browser_login) nunca sao
  reconstruidas automaticamente a partir do laudo -> ``inconclusivo``
  (evita reteste com credencial adivinhada ou vazada do relatorio).

O comando resultante continua obrigado a passar pelo Guard/Scope/HITL no
runner (P5.5).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from pentagent.retest.report_parser import RetestCase
from pentagent.tools.spec import (ToolValidationError, build_command,
                                  canonical_tool, get_spec)

CREDENTIAL_TOOLS = ("auth_login", "browser_login")
_UNKNOWN_STATUS = "inconclusivo"
READY = "pronto"

# Metodos cujo payload precisa ir no corpo da requisicao.
_BODY_METHODS = ("post", "put", "patch", "delete")


@dataclass
class RetestStep:
    """Passo de reteste reconstruido (ou o motivo de nao reconstruir)."""

    case_id: str = ""
    status: str = _UNKNOWN_STATUS
    tool: str = ""
    params: Dict[str, Any] = field(default_factory=dict)
    command: str = ""
    reason: str = ""
    assumptions: List[str] = field(default_factory=list)
    call: Dict[str, Any] = field(default_factory=dict)

    @property
    def ready(self) -> bool:
        return self.status == READY

    def to_dict(self) -> dict:
        return {
            "case_id": self.case_id,
            "status": self.status,
            "tool": self.tool,
            "params": dict(self.params),
            "command": self.command,
            "reason": self.reason,
            "assumptions": list(self.assumptions),
            "call": dict(self.call),
        }


def _inconclusive(case: RetestCase, reason: str) -> RetestStep:
    return RetestStep(case_id=case.case_id, status=_UNKNOWN_STATUS,
                      reason=reason)


# --------------------------------------------------------------------------- #
# 1) Resolucao de URL / host (sem adivinhar subdominio nem porta)
def absolute_url(case: RetestCase) -> "tuple[str, List[str]]":
    """Monta a URL absoluta do alvo, devolvendo (url, suposicoes).

    Se ``endpoint`` ja for absoluto, e usado como esta. Se ``target`` tiver
    esquema, ele e a base. Caso contrario assume ``http://<target>`` - e essa
    suposicao e REGISTRADA (o reteste deve poder ser auditado quanto a isso).
    """
    endpoint = (case.endpoint or "").strip()
    target = (case.target or "").strip()
    assumptions: List[str] = []
    if endpoint:
        if _is_absolute(endpoint):
            return endpoint, assumptions
        base = target
        if not base:
            assumptions.append("endpoint relativo sem target: assumido http://")
            return "http://" + endpoint.lstrip("/"), assumptions
        if not _is_absolute(base):
            assumptions.append(
                f"esquema ausente em '{base}': assumido http://")
            base = "http://" + base
        return base.rstrip("/") + "/" + endpoint.lstrip("/"), assumptions
    if target:
        if _is_absolute(target):
            return target, assumptions
        assumptions.append(f"esquema ausente em '{target}': assumido http://")
        return "http://" + target, assumptions
    return "", assumptions


def _is_absolute(value: str) -> bool:
    """True apenas para URL http/https real.

    ``urlparse('alvo.local:8443').scheme`` devolve 'alvo.local' (o RFC permite
    '.', '+-' no esquema), o que faria 'host:porta' passar por URL absoluta e
    perder o host. Por isso so http/https com hostname contam como absolutos.
    """
    try:
        parsed = urlparse(value)
    except ValueError:
        return False
    return parsed.scheme in ("http", "https") and bool(parsed.hostname)


def host_of(case: RetestCase) -> str:
    """Host (sem porta) do alvo declarado, para checagem de escopo."""
    for candidate in (case.endpoint, case.target):
        candidate = (candidate or "").strip()
        if not candidate:
            continue
        if _is_absolute(candidate):
            return (urlparse(candidate).hostname or "").lower()
        # host puro, host:porta ou caminho
        return re.split(r"[:/]", candidate, 1)[0].strip().lower()
    return ""


# --------------------------------------------------------------------------- #
# 2) Resolucao de ferramenta
def _tool_candidates(case: RetestCase) -> "list[str]":
    out: List[str] = []
    if case.tool.strip():
        out.append(case.tool.strip())
    cmd = (case.reproduced_by or "").strip()
    if cmd:
        out.append(cmd.split()[0])
    return out


def resolve_tool(case: RetestCase) -> Optional[str]:
    """Mapeia o laudo para um ToolSpec canonico, ou ``None`` se nao houver."""
    for cand in _tool_candidates(case):
        spec = get_spec(cand)
        if spec is not None:
            return canonical_tool(cand)
    # Inferencia minima e conservadora: uma requisicao HTTP declarada com
    # metodo+endpoint equivale a http_request (nao inferimos classe de vuln).
    if case.method.strip() and (case.endpoint.strip() or case.target.strip()):
        return canonical_tool("http_request")
    return None


# --------------------------------------------------------------------------- #
# 3) Parametros por ferramenta
def _params_for(tool: str, case: RetestCase) -> "tuple[Optional[dict], list[str], str]":
    url, assumptions = absolute_url(case)
    method = (case.method or "get").strip().lower()
    if tool == "http_request":
        params: Dict[str, Any] = {
            "method": method if method in ("get", "head", "post", "put",
                                           "delete") else "get",
            "url": url,
            "follow": True,
        }
        if method not in ("get", "head", "post", "put", "delete"):
            assumptions.append(f"metodo '{method}' nao suportado: assumido get")
        if case.payload and method in _BODY_METHODS:
            params["body"] = case.payload
        return params, assumptions, ""
    if tool == "http_probe":
        return {"urls": [url]}, assumptions, ""
    if tool == "sqlmap_run":
        params = {"url": url}
        if case.param.strip():
            params["param"] = case.param.strip()
        return params, assumptions, ""
    if tool in ("dirsearch_run", "feroxbuster_run", "dir_fuzz"):
        key = "base" if tool == "dir_fuzz" else "url"
        return {key: url}, assumptions, ""
    if tool == "nmap_scan":
        host = host_of(case)
        if not host:
            return None, assumptions, "sem host declarado para nmap_scan"
        return {"host": host, "profile": "safe"}, assumptions, ""
    if tool == "browser":
        return {"url": url}, assumptions, ""
    if tool == "search_exploit":
        query = (case.title or case.claim or "").strip()
        if not query:
            return None, assumptions, "sem termo de busca declarado"
        return {"query": query[:120]}, assumptions, ""
    if tool.startswith("bin_"):
        path = (case.target or "").strip()
        if not path:
            return None, assumptions, "sem caminho de artefato declarado"
        return {"path": path}, assumptions, ""
    if tool == "burp_mcp":
        host = host_of(case)
        if not host:
            return None, assumptions, "sem host declarado para burp_mcp"
        return {"action": "issues", "target": host}, assumptions, ""
    if tool in CREDENTIAL_TOOLS:
        return None, assumptions, (
            f"{tool} exige credenciais: reteste automatico nunca reconstroi "
            "credenciais a partir do laudo")
    return None, assumptions, f"sem mapeamento de parametros para '{tool}'"


# --------------------------------------------------------------------------- #
# 4) Entrada publica
def build_retest_step(case: RetestCase) -> RetestStep:
    """Reconstroi o passo de reteste de um caso do laudo anterior."""
    if not case.sufficient:
        return _inconclusive(
            case, "dados insuficientes no laudo (ausente: "
                  + ", ".join(case.missing or ["?"]) + ")")
    tool = resolve_tool(case)
    if not tool or get_spec(tool) is None:
        hint = case.tool or case.reproduced_by or ""
        return _inconclusive(
            case, "sem ferramenta equivalente no registry tipado"
                  + (f" (laudo declarou '{hint.strip()[:60]}')" if hint else ""))
    params, assumptions, problem = _params_for(tool, case)
    if params is None:
        return _inconclusive(case, problem)
    if not params.get("url") and "url" in params:
        return _inconclusive(case, "URL do alvo vazia apos reconstrucao")
    try:
        command = build_command(tool, params)
    except ToolValidationError as exc:
        return _inconclusive(case, f"parametros invalidos para '{tool}': {exc}")
    step = RetestStep(case_id=case.case_id, status=READY, tool=tool,
                      params=params, command=command,
                      reason="passo reconstruido a partir do laudo anterior",
                      assumptions=assumptions,
                      call={"tool": tool, "params": params})
    return step
