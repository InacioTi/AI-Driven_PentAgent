"""
pentagent.knowledge - Memoria ESTRUTURADA do alvo (grafo) + RAG + MITRE.

Pacote da Fase 4/5:

  - ``TargetGraph`` (este modulo): grafo do alvo (ativos, portas, endpoints,
    credenciais, sessoes, vulnerabilidades e arestas).
  - ``pentagent.knowledge.rag``: indice local (BM25, offline) sobre
    writeups/PoCs/CVE e a ferramenta de retrieval ``search_exploit``.
  - ``pentagent.knowledge.mitre``: mapeamento achado -> tecnica MITRE ATT&CK
    e visao de kill-chain / cobertura por tecnica.

O grafo e serializado em ``state.json`` de forma retrocompativel: estados
antigos (sem ``graph``) carregam normalmente e sao migrados para um grafo
vazio.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional
from urllib.parse import urlparse

def _origin(url: str) -> str:
    """Normaliza ``scheme://host[:port]`` (mesma regra do SessionStore)."""
    u = urlparse(url or "")
    if not u.scheme or not u.netloc:
        return ""
    return f"{u.scheme}://{u.netloc}"


# fases nas quais cada tipo de no e mais relevante (projecao "relevance-aware")
_PHASE_FOCUS = {
    "recon": ("assets", "endpoints"),
    "enumerate": ("assets", "endpoints"),
    "test": ("endpoints", "vulns"),
    "exploit": ("endpoints", "credentials", "sessions", "vulns"),
    "verify": ("vulns",),
}


@dataclass
class TargetGraph:
    """Grafo do alvo: nos deduplicados por chave natural + arestas tipadas."""
    assets: Dict[str, dict] = field(default_factory=dict)       # host -> {host, ports[], sources[]}
    endpoints: Dict[str, dict] = field(default_factory=dict)    # url  -> {url, status, method, sources[]}
    credentials: List[dict] = field(default_factory=list)       # {username, secret, target, source}
    sessions: Dict[str, dict] = field(default_factory=dict)     # target -> {cookies{}, headers{}, source}
    vulns: List[dict] = field(default_factory=list)             # {id, target, category, parameter, title, technique}
    edges: List[dict] = field(default_factory=list)             # {src, dst, kind}
    # Fase 14 / P4.2: cache do resumo entre decisoes do Supervisor. `_version`
    # incrementa a cada MUTACAO do grafo; o resumo so e recalculado quando a
    # versao ou a chave (fase, max_items) muda. Nao entra em to_dict/from_dict.
    _version: int = 0
    _summary_cache: dict = field(default_factory=dict)

    def _bump(self) -> None:
        """Invalida o cache do resumo (chamado por toda mutacao do grafo)."""
        self._version += 1

    # ------------------------------------------------------------------ #
    # Ingestao de saidas estruturadas (Fase 3 -> Fase 4)
    def ingest(self, tool: str, parsed: dict, command: str = "") -> Dict[str, int]:
        """Mapeia a saida estruturada de uma ferramenta tipada no grafo.

        Retorna contagens do que foi adicionado (para auditoria/testes).
        """
        added = {"assets": 0, "endpoints": 0, "sessions": 0,
                 "credentials": 0}
        if not isinstance(parsed, dict):
            return added
        self._bump()
        from pentagent.tools.spec import canonical_tool  # lazy: evita ciclo
        tool = canonical_tool(tool)
        if tool == "nmap_scan":
            for h in parsed.get("hosts", []) or []:
                addr = h.get("address") or ""
                if not addr:
                    continue
                node = self.assets.setdefault(
                    addr, {"host": addr, "ports": [], "sources": []})
                if "nmap_scan" not in node["sources"]:
                    node["sources"].append("nmap_scan")
                    added["assets"] += 1
                for p in h.get("ports", []) or []:
                    if not self._add_port(node, p):
                        continue
                    self._link(addr, f"{addr}:{p.get('port')}", "port")
        elif tool in ("http_probe", "http_request", "dir_fuzz"):
            for u in (parsed.get("urls") or parsed.get("found") or []):
                url = u.get("url") if isinstance(u, dict) else str(u)
                if not url:
                    continue
                self._add_endpoint(url, status=u.get("status") if isinstance(u, dict) else None,
                                   method=("GET" if tool != "http_request" else self._method(command)))
                added["endpoints"] += 1
            # http_request sem lista: extrai URL do comando
            if tool == "http_request" and not parsed.get("urls"):
                url = self._url_from_command(command)
                if url:
                    self._add_endpoint(url, status=parsed.get("status"), method=self._method(command))
                    added["endpoints"] += 1
        elif tool in ("auth_login", "browser_login"):
            added.update(self._ingest_login(parsed, command))
        elif tool == "browser":
            for route in parsed.get("routes", []) or []:
                if not route:
                    continue
                self._add_endpoint(str(route))
                added["endpoints"] += 1
            url = parsed.get("url") or ""
            if url:
                self._add_endpoint(str(url), status=parsed.get("status"))
                added["endpoints"] += 1
        return added

    def _ingest_login(self, parsed: dict, command: str) -> Dict[str, int]:
        """Fase 6: persiste credenciais e sessao obtidas por ``auth_login``
        ou ``browser_login`` (mesmo formato de saida)."""
        out = {"sessions": 0, "credentials": 0}
        url = str(parsed.get("url") or self._url_from_command(command))
        user = str(parsed.get("username") or "")
        cookies = dict(parsed.get("cookies") or {})
        if user and url:
            before = len(self.credentials)
            self.add_credential(user, "", url)
            if len(self.credentials) > before:
                out["credentials"] += 1
        if url and cookies and parsed.get("login") == "OK":
            existed = bool(self.sessions.get(_origin(url) or url, {}).get("cookies"))
            self.add_session(url, cookies=cookies)
            if not existed:
                out["sessions"] += 1
        return out

    def _add_port(self, node: dict, port: dict) -> bool:
        self._bump()
        key = (port.get("port"), port.get("proto"))
        for existing in node["ports"]:
            if (existing.get("port"), existing.get("proto")) == key:
                return False
        node["ports"].append({
            "port": port.get("port"), "proto": port.get("proto"),
            "state": port.get("state"), "service": port.get("service"),
            "version": port.get("version"),
        })
        return True

    def _add_endpoint(self, url: str, status: Optional[int] = None,
                      method: str = "GET") -> None:
        self._bump()
        node = self.endpoints.setdefault(
            url, {"url": url, "status": None, "method": method, "sources": []})
        if status is not None:
            node["status"] = status
        if method:
            node["method"] = method

    # ------------------------------------------------------------------ #
    # Credenciais / sessoes (Fase 6 usa; log aqui desde ja)
    def add_credential(self, username: str, secret: str, target: str = "",
                       source: str = "auth_login") -> dict:
        self._bump()
        cred = {"username": username, "secret": secret, "target": target,
                "source": source}
        if not any(c["username"] == username and c["target"] == target
                   for c in self.credentials):
            self.credentials.append(cred)
            if target:
                self._link(target, f"cred:{username}", "auth")
        return cred

    def add_session(self, target: str, cookies: Optional[dict] = None,
                    headers: Optional[dict] = None, source: str = "auth_login") -> dict:
        self._bump()
        # chave canonica por ORIGEM (cookies valem para todo o host:porta)
        key = _origin(target) or target
        node = self.sessions.setdefault(key, {"cookies": {}, "headers": {},
                                             "source": source})
        node["cookies"].update(cookies or {})
        node["headers"].update(headers or {})
        return node

    def session_headers(self, target: str) -> Dict[str, str]:
        """Headers (cookies + extras) prontos para REUSO em requests futuras."""
        node = self.sessions.get(_origin(target) or target)
        if not node:
            return {}
        hdrs = dict(node.get("headers") or {})
        cookies = node.get("cookies") or {}
        if cookies:
            hdrs["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
        return hdrs

    # ------------------------------------------------------------------ #
    # Vulnerabilidades + arestas
    def sync_vuln(self, fid: str, target: str, title: str, category: str = "",
                  parameter: str = "", technique: str = "") -> None:
        self._bump()
        for v in self.vulns:
            if v["id"] == fid:
                v.update({"target": target, "title": title,
                          "category": category, "parameter": parameter,
                          "technique": technique or v.get("technique", "")})
                return
        self.vulns.append({"id": fid, "target": target, "title": title,
                           "category": category, "parameter": parameter,
                           "technique": technique})
        if target:
            self._link(target, f"vuln:{fid}", "exposes")

    def _link(self, src: str, dst: str, kind: str) -> None:
        self._bump()
        edge = {"src": src, "dst": dst, "kind": kind}
        if edge not in self.edges:
            self.edges.append(edge)

    # ------------------------------------------------------------------ #
    @staticmethod
    def _method(command: str) -> str:
        toks = (command or "").split()
        if len(toks) >= 2 and toks[0].lower() == "http_request":
            return toks[1].upper()
        return "GET"

    @staticmethod
    def _url_from_command(command: str) -> str:
        for tok in (command or "").split():
            if tok.startswith(("http://", "https://")):
                return tok
        return ""

    # ------------------------------------------------------------------ #
    def summary(self, phase: str = "", max_items: int = 12) -> str:
        """Resumo compacto e RELEVANCE-AWARE do grafo para o prompt.

        Fase 14 / P4.2: memoizado por (versao, fase, max_items). O Supervisor
        chama `summary()` a cada passo; sem cache o resumo seria reconstruido a
        partir do mesmo grafo repetidamente. A versao so muda quando o grafo muda,
        entao uma decisao sobre um grafo inalterado reaproveita o texto.
        """
        cache_key = (self._version, (phase or "").strip(), max_items)
        cached = self._summary_cache.get(cache_key)
        if cached is not None:
            return cached
        result = self._render_summary(phase, max_items)
        # mantem apenas a ultima versao em cache (evita crescimento ilimitado)
        self._summary_cache = {cache_key: result}
        return result

    def _render_summary(self, phase: str = "", max_items: int = 12) -> str:
        focus = _PHASE_FOCUS.get((phase or "").strip(), ())
        lines: List[str] = []
        if "assets" in focus or not focus:
            lines.append(f"ATIVOS ({len(self.assets)}):")
            for a in list(self.assets.values())[:max_items]:
                ports = ", ".join(
                    f"{p.get('port')}/{p.get('proto')}"
                    + (f"({p.get('service')})" if p.get("service") else "")
                    for p in a.get("ports", [])[:8])
                lines.append(f"  - {a['host']}: {ports or 'sem portas mapeadas'}")
        if "endpoints" in focus or not focus:
            lines.append(f"ENDPOINTS ({len(self.endpoints)}):")
            for e in list(self.endpoints.values())[:max_items]:
                st = e.get("status")
                lines.append(f"  - {e['url']} [{st if st is not None else '?'}]")
        if "credentials" in focus or "sessions" in focus:
            if self.credentials:
                lines.append(f"CREDENCIAIS ({len(self.credentials)}): " + ", ".join(
                    f"{c['username']}@{c.get('target', '')}" for c in self.credentials[:8]))
            if self.sessions:
                lines.append("SESSOES ATIVAS: " + ", ".join(list(self.sessions)[:8]))
        if "vulns" in focus or not focus:
            lines.append(f"VULNS NO GRAFO ({len(self.vulns)}):")
            for v in self.vulns[:max_items]:
                lines.append(f"  - {v['id']} [{v.get('category') or '-'}] {v['title']} @ {v['target']}")
        if not lines:
            return "GRAFO DO ALVO: vazio"
        return "\n".join(lines)

    # ------------------------------------------------------------------ #
    def coverage_report(self) -> Dict[str, object]:
        """Medida de QUALIDADE do reconhecimento, nao so quantidade (achado
        da auditoria de arquitetura, 2026-11-27: "precisamos identificar
        formas de medir a qualidade do reconhecimento, nao apenas sua
        quantidade"). Contar achados/endpoints nao diz se o recon foi RASO
        (achou um caminho protegido e nunca voltou nele) ou PROFUNDO (todo
        lead interessante foi acompanhado ate uma decisao). Deterministico,
        derivado inteiramente do que ja esta no grafo - nunca inventa dado,
        nunca chama LLM, nunca conta "mais passos" como progresso por si so.

        O sinal mais acionavel aqui e ``protected_endpoints_unexplored``:
        endpoints que RETORNARAM 401/403 (um lead genuinamente interessante -
        algo existe e esta protegido) mas que nenhum achado do grafo
        referencia ainda. Um numero alto e um indicio concreto e objetivo de
        recon raso, independente de quantos achados o run produziu no total.
        """
        endpoints = list(self.endpoints.values())
        probed = [e for e in endpoints if e.get("status") is not None]
        unprobed = [e for e in endpoints if e.get("status") is None]
        protected = [e for e in probed
                    if int(e.get("status") or 0) in (401, 403)]
        # Casamento por CONTENCAO de texto (nao igualdade exata): o campo
        # ``target`` de um achado e texto livre do Synth, nao garantidamente
        # identico a URL canonica do endpoint no grafo.
        vuln_targets = [str(v.get("target") or "") for v in self.vulns]

        def _acompanhado(url: str) -> bool:
            return any(url in t or (t and t in url) for t in vuln_targets if t)

        protected_followed_up = [e for e in protected
                                 if _acompanhado(e["url"])]
        protected_unexplored = [e for e in protected
                                if not _acompanhado(e["url"])]
        methods = sorted({e.get("method") for e in endpoints if e.get("method")})
        total_ports = sum(len(a.get("ports") or []) for a in self.assets.values())
        return {
            "assets": len(self.assets),
            "endpoints": len(endpoints),
            "endpoints_probed": len(probed),
            "endpoints_unprobed": len(unprobed),
            "protected_endpoints": len(protected),
            "protected_endpoints_followed_up": len(protected_followed_up),
            "protected_endpoints_unexplored": len(protected_unexplored),
            "distinct_http_methods": methods,
            "ports_per_asset": (round(total_ports / len(self.assets), 2)
                               if self.assets else 0.0),
        }

    # ------------------------------------------------------------------ #
    def to_dict(self) -> dict:
        return {
            "assets": self.assets,
            "endpoints": self.endpoints,
            "credentials": self.credentials,
            "sessions": self.sessions,
            "vulns": self.vulns,
            "edges": self.edges,
        }

    @staticmethod
    def from_dict(d: Optional[dict]) -> "TargetGraph":
        d = d or {}
        return TargetGraph(
            assets=dict(d.get("assets", {})),
            endpoints=dict(d.get("endpoints", {})),
            credentials=list(d.get("credentials", [])),
            sessions=dict(d.get("sessions", {})),
            vulns=list(d.get("vulns", [])),
            edges=list(d.get("edges", [])),
        )
