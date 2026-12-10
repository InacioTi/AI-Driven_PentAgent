"""
pentagent.reporting.viewer - WEB VIEWER LOCAL, read-only (Fase 14 / P2.3).

Objetivo: visualizar o que JA existe em `runs/` (audit.jsonl, state.json) sem
nuvem, sem CDN e sem websockets - apenas HTML/SVG/CSS embutidos, servidos em
loopback. Nenhum schema novo e persistido: tudo aqui e uma VIEW derivada.

Guardrails (todos verificados em tests/test_p2_viewer.py):

  * C1 - nada de credencial na UI: todo dado passa por `redact_obj` (P1.1) antes
    de ser renderizado ou serializado.
  * C2 - READ-ONLY por padrao: so responde GET. Nao existe start_run nem kill
    aqui. Metodo != GET -> 405 - COM UMA UNICA EXCECAO deliberada (Fase 23-B):
    quando o viewer sobe com `--hitl-ui` (default: desligado), `POST
    /api/run/<id>/approve` responde um portao HITL ESPECIFICO que o PROPRIO
    agente ja abriu (`kind`/`key` tem que bater com o que esta em
    `hitl_pending.json`) - nunca um comando arbitrario, nunca bypassa
    Guard/Scope. Com `hitl_enabled=False` (o padrao), essa rota devolve 403 e
    o viewer continua 100% read-only.
  * C3 - sem path traversal: `run_id` e validado contra a lista de runs
    conhecidos; nunca e concatenado direto no caminho. Desconhecido -> 404.
  * C4 - exposicao de rede: bind em 127.0.0.1 por padrao. Bind externo exige
    `--password` explicito (fail-closed, nunca silencioso) - ver C9/C10.
  * C5 - lancar um run pela web (Fase 25, opt-in via `--launch-ui`, default
    DESLIGADO) e a UNICA excecao que de fato inicia uma acao ofensiva nova
    a partir do viewer - por isso e o ponto mais parecido com o padrao que
    tornou o ARTEX perigoso (FBI FLASH-20261113-001: consoles sem
    autenticacao conseguindo disparar operacoes remotamente). Diferencas
    deliberadas em relacao ao ARTEX: (1) `--launch-ui` EXIGE `--password`
    SEMPRE, mesmo em bind loopback (nao e opcional como nas outras rotas);
    (2) habilita `--hitl-ui` automaticamente - nenhum comando CAUTION do
    run lancado e auto-aprovado, o operador aprova pela MESMA pagina;
    (3) nunca aceita `--yes`/auto-aprovacao via formulario; (4) alvo/tipo/
    escopo passam por `--target=...` (forma com `=`) para nunca serem
    interpretados como uma flag adicional do CLI, mesmo que o operador
    digite algo comecando com `-`; (5) o Guard/Scope do processo `pentagent
    run` lancado e o MESMO de sempre - o viewer so monta o argv e chama
    `subprocess.Popen`, nunca pula a validacao.

  * C6 - configuracao persistida (`/settings`, Fase 48, mesmo opt-in de
    C5 - exige `--launch-ui` + `--password`): grava defaults de provider/
    modelo/base-url/chave de API num arquivo JSON dentro do runs-dir
    (`.viewer_settings.json`, permissao 0600 desde a criacao, NUNCA
    versionado - ver `.gitignore`). So pre-preenche o formulario de
    lancar run (`render_launch_form`) e serve de fallback quando o
    formulario e enviado sem esses campos (`launch_run`) - nunca e lido
    pelo Guard/Scope nem influencia qualquer decisao de autorizacao. A
    chave salva NUNCA e devolvida ao navegador em texto puro - a pagina
    so mostra uma versao mascarada (`_mask_secret`, so os ultimos 4
    caracteres) pra o operador confirmar QUAL chave esta salva.

  * C7 - consumo da OpenRouter (`/usage`, Fase 49, mesmo opt-in de C5/C6):
    PRIMEIRA rota do viewer que faz uma chamada de rede de verdade - toda
    outra rota so le arquivos locais (`runs/`, `.viewer_settings.json`).
    `fetch_openrouter_usage` consulta `GET https://openrouter.ai/api/v1/
    key` com a chave ja salva em `/settings` (nunca pede uma chave nova
    nem aceita uma via query string - um segredo em URL fica em logs de
    proxy/historico do navegador). So tenta quando o provider salvo e
    EXATAMENTE "openrouter" - nunca adivinha um endpoint de outro
    provider. Qualquer falha (rede fora do ar, timeout, 401, JSON
    inesperado) vira uma mensagem de erro - nunca uma excecao que
    derrubaria o viewer, e nunca inclui a chave crua na mensagem.

  * C8 - dashboard agregado (`/dashboard`, Fase 50): so leitura, mesma
    classe de seguranca de `/`, `/inbox` e `/history` (sem opt-in extra,
    sem chamada de rede) - so soma o que `run_summary` ja calcula por run
    (achados confirmados, custo USD ja medido na trilha de auditoria).
    Nenhum valor novo e estimado aqui, so agregado entre runs.

  * C9 - login usuario/senha com sessao por cookie (Fase 53, substitui o
    cookie de token da Fase 51): o operador autentica uma vez em `/login`
    (usuario+senha configurados via `--username`/`--password`, comparados
    com `hmac.compare_digest` - tempo constante, nunca `==` puro). Sucesso
    gera um id de sessao aleatorio (`secrets.token_urlsafe`, nunca a senha
    em si) guardado em MEMORIA do processo (nunca em disco) com validade de
    12h, devolvido num cookie `pentagent_session` (`HttpOnly` - JS da
    propria pagina nao le; `SameSite=Lax` - nunca enviado num POST
    cross-site, so em navegacao normal dentro do proprio viewer; sem
    `Secure` porque o uso padrao e HTTP em loopback). Rota HTML sem sessao
    valida -> redirect 303 pra `/login` (nunca 401 cru, pra nao forcar o
    operador a digitar usuario/senha na URL); rota `/api/*` sem sessao
    valida -> 401 (cliente programatico, nao navegador - ver C10). `POST
    /logout` invalida a sessao atual. `SameSite=Lax` e o motivo de isso nao
    abrir CSRF contra `/api/launch`/`/api/settings`: um POST disparado por
    outro site NUNCA leva o cookie, so uma navegacao normal (GET) dentro do
    proprio viewer leva - e todas as rotas que mudam algo aqui sao POST.

  * C10 - acesso programatico (scripts/curl, Fase 53): alternativa ao
    cookie de sessao, aceita HTTP Basic Auth (`Authorization: Basic
    base64(usuario:senha)`) com as MESMAS credenciais de `/login`,
    comparadas da mesma forma (`hmac.compare_digest`). Nunca aceita
    usuario/senha via query string (apareceria em logs de proxy/historico
    do navegador) - so header ou cookie de sessao.

  * C11 - config de LLM por papel (`/llm`, Fase 54): so leitura, mesma
    classe de seguranca de `/`, `/inbox`, `/history` e `/dashboard` (sem
    opt-in extra, sem chamada de rede) - resolve o mesmo mapeamento
    papel->provider/modelo que `pentagent.config.resolve_all` ja calcula
    pro CLI (env var > `config/roles.yaml` > default de `/settings`),
    nunca uma logica nova. So mostra se uma chave de API foi DETECTADA
    (variavel de ambiente presente OU chave salva em `/settings` pro
    provider certo) e se existe entrada na tabela de precos
    (`pentagent/pricing.py`) - NUNCA a chave em si (mesma regra C1 de
    sempre).

  * C12 - inventario de ativos/escopo (`/ativos`, Fase 56): so leitura,
    mesma classe de seguranca de `/dashboard`/`/llm`/`/inbox` - agrega por
    HOST (reusando `target_host()` ja existente desde a Fase 34/
    `history.py`, mesmo criterio de agrupamento do `/history`, nunca uma
    heuristica nova) quantos runs/achados cada ativo ja acumulou. Nenhum
    dado novo e inventado, so contagem do que `state.targets`/achados ja
    tinham.

  * C13 - log de trafego/requisicoes cross-run (`/trafego`, Fase 57): so
    leitura, mesma classe de seguranca de `/ativos`/`/llm`/`/inbox` -
    junta os eventos `command_generated`/`guard`/`executed` do MESMO
    `step` de CADA `audit.jsonl` conhecido (ja existente desde a Fase 14/
    22/37, mesma fonte do feed de raciocinio), filtrando pra ferramentas
    que de fato fazem chamada de rede (`pentagent.reporting.traffic.
    HTTP_TRAFFIC_TOOLS`). Nenhum evento novo e gravado nem reinterpretado
    - so reconstroi, a partir da trilha deterministica ja gravada, uma
    linha por "requisicao" (ferramenta/comando/veredito do Guard/codigo de
    saida/duracao).

Custo: `cost.brl` fica `None` de proposito - o projeto nao tem tabela de
CONVERSAO em BRL configurada, entao nao inventamos esse valor. Ja `cost.usd` e
real (Fase 50): soma de `cost_usd` por chamada, ja medido/estimado e gravado
no audit.jsonl pela Fase 15 (tokens x tabela deterministica em
`pentagent/pricing.py`) - esta pagina so agrega o que ja existia.
"""
from __future__ import annotations

import base64
import hmac
import ipaddress
import json
import os
import re
import secrets
import subprocess
import sys
import time
from datetime import datetime, timezone
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import parse_qs, quote, unquote, urlparse

from pentagent.reporting import hitl_bridge as _hitl
from pentagent.reporting import steering_bridge as _steer
from pentagent.reporting import ingest_bridge as _ingest
from pentagent.knowledge import mitre as _mitre
from pentagent.knowledge import techniques as _techniques
from pentagent.reporting import timing as _timing
from pentagent.safety import confidence as _confidence
from pentagent.safety.redact import redact_obj
from collections import Counter

from pentagent.tools.httpclient import HttpClient, HttpClientError

_HTML_ESCAPE = {"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}
_RUN_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8787


class ViewerError(ValueError):
    """Erro de configuracao do viewer (fail-closed)."""


# --------------------------------------------------------------------------- #
# Helpers
def _esc(text) -> str:
    """Escapa texto para HTML (defesa em profundidade contra XSS de dado cru)."""
    s = "" if text is None else str(text)
    return "".join(_HTML_ESCAPE.get(c, c) for c in s)


def is_loopback(host: str) -> bool:
    """True se o host de bind e loopback (nao expoe na rede)."""
    h = (host or "").strip().lower()
    if h in ("localhost", ""):
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _runs_dir(runs_dir) -> Path:
    return Path(runs_dir if runs_dir else Path(__file__).resolve().parent.parent.parent / "runs")


def known_runs(runs_dir=None) -> List[str]:
    """Ids de runs que existem em disco (dirs com state.json). Ordenado."""
    base = _runs_dir(runs_dir)
    if not base.exists():
        return []
    out = [p.name for p in base.iterdir()
           if p.is_dir() and not p.name.startswith(".")
           and (p / "state.json").exists()]
    return sorted(out)


def resolve_run_id(run_id: str, runs_dir=None) -> Optional[str]:
    """Valida `run_id` contra a lista conhecida (C3). None = nao encontrado.

    Nunca montamos caminho com o valor cru do pedido: so ids que existem na
    listagem de disco passam.
    """
    rid = unquote(run_id or "").strip()
    if not _RUN_ID_RE.match(rid):
        return None
    return rid if rid in set(known_runs(runs_dir)) else None


def _read_events(run_path: Path) -> List[dict]:
    p = run_path / "audit.jsonl"
    if not p.exists():
        return []
    out: List[dict] = []
    for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return out


def _load_state(run_path: Path):
    from pentagent.memory import RunState
    p = run_path / "state.json"
    if not p.exists():
        return None
    try:
        return RunState.load(p)
    except Exception:
        return None


# --------------------------------------------------------------------------- #
# View derivada (em memoria, read-only)
def run_summary(run_id: str, runs_dir=None) -> Optional[dict]:
    """Monta o JSON derivado do run. None se o run nao existir (ou id invalido)."""
    rid = resolve_run_id(run_id, runs_dir)
    if rid is None:
        return None
    base = _runs_dir(runs_dir)
    run_path = base / rid
    state = _load_state(run_path)
    events = _read_events(run_path)

    findings = list(getattr(state, "findings", []) or [])
    by_sev: Dict[str, int] = {}
    for f in findings:
        sev = getattr(f, "severity", "Info") or "Info"
        by_sev[sev] = by_sev.get(sev, 0) + 1

    t = _timing.audit_timing(events)
    eff = _timing.efficiency(t, _timing.load_baseline())

    llm_calls = sum(1 for e in events if e.get("event") == "llm_call")

    # Fase 50: agrega o que a Fase 15 ja grava por chamada (tokens/custo
    # medidos ou estimados, nunca inventados aqui) - antes descartado por
    # esta pagina, que so contava `llm_calls`.
    def _num(v, cast):
        try:
            return cast(v)
        except (TypeError, ValueError):
            return cast(0)

    _llm_events = [e for e in events if e.get("event") == "llm_call"]
    _tokens_in = sum(_num(e.get("tokens_in", 0), int) for e in _llm_events)
    _tokens_out = sum(_num(e.get("tokens_out", 0), int) for e in _llm_events)
    _cost_usd = sum(_num(e.get("cost_usd", 0.0), float) for e in _llm_events)
    _usage_srcs = Counter((e.get("usage_source") or "") for e in _llm_events)
    _usage_source = _usage_srcs.most_common(1)[0][0] if _usage_srcs else ""
    _providers = Counter(e.get("provider") for e in _llm_events if e.get("provider"))
    _models = Counter(e.get("model") for e in _llm_events if e.get("model"))
    _provider_dom = (_providers.most_common(1)[0][0] if _providers
                     else (getattr(state, "provider", "") if state else ""))
    _model_dom = (_models.most_common(1)[0][0] if _models
                 else (getattr(state, "model", "") if state else ""))

    graph = getattr(state, "graph", None) if state else None
    gdict = graph.to_dict() if graph is not None else {
        "assets": {}, "endpoints": {}, "credentials": [], "vulns": [],
        "edges": [],
    }
    # Fase 68: cobertura de recon (ver pentagent/knowledge/__init__.py -
    # coverage_report, achado da auditoria de arquitetura 2026-11-27) - ate
    # aqui so aparecia no relatorio final (pentagent/reporting/report.py),
    # nunca ENQUANTO o run estava rodando. Deterministico, derivado do
    # grafo, nunca inventado aqui.
    coverage = (graph.coverage_report() if graph is not None else {
        "assets": 0, "endpoints": 0, "endpoints_probed": 0,
        "endpoints_unprobed": 0, "protected_endpoints": 0,
        "protected_endpoints_followed_up": 0,
        "protected_endpoints_unexplored": 0, "distinct_http_methods": [],
        "ports_per_asset": 0.0,
    })

    summary = {
        "run_id": rid,
        "mode": getattr(state, "mode", "") if state else "",
        "engagement": getattr(state, "engagement", "") if state else "",
        "created": getattr(state, "created", "") if state else "",
        "targets": list(getattr(state, "targets", []) or []) if state else [],
        "done": bool(getattr(state, "done", False)) if state else False,
        "phase_status": dict(getattr(state, "phase_status", {}) or {}) if state else {},
        # Fase 23-B: so CONTAGENS aqui (o grafo detalhado - nos/arestas - vem
        # de `graph_view`, numa pagina/endpoint proprios, para nao inflar o
        # payload do resumo do run).
        "graph": {
            "assets": len(gdict.get("assets") or {}),
            "endpoints": len(gdict.get("endpoints") or {}),
            "credentials": len(gdict.get("credentials") or []),
            "vulns": len(gdict.get("vulns") or []),
            "edges": len(gdict.get("edges") or []),
        },
        # Fase 23-B: portao HITL pendente (se o run estiver usando
        # `--hitl-ui`) - None quando nao ha nada pendente. `redact_obj`
        # abaixo cobre o campo "what" (titulo do item/fase), que pode conter
        # texto arbitrario do checklist.
        "hitl_pending": _hitl.read_pending(run_path),
        # Fase 66: historico de diretivas de steering ja mandadas (sem
        # consumir/avancar nenhum offset - read_all e so leitura, igual ao
        # hitl_pending acima). Vazio em runs que nunca usaram --steering-ui.
        "steering_directives": _steer.read_all(run_path),
        # Fase 69: historico de capturas externas ja mandadas (so leitura,
        # mesmo espirito de steering_directives acima) - o que de fato
        # entrou no grafo (aceita) ou nao (fora de escopo) e decidido pelo
        # Orchestrator a cada passo (_apply_external_ingest), nunca aqui.
        "external_ingest_captures": _ingest.read_all(run_path),
        "findings": {
            "total": len(findings),
            "by_severity": by_sev,
            "by_confidence": _confidence.bands_summary(findings),
            # Fase 68: metrica dupla achado-confirmado vs achado-convertido.
            # "confirmado" e a DECLARACAO do Synth (status=="confirmado",
            # ver pentagent/memory.py) - pode ser so alegacao, sem evidencia
            # independente. "convertido" (banda de confianca "alta", ver
            # pentagent/safety/confidence.py) exige captura reproduzivel E
            # promocao pelos dois sinais independentes - so esse realmente
            # "converteu" de candidato pra algo confiavel o bastante pra
            # reportar com autoridade. O gap entre os dois numeros e o sinal
            # mais acionavel: achados que o modelo ALEGA confirmar mas que a
            # verificacao independente ainda nao promoveu.
            "conversion": {
                "confirmados_pelo_synth": sum(
                    1 for f in findings
                    if str(getattr(f, "status", "") or "") == "confirmado"),
                "convertidos_alta_confianca": sum(
                    1 for f in findings
                    if _confidence.score_finding(f).band == "alta"),
            },
            "items": [
                {
                    "id": getattr(f, "id", ""),
                    "title": getattr(f, "title", ""),
                    "severity": getattr(f, "severity", ""),
                    "status": getattr(f, "status", ""),
                    "target": getattr(f, "target", ""),
                    "confidence": getattr(f, "confidence", 0.0),
                    "confidence_band": getattr(f, "confidence_band", ""),
                    "verified": bool(getattr(f, "evidence_verified", False)),
                    "category": _techniques.category_for_finding(f),
                }
                for f in findings
            ],
            # Fase 29 (task): precisao do agente por classe de vulnerabilidade
            # (ver pentagent/knowledge/techniques.py:category_stats) -
            # confirmados vs falso-positivo entre o que JA foi decidido.
            "by_category": _techniques.category_stats(findings),
        },
        # Fase 31: mapeamento MITRE ATT&CK por achado (deterministico,
        # offline - ver pentagent/knowledge/mitre.py), reaproveitado do
        # relatorio Markdown para o viewer web tambem mostrar a
        # kill-chain/tatica de cada achado, nao so a severidade.
        "mitre": {
            "rows": _mitre.table_rows(findings),
            "coverage": _mitre.coverage(findings),
        },
        # Custo: sem tabela de CONVERSAO em BRL configurada -> nao inventamos
        # BRL (`brl` continua None de proposito). O custo em USD (`usd`) e
        # REAL, nao uma estimativa desta pagina: vem de tokens medidos pelo
        # provedor (ou aproximados por caracteres, ver `usage_source`) vezes
        # a tabela deterministica em `pentagent/pricing.py` (Fase 15), ja
        # gravado por chamada no audit.jsonl - aqui so somamos.
        "cost": {
            "brl": None,
            "llm_calls": llm_calls,
            "basis": "BRL sem tabela de conversao configurada (custo acima ja em USD real, ver pentagent/pricing.py)",
            "usd": round(_cost_usd, 6),
            "tokens_in": _tokens_in,
            "tokens_out": _tokens_out,
            "usage_source": _usage_source,
            "provider": _provider_dom,
            "model": _model_dom,
        },
        "timing": {
            "total_s": t["total_s"],
            "tool_s": t["tool_s"],
            "decision_s": t["decision_s"],
            "phase_tool_s": dict(t["phase_tool_s"]),
            "executed": t["executed"],
            "speedup": eff["factor"],
            "manual_hours": eff["manual_hours"],
        },
        "events": len(events),
        "coverage": coverage,
    }
    # C1: redacao P1.1 em TODO o payload derivado antes de sair para a UI.
    return redact_obj(summary)


def run_timing(run_id: str, runs_dir=None) -> Optional[dict]:
    """Bloco de tempo do P4 para a UI (`GET /api/run/<id>/timing`)."""
    s = run_summary(run_id, runs_dir)
    return s["timing"] if s else None


_GRAPH_KIND_ORDER = ("asset", "port", "endpoint", "credential", "vuln")


def graph_view(run_id: str, runs_dir=None) -> Optional[dict]:
    """Nos/arestas do grafo de ativos (`GET /run/<id>/graph`, Fase 23-B).

    Os ids dos nos seguem EXATAMENTE a convencao de `TargetGraph._link`
    (`pentagent/knowledge/__init__.py`) para que as arestas gravadas pelo
    agente resolvam contra os nos aqui montados: ativo = host; porta =
    `"{host}:{porta}"`; credencial = `"cred:{username}"` (NUNCA o segredo -
    so o nome de usuario entra no id/label, igual ao resto do projeto);
    vulnerabilidade = `"vuln:{id}"`. Arestas cujo src/dst nao bate com
    nenhum no conhecido sao descartadas (defesa em profundidade: nunca
    desenha uma ponta solta).
    """
    rid = resolve_run_id(run_id, runs_dir)
    if rid is None:
        return None
    base = _runs_dir(runs_dir)
    state = _load_state(base / rid)
    graph = getattr(state, "graph", None) if state else None

    nodes: List[dict] = []
    seen = set()

    def _add(node_id: str, kind: str, label: str) -> None:
        if not node_id or node_id in seen:
            return
        seen.add(node_id)
        nodes.append({"id": node_id, "kind": kind, "label": label})

    edges: List[dict] = []
    if graph is not None:
        for host, node in sorted((graph.assets or {}).items()):
            _add(host, "asset", host)
            for p in node.get("ports") or []:
                port = p.get("port")
                pid = f"{host}:{port}"
                svc = p.get("service") or ""
                _add(pid, "port", f"{host}:{port}" + (f" ({svc})" if svc else ""))
        for url, node in sorted((graph.endpoints or {}).items()):
            _add(url, "endpoint", f"{node.get('method', 'GET')} {url}")
        for c in graph.credentials or []:
            user = str(c.get("username", ""))
            _add(f"cred:{user}", "credential", f"usuario: {user}")
        for v in graph.vulns or []:
            vid = str(v.get("id", ""))
            _add(f"vuln:{vid}", "vuln", str(v.get("title") or vid))
        edges = [dict(e) for e in (graph.edges or [])
                if e.get("src") in seen and e.get("dst") in seen]

    # C1: mesma redacao do resumo do run - defesa em profundidade (os labels
    # ja sao montados sem segredo, mas uma URL em `endpoint` pode conter
    # userinfo, por exemplo).
    return redact_obj({"run_id": rid, "nodes": nodes, "edges": edges})


# --------------------------------------------------------------------------- #
# Render (HTML + SVG inline, CSS embutido - sem CDN)
_CSS = (
    # Fase 52: tema CLARO por padrao (inspirado no layout do ARTEX -
    # sidebar limpa, cards com borda fina em vez de sombra pesada, badges
    # solidos) - tema escuro automatico via `prefers-color-scheme`, sem
    # JS (o viewer continua 100% HTML+CSS estatico, zero dependencia).
    ":root{--bg:#f6f7f9;--panel:#ffffff;--panel2:#f1f3f6;--border:#e3e7ec;"
    "--text:#16181d;--muted:#6b7280;--accent:#2f6fed;--accent-ink:#ffffff;"
    "--ok:#15803d;--ok-bg:#e9f7ef;--warn:#b45309;--warn-bg:#fdf1e0;"
    "--crit:#b91c1c;--crit-bg:#fdecec;--high:#c2410c;--high-bg:#fdede3;"
    "--med:#a16207;--med-bg:#fbf1d8;--low:#1d4ed8;--low-bg:#eaf1fd;"
    "--info:#6b7280;--info-bg:#f1f3f6;--shadow:0 1px 2px rgba(16,24,40,.04)}"
    "@media (prefers-color-scheme:dark){:root{--bg:#0b0f14;--panel:#131a22;"
    "--panel2:#1b2733;--border:#263340;--text:#e6e6e6;--muted:#8b98a5;"
    "--accent:#5cc8ff;--accent-ink:#06222e;--ok:#39d98a;--ok-bg:rgba(57,"
    "217,138,.14);--warn:#f5b942;--warn-bg:rgba(245,185,66,.14);"
    "--crit:#ff5c7a;--crit-bg:rgba(255,92,122,.14);--high:#ff8a5c;"
    "--high-bg:rgba(255,138,92,.14);--med:#f5d142;--med-bg:rgba(245,209,"
    "66,.14);--low:#5cc8ff;--low-bg:rgba(92,200,255,.12);--info:#8b98a5;"
    "--info-bg:rgba(139,152,165,.12);--shadow:none}}"
    "*{box-sizing:border-box}"
    "body{font-family:-apple-system,BlinkMacSystemFont,Segoe UI,system-ui,"
    "Arial,sans-serif;margin:0;background:var(--bg);color:var(--text);"
    "line-height:1.5;-webkit-font-smoothing:antialiased}"
    ".shell{display:flex;min-height:100vh}"
    ".sidebar{width:232px;flex-shrink:0;background:var(--panel);"
    "border-right:1px solid var(--border);padding:1.3rem 1rem;"
    "position:sticky;top:0;align-self:flex-start;height:100vh;"
    "overflow-y:auto}"
    ".sidebar .brand{font-weight:700;font-size:1rem;letter-spacing:-.01em;"
    "display:flex;align-items:center;gap:.5rem;padding:.2rem .4rem}"
    ".sidebar .brand .sub{display:block;color:var(--muted);font-weight:500;"
    "font-size:.68rem;letter-spacing:.07em;text-transform:uppercase;"
    "margin-top:.2rem}"
    ".sidenav{margin-top:1.4rem}"
    ".navlabel{color:var(--muted);font-size:.66rem;text-transform:uppercase;"
    "letter-spacing:.08em;font-weight:700;margin:1.15rem .4rem .4rem}"
    ".navgroup:first-child .navlabel{margin-top:0}"
    ".sidenav a{display:block;padding:.46rem .65rem;border-radius:8px;"
    "color:var(--text);font-size:.87rem;font-weight:500;margin-bottom:.08rem;"
    "transition:background .12s ease}"
    ".sidenav a:hover{background:var(--panel2);text-decoration:none}"
    ".sidenav a.current{background:var(--low-bg);color:var(--accent);"
    "font-weight:700}"
    ".sidefoot{margin-top:1.6rem;padding-top:1rem;font-size:.76rem;"
    "border-top:1px solid var(--border)}"
    ".main{flex:1;min-width:0;background:var(--bg)}"
    ".wrap{max-width:1080px;margin:0 auto;padding:2rem 1.7rem 2.6rem}"
    "@media (max-width:760px){.shell{flex-direction:column}"
    ".sidebar{width:100%;height:auto;position:static;"
    "border-right:none;border-bottom:1px solid var(--border)}}"
    "h1{font-size:1.4rem;margin:.1rem 0 1.1rem;font-weight:700;"
    "letter-spacing:-.01em}"
    "h2{font-size:.92rem;margin:0 0 .8rem;color:var(--text);"
    "letter-spacing:.01em;font-weight:700}"
    ".card{background:var(--panel);border:1px solid var(--border);"
    "border-radius:12px;padding:1.2rem 1.3rem;margin-bottom:1.1rem;"
    "box-shadow:var(--shadow)}"
    ".card+.card{margin-top:1.1rem}"
    "table{border-collapse:collapse;width:100%;margin:.2rem 0}"
    "th,td{border-bottom:1px solid var(--border);padding:.65rem .7rem;"
    "text-align:left;font-size:.87rem}"
    "th{color:var(--muted);font-weight:700;text-transform:uppercase;"
    "font-size:.7rem;letter-spacing:.04em;border-bottom:1px solid var(--border)}"
    "tbody tr{transition:background .1s ease}"
    "tbody tr:hover td{background:var(--panel2)}"
    "a{color:var(--accent);text-decoration:none}"
    "a:hover{text-decoration:underline}"
    ".muted{color:var(--muted);font-size:.85rem}"
    ".pill{display:inline-block;padding:.18rem .6rem;border-radius:999px;"
    "background:var(--panel2);border:1px solid var(--border);font-size:.78rem;"
    "font-weight:600;margin:0 .3rem .3rem 0}"
    ".pill-active{background:var(--accent);color:var(--accent-ink);"
    "border-color:var(--accent);font-weight:700}"
    ".badge{display:inline-flex;align-items:center;gap:.4rem;"
    "padding:.25rem .65rem;border-radius:999px;font-size:.74rem;"
    "font-weight:700;letter-spacing:.01em}"
    ".badge-live{background:var(--low-bg);color:var(--accent)}"
    ".badge-live .dot{width:.4rem;height:.4rem;border-radius:999px;"
    "background:var(--accent);animation:pulse 1.4s infinite}"
    ".badge-done{background:var(--ok-bg);color:var(--ok)}"
    "@keyframes pulse{0%{opacity:1}50%{opacity:.3}100%{opacity:1}}"
    ".stats{display:flex;gap:.9rem;flex-wrap:wrap;margin-bottom:1.1rem}"
    ".stat{flex:1;min-width:130px;background:var(--panel);"
    "border:1px solid var(--border);border-radius:12px;padding:.9rem 1.1rem;"
    "box-shadow:var(--shadow)}"
    ".stat .n{font-size:1.6rem;font-weight:800;letter-spacing:-.01em}"
    ".stat .l{color:var(--muted);font-size:.74rem;text-transform:uppercase;"
    "letter-spacing:.04em;font-weight:600;margin-top:.15rem}"
    ".runlist{display:flex;flex-direction:column;gap:.6rem}"
    ".runrow{display:flex;align-items:center;justify-content:space-between;"
    "background:var(--panel);border:1px solid var(--border);"
    "border-radius:12px;padding:.8rem 1.1rem;flex-wrap:wrap;gap:.5rem;"
    "box-shadow:var(--shadow);transition:border-color .12s ease}"
    ".runrow:hover{border-color:var(--accent)}"
    ".runrow .id{font-weight:700}"
    ".sev{border-radius:999px;padding:.2rem .6rem;font-size:.74rem;"
    "font-weight:700;margin:0 .25rem .25rem 0;display:inline-block}"
    ".sev-critical{background:var(--crit-bg);color:var(--crit)}"
    ".sev-high{background:var(--high-bg);color:var(--high)}"
    ".sev-medium,.sev-média,.sev-warning{background:var(--med-bg);"
    "color:var(--med)}"
    ".sev-low,.sev-baixa{background:var(--low-bg);color:var(--low)}"
    ".sev-info,.sev-informativo{background:var(--info-bg);color:var(--info)}"
    ".btn{display:inline-block;background:var(--text);color:var(--bg);"
    "border:none;border-radius:999px;padding:.55rem 1.1rem;font-weight:700;"
    "cursor:pointer;font-size:.85rem}"
    ".btn:hover{filter:brightness(1.3);text-decoration:none}"
    ".btn-ghost{background:var(--panel);color:var(--text);"
    "border:1px solid var(--border)}"
    ".btn-ghost:hover{filter:none;background:var(--panel2)}"
    "form label{display:block;margin-bottom:1rem;font-size:.85rem;"
    "color:var(--muted);font-weight:600}"
    "input[type=text],input[type=number],input[type=password],select,"
    "textarea{width:100%;margin-top:.35rem;background:var(--panel);"
    "border:1px solid var(--border);border-radius:8px;color:var(--text);"
    "padding:.55rem .7rem;font-size:.9rem;font-family:inherit}"
    "input:focus,select:focus,textarea:focus{outline:2px solid var(--accent);"
    "outline-offset:1px}"
    ".err{background:var(--crit-bg);border:1px solid var(--crit);"
    "color:var(--crit);padding:.65rem .85rem;border-radius:10px;"
    "font-weight:600}"
    "code{background:var(--panel2);padding:.12rem .4rem;border-radius:5px;"
    "font-size:.85em}"
    "footer{color:var(--muted);font-size:.8rem;margin-top:1.6rem;"
    "border-top:1px solid var(--border);padding-top:1rem}"
    ".stat .sevline{margin-top:.5rem}"
)


def _bar(frac: float, width: int = 220) -> str:
    """SVG inline simples para a barra de progresso (sem bibliotecas)."""
    f = max(0.0, min(1.0, float(frac)))
    filled = int(f * width)
    return (
        f'<svg width="{width}" height="12" role="img" '
        f'aria-label="progresso">'
        f'<rect width="{width}" height="12" fill="#1b2733" rx="6"/>'
        f'<rect width="{filled}" height="12" fill="#5cc8ff" rx="6"/></svg>')


def _render_category_table(by_cat: Dict[str, dict]) -> str:
    """Tabela 'classe de vulnerabilidade x precisao' (Fase 29 - task),
    reaproveitada pelo card por-run e pelo agregado cross-run do indice.
    Ordena por total de achados (classes com mais volume primeiro)."""
    rows_data = sorted(by_cat.values(), key=lambda r: -int(r.get("total", 0)))
    rows = []
    for r in rows_data:
        rate = r.get("confirmation_rate")
        rate_cell = (_bar(rate, width=120) + f" {rate:.0%}"
                    if rate is not None else "<span class='muted'>sem "
                    "verificacao ainda</span>")
        rows.append(
            f"<tr><td>{_esc(r.get('label'))}</td>"
            f"<td>{_esc(r.get('total', 0))}</td>"
            f"<td>{_esc(r.get('confirmado', 0))}</td>"
            f"<td>{_esc(r.get('falso_positivo', 0))}</td>"
            f"<td>{_esc(r.get('candidato', 0))}</td>"
            f"<td>{rate_cell}</td></tr>")
    return ("<table><tr><th>Classe</th><th>Total</th><th>Confirmados</th>"
            "<th>Falso-positivo</th><th>Candidatos</th><th>Taxa de "
            "confirmacao</th></tr>"
            + ("".join(rows) or "<tr><td colspan=6 class='muted'>sem "
                                "achados classificados</td></tr>")
            + "</table>")


_GRAPH_KIND_COLOR = {
    "asset": "#5cc8ff", "port": "#8b98a5", "endpoint": "#f2b84b",
    "credential": "#ff6b6b", "vuln": "#e05fd0",
}
_GRAPH_KIND_LABEL = {
    "asset": "Ativos", "port": "Portas", "endpoint": "Endpoints",
    "credential": "Credenciais (so usuario)", "vuln": "Vulnerabilidades",
}


def _graph_svg(nodes: List[dict], edges: List[dict],
               col_w: int = 260, row_h: int = 30, pad: int = 16) -> str:
    """SVG inline deterministico: uma coluna por TIPO de no, arestas como
    linhas retas entre os centros - sem JS, sem bibliotecas, 100% derivado
    da ordem dos nos recebida (mesma decisao de guardrail do dashboard.py:
    nada de `datetime.now()`/aleatoriedade no corpo do SVG).
    """
    by_kind: Dict[str, List[dict]] = {}
    for n in nodes:
        by_kind.setdefault(n.get("kind", ""), []).append(n)
    cols = [k for k in _GRAPH_KIND_ORDER if by_kind.get(k)]
    pos: Dict[str, Tuple[int, int]] = {}
    for ci, kind in enumerate(cols):
        x = pad + ci * col_w
        for ri, n in enumerate(by_kind[kind]):
            pos[n["id"]] = (x, pad + 26 + ri * row_h)
    width = pad * 2 + max(1, len(cols)) * col_w
    max_rows = max((len(v) for v in by_kind.values()), default=1)
    height = pad * 2 + 26 + max_rows * row_h

    parts: List[str] = [
        f'<svg width="{width}" height="{height}" role="img" '
        f'aria-label="grafo de ativos" font-family="system-ui,Arial,'
        f'sans-serif" font-size="11">'
        f'<rect width="{width}" height="{height}" fill="#0f1419"/>'
    ]
    for ci, kind in enumerate(cols):
        x = pad + ci * col_w
        parts.append(
            f'<text x="{x}" y="{pad + 12}" fill="#8b98a5" '
            f'font-weight="bold">{_esc(_GRAPH_KIND_LABEL.get(kind, kind))} '
            f'({len(by_kind[kind])})</text>')
    for e in edges:
        p1, p2 = pos.get(e.get("src", "")), pos.get(e.get("dst", ""))
        if not p1 or not p2:
            continue
        x1, y1 = p1[0] + 212, p1[1] + 9
        x2, y2 = p2[0], p2[1] + 9
        parts.append(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" '
                     f'stroke="#2a3540" stroke-width="1.5"/>')
    for n in nodes:
        if n["id"] not in pos:
            continue
        x, y = pos[n["id"]]
        color = _GRAPH_KIND_COLOR.get(n.get("kind", ""), "#5cc8ff")
        label = str(n.get("label", n["id"]))
        short = (label[:30] + "\u2026") if len(label) > 30 else label
        parts.append(
            f'<rect x="{x}" y="{y}" width="212" height="20" rx="4" '
            f'fill="#1b2733" stroke="{color}" stroke-width="1.5"/>'
            f'<text x="{x + 6}" y="{y + 14}" fill="#e6e6e6">'
            f'<title>{_esc(label)}</title>{_esc(short)}</text>')
    parts.append('</svg>')
    return "".join(parts)


def kill_chain_view(run_id: str, runs_dir=None) -> Optional[dict]:
    """Nos/arestas do grafo de ataque estilo kill-chain (Fase 38 - task).

    Diferente de `graph_view` (ativos: host/porta/credencial/vuln), aqui os
    nos sao as TATICAS MITRE ATT&CK observadas neste run, na ordem canonica
    da kill-chain (`pentagent.knowledge.mitre.TACTIC_ORDER`), com as
    tecnicas/achados que sustentam cada uma. Reaproveita o mapeamento ja
    existente (`mitre.coverage()`) via `pentagent.reporting.killchain` -
    nenhuma reclassificacao, so uma visualizacao nova do que ja era
    calculado para a linha de texto do card MITRE em `render_run`.
    """
    from pentagent.reporting import killchain as _killchain

    rid = resolve_run_id(run_id, runs_dir)
    if rid is None:
        return None
    base = _runs_dir(runs_dir)
    state = _load_state(base / rid)
    findings = getattr(state, "findings", []) if state else []
    view = _killchain.build_kill_chain(findings)
    view["run_id"] = rid
    return view


def _kill_chain_svg(nodes: List[dict], row_w: int = 300, row_h: int = 70,
                    pad: int = 16) -> str:
    """SVG inline deterministico: uma coluna por TATICA, na ordem da
    kill-chain, ligadas por setas da esquerda pra direita - sem JS, sem
    bibliotecas (mesma filosofia do `_graph_svg` do grafo de ativos)."""
    width = pad * 2 + max(1, len(nodes)) * row_w
    height = pad * 2 + row_h

    parts: List[str] = [
        f'<svg width="{width}" height="{height}" role="img" '
        f'aria-label="grafo de kill-chain" font-family="system-ui,Arial,'
        f'sans-serif" font-size="11">'
        f'<rect width="{width}" height="{height}" fill="#0f1419"/>'
    ]
    for i, n in enumerate(nodes):
        x = pad + i * row_w
        y = pad
        if i > 0:
            x1 = x - (row_w - 260)
            x2 = x
            ym = y + row_h / 2
            parts.append(
                f'<line x1="{x1}" y1="{ym}" x2="{x2}" y2="{ym}" '
                f'stroke="#ff8a5c" stroke-width="2"/>'
                f'<polygon points="{x2-8},{ym-5} {x2},{ym} {x2-8},{ym+5}" '
                f'fill="#ff8a5c"/>')
        label = str(n.get("label", n.get("id", "")))
        short = (label[:28] + "…") if len(label) > 28 else label
        sub = (f"{n.get('technique_count', 0)} tecnica(s) - "
              f"{n.get('finding_count', 0)} achado(s)")
        parts.append(
            f'<rect x="{x}" y="{y}" width="260" height="{row_h}" rx="6" '
            f'fill="#1b2733" stroke="#ff8a5c" stroke-width="1.5"/>'
            f'<text x="{x + 10}" y="{y + 24}" fill="#e6e6e6" '
            f'font-weight="bold"><title>{_esc(label)}</title>{_esc(short)}</text>'
            f'<text x="{x + 10}" y="{y + 44}" fill="#8b98a5">{_esc(sub)}</text>')
    parts.append('</svg>')
    return "".join(parts)


def render_kill_chain(view: Optional[dict]) -> str:
    """Pagina `/run/<id>/killchain` - grafo de ataque estilo kill-chain
    (Fase 38 - task), distinto do grafo de ativos (`/run/<id>/graph`) e da
    linha de texto ja existente no card MITRE do detalhe do run."""
    if not view:
        return _page("Nao encontrado", "<p>Run nao encontrado.</p>")
    rid = view.get("run_id", "")
    nodes = view.get("nodes") or []
    parts = [f"<h1>Kill-chain do ataque - <code>{_esc(rid)}</code></h1>",
             "<div class='card'>"]
    if not nodes:
        parts.append("<p class='muted'>Nenhuma tatica MITRE ATT&amp;CK "
                     "observada ainda neste run (sem achados mapeaveis).</p>")
    else:
        parts.append(
            "<div style='overflow-x:auto'>" + _kill_chain_svg(nodes) + "</div>")
        parts.append(
            "<p class='muted'>Progressao do ATAQUE (nao dos ativos) na "
            "ordem canonica da kill-chain Enterprise ATT&amp;CK - cada caixa "
            "e uma tatica OBSERVADA neste run (nunca assumida), ligada so as "
            "taticas vizinhas que tambem foram observadas. Reaproveita o "
            "mesmo mapeamento deterministico e offline do card MITRE "
            "ATT&amp;CK (Fase 31) - nenhuma reclassificacao, so uma "
            "visualizacao nova do mesmo calculo.</p>")
        for n in nodes:
            techs = n.get("techniques") or []
            rows = "".join(
                f"<tr><td>{_esc(t.get('technique'))}</td>"
                f"<td>{_esc(t.get('count'))}</td>"
                f"<td>{_esc(', '.join(t.get('finding_ids') or []))}</td></tr>"
                for t in techs)
            parts.append(
                f"<h3>{_esc(n.get('label'))}</h3>"
                "<table><tr><th>Tecnica</th><th>Achados</th>"
                "<th>IDs</th></tr>" + rows + "</table>")
    parts.append("</div>")
    parts.append(f"<p><a href='/run/{_esc(rid)}'>&larr; voltar ao run</a></p>")
    return _page(f"Kill-chain {rid}", "".join(parts))


def render_graph(view: Optional[dict]) -> str:
    """Pagina `/run/<id>/graph` - grafo de ativos derivado de `state.graph`."""
    if not view:
        return _page("Nao encontrado", "<p>Run nao encontrado.</p>")
    rid = view.get("run_id", "")
    nodes = view.get("nodes") or []
    edges = view.get("edges") or []
    parts = [f"<h1>Grafo de ativos - <code>{_esc(rid)}</code></h1>", "<div class='card'>"]
    if not nodes:
        parts.append("<p class='muted'>Nenhum ativo/endpoint/credencial/"
                     "vulnerabilidade mapeado ainda neste run.</p>")
    else:
        parts.append(_graph_svg(nodes, edges))
        parts.append(
            "<p class='muted'>Linhas ligam ativo &rarr; porta, credencial "
            "(so o usuario - o segredo NUNCA aparece aqui) e vulnerabilidade "
            "exposta. Grafo derivado de <code>state.json</code> a cada "
            "carga - nada e persistido pelo viewer.</p>")
    parts.append("</div>")
    parts.append(f"<p><a href='/run/{_esc(rid)}'>&larr; voltar ao run</a></p>")
    return _page(f"Grafo {rid}", "".join(parts))


def _runrow_html(rid: str, s: dict, n) -> str:
    mode = s.get("mode", "")
    created = s.get("created", "")
    done = s.get("done")
    badge = ("<span class='badge badge-done'>concluido</span>" if done
             else "<span class='badge badge-live'><span class='dot'>"
                  "</span>em andamento</span>")
    sev_html = "".join(
        f"<span class='sev sev-{_esc(str(k).lower())}'>{_esc(k)} {_esc(v)}</span>"
        for k, v in (s.get("findings", {}).get("by_severity") or {}).items())
    return (
        "<div class='runrow'>"
        f"<div><div class='id'><a href='/run/{_esc(rid)}'>{_esc(rid)}</a></div>"
        f"<div class='muted'>modo={_esc(mode)} | criado={_esc(created)}</div>"
        f"{('<div>' + sev_html + '</div>') if sev_html else ''}</div>"
        f"<div>{badge} <span class='pill'>achados={_esc(n)}</span></div>"
        "</div>")


def aggregate_runs(runs_dir=None) -> dict:
    """Agrega sucesso/custo entre TODOS os runs conhecidos (Fase 50) -
    visao cross-run complementar ao detalhe por-run de `/run/<id>`, pensada
    pra comparar providers/modelos (ex.: um modelo barato da OpenRouter vs
    o baseline) sem abrir run por run.

    "Sucesso" aqui = run CONCLUIDO com pelo menos um achado ja
    **confirmado** (nunca um achado so candidato/nao verificado) - a mesma
    nocao de `status == "confirmado"` ja usada em
    `pentagent.knowledge.techniques.category_stats`. Runs em andamento nao
    contam nem como sucesso nem como fracasso (ainda sem veredito) - so
    entram na contagem total e no custo acumulado "em andamento".

    100% deterministico: so soma o que `run_summary` ja calcula por run
    (achados, `cost.usd` ja medido na trilha de auditoria pela Fase 15) -
    nenhum valor novo e estimado aqui.
    """
    ids = known_runs(runs_dir)
    rows: List[dict] = []
    cost_sucesso = 0.0
    cost_falha = 0.0       # concluido, sem achado confirmado
    cost_andamento = 0.0   # ainda sem veredito
    tokens_in = 0
    tokens_out = 0
    concluidos = 0
    sucesso = 0
    por_modelo: Dict[str, dict] = {}

    for rid in ids:
        s = run_summary(rid, runs_dir) or {}
        cost = s.get("cost", {}) or {}
        cost_usd = float(cost.get("usd", 0.0) or 0.0)
        tokens_in += int(cost.get("tokens_in", 0) or 0)
        tokens_out += int(cost.get("tokens_out", 0) or 0)
        is_done = bool(s.get("done"))
        confirmados = sum(
            1 for it in (s.get("findings", {}).get("items") or [])
            if it.get("status") == "confirmado")
        is_success = is_done and confirmados > 0

        if not is_done:
            cost_andamento += cost_usd
        elif is_success:
            concluidos += 1
            sucesso += 1
            cost_sucesso += cost_usd
        else:
            concluidos += 1
            cost_falha += cost_usd

        chave = f"{cost.get('provider') or '(desconhecido)'}/{cost.get('model') or '(desconhecido)'}"
        pm = por_modelo.setdefault(chave, {
            "runs": 0, "concluidos": 0, "sucesso": 0, "cost_usd": 0.0,
        })
        pm["runs"] += 1
        pm["cost_usd"] += cost_usd
        if is_done:
            pm["concluidos"] += 1
            if is_success:
                pm["sucesso"] += 1

        rows.append({
            "run_id": rid,
            "engagement": s.get("engagement") or "",
            "done": is_done,
            "sucesso": is_success,
            "confirmados": confirmados,
            "findings_total": s.get("findings", {}).get("total", 0),
            "cost_usd": cost_usd,
            "llm_calls": cost.get("llm_calls", 0),
            "provider": cost.get("provider") or "",
            "model": cost.get("model") or "",
            "created": s.get("created") or "",
        })

    total_cost = cost_sucesso + cost_falha + cost_andamento
    return {
        "total_runs": len(ids),
        "concluidos": concluidos,
        "em_andamento": len(ids) - concluidos,
        "sucesso": sucesso,
        "sem_sucesso": concluidos - sucesso,
        "taxa_sucesso": round(sucesso / concluidos, 4) if concluidos else None,
        "cost_usd_total": round(total_cost, 6),
        "cost_usd_sucesso": round(cost_sucesso, 6),
        "cost_usd_falha": round(cost_falha, 6),
        "cost_usd_andamento": round(cost_andamento, 6),
        "cost_usd_medio": round(total_cost / len(ids), 6) if ids else 0.0,
        "cost_per_success": round(cost_sucesso / sucesso, 6) if sucesso else None,
        "tokens_in": tokens_in,
        "tokens_out": tokens_out,
        "por_modelo": por_modelo,
        "rows": rows,
    }


def render_dashboard(runs_dir=None) -> str:
    """Pagina `/dashboard` (Fase 50) - visao agregada de sucesso/custo
    entre todos os runs conhecidos. Ver `aggregate_runs` para a definicao
    exata de "sucesso" e a origem (ja medida, nunca inventada aqui) do
    custo em USD."""
    agg = aggregate_runs(runs_dir)

    def _usd(v):
        return "-" if v is None else f"US$ {float(v):,.4f}"

    def _pct(v):
        return "-" if v is None else f"{v:.0%}"

    stats = (
        "<div class='stats'>"
        f"<div class='stat'><div class='n'>{agg['total_runs']}</div>"
        "<div class='l'>Runs</div></div>"
        f"<div class='stat'><div class='n'>{agg['sucesso']}</div>"
        "<div class='l'>Com sucesso</div></div>"
        f"<div class='stat'><div class='n'>{agg['em_andamento']}</div>"
        "<div class='l'>Em andamento</div></div>"
        f"<div class='stat'><div class='n'>{_usd(agg['cost_usd_total'])}</div>"
        "<div class='l'>Custo total (USD)</div></div>"
        "</div>")

    resumo = (
        "<div class='card'>"
        "<p class='muted'>\"Sucesso\" aqui = run concluido com pelo menos "
        "um achado ja <b>confirmado</b> (nao conta candidato/nao "
        "verificado). O custo em USD vem direto da trilha de auditoria de "
        "cada run (tokens medidos/estimados x tabela de precos de "
        "<code>pentagent/pricing.py</code>) - nenhum valor novo e "
        "calculado nesta pagina, so agregado entre runs.</p>"
        f"<p>Taxa de sucesso (entre runs concluidos): "
        f"<b>{_pct(agg['taxa_sucesso'])}</b> "
        f"({agg['sucesso']}/{agg['concluidos']})</p>"
        f"<p>Custo medio por run: <b>{_usd(agg['cost_usd_medio'])}</b> | "
        f"Custo por sucesso: <b>{_usd(agg['cost_per_success'])}</b></p>"
        f"<p>Custo por desfecho: sucesso {_usd(agg['cost_usd_sucesso'])} | "
        f"sem sucesso {_usd(agg['cost_usd_falha'])} | "
        f"em andamento {_usd(agg['cost_usd_andamento'])}</p>"
        f"<p>Tokens somados: {_esc(agg['tokens_in'])} entrada / "
        f"{_esc(agg['tokens_out'])} saida</p>"
        "</div>")

    pm_rows = sorted(agg["por_modelo"].items(), key=lambda kv: -kv[1]["cost_usd"])
    pm_html = "".join(
        f"<tr><td>{_esc(k)}</td><td>{_esc(v['runs'])}</td>"
        f"<td>{_esc(v['sucesso'])}/{_esc(v['concluidos'])}</td>"
        f"<td>{_usd(v['cost_usd'])}</td></tr>"
        for k, v in pm_rows)
    pm_card = (
        "<div class='card' id='por-modelo'><h2>Por provider/modelo</h2>"
        "<table><tr><th>Provider/modelo</th><th>Runs</th>"
        "<th>Sucesso/concluidos</th><th>Custo (USD)</th></tr>"
        + (pm_html or "<tr><td colspan=4 class='muted'>sem runs ainda</td></tr>")
        + "</table></div>")

    def _run_row(r):
        if r["sucesso"]:
            badge = "<span class='badge badge-done'>sucesso</span>"
        elif r["done"]:
            badge = "<span class='badge badge-done'>concluido</span>"
        else:
            badge = ("<span class='badge badge-live'><span class='dot'>"
                     "</span>em andamento</span>")
        modelo = f"{r['provider'] or '-'}/{r['model'] or '-'}"
        return (
            f"<tr><td><a href='/run/{_esc(r['run_id'])}'>{_esc(r['run_id'])}"
            f"</a></td><td>{_esc(r['engagement'] or '-')}</td>"
            f"<td>{badge}</td>"
            f"<td>{_esc(r['confirmados'])}/{_esc(r['findings_total'])}</td>"
            f"<td>{_usd(r['cost_usd'])}</td>"
            f"<td>{_esc(modelo)}</td></tr>")

    runs_html = "".join(_run_row(r) for r in agg["rows"])
    runs_card = (
        "<div class='card' id='runs'><h2>Runs</h2>"
        "<table><tr><th>Run</th><th>Engajamento</th><th>Status</th>"
        "<th>Confirmados/total</th><th>Custo (USD)</th>"
        "<th>Provider/modelo</th></tr>"
        + (runs_html or "<tr><td colspan=6 class='muted'>nenhum run "
                        "encontrado</td></tr>")
        + "</table></div>")

    page_nav = [("#por-modelo", "Por provider/modelo"), ("#runs", "Runs")]
    body = stats + resumo + pm_card + runs_card
    return _page("Dashboard", body, page_nav=page_nav)


def render_index(runs_dir=None) -> str:
    """Pagina `/` - indice de runs conhecidos, agrupados por engajamento
    (Fase 30) - runs sem `--engagement` caem no grupo "Avulsos"."""
    ids = known_runs(runs_dir)
    summaries = []
    total_findings = 0
    em_andamento = 0
    sev_totais: Dict[str, int] = {}
    cat_stats_per_run = []
    groups: "dict[str, list]" = {}
    for rid in ids:
        s = run_summary(rid, runs_dir) or {}
        n = s.get("findings", {}).get("total", 0)
        total_findings += int(n or 0)
        if not s.get("done"):
            em_andamento += 1
        for k, v in (s.get("findings", {}).get("by_severity") or {}).items():
            sev_totais[k] = sev_totais.get(k, 0) + int(v or 0)
        cat_stats_per_run.append(s.get("findings", {}).get("by_category") or {})
        summaries.append((rid, s, n))
        eng = (s.get("engagement") or "").strip() or "Avulsos"
        groups.setdefault(eng, []).append((rid, s, n))

    # Fase 35: breakdown por severidade embaixo do total (padrao de console
    # de operador - ex. ARTEX - sem copiar o layout literal) em vez de so um
    # numero cru de "achados totais".
    sev_line = "".join(
        f"<span class='sev sev-{_esc(str(k).lower())}'>{_esc(k)} {_esc(v)}</span>"
        for k, v in sev_totais.items())
    stats = (
        "<div class='stats'>"
        f"<div class='stat'><div class='n'>{len(ids)}</div>"
        "<div class='l'>Runs</div></div>"
        f"<div class='stat'><div class='n'>{em_andamento}</div>"
        "<div class='l'>Em andamento</div></div>"
        f"<div class='stat'><div class='n'>{total_findings}</div>"
        "<div class='l'>Achados totais</div>"
        + (f"<div class='sevline'>{sev_line}</div>" if sev_line else "")
        + "</div>"
        "</div>")

    # "Avulsos" sempre por ultimo; os demais engajamentos em ordem alfabetica.
    ordered = sorted(groups.keys(), key=lambda k: (k == "Avulsos", k.lower()))
    sections = []
    page_nav = []
    for eng in ordered:
        anchor = f"eng-{slugify(eng)}"
        rows = "".join(_runrow_html(rid, s, n) for rid, s, n in groups[eng])
        sections.append(
            f"<h2 id='{anchor}'>{_esc(eng)} <span class='muted'>"
            f"({len(groups[eng])})</span></h2>"
            f"<div class='runlist'>{rows}</div>")
        page_nav.append((f"#{anchor}", f"{eng} ({len(groups[eng])})"))

    # Fase 29 (task): precisao por classe de vulnerabilidade agregada entre
    # TODOS os runs conhecidos - mostra em quais classes o agente mais
    # confirma vs mais descarta como falso-positivo, numa unica visao
    # cross-run (nao dava pra ver isso olhando um run por vez).
    vulnclass_card = ""
    merged_cat = _techniques.merge_category_stats(cat_stats_per_run)
    if merged_cat:
        page_nav.insert(0, ("#vulnclasse", "Precisao por classe"))
        vulnclass_card = (
            "<div class='card' id='vulnclasse'>"
            "<h2>Precisao por classe de vulnerabilidade (todos os runs)</h2>"
            + _render_category_table(merged_cat)
            + "<p class='muted'>Taxa = confirmados / (confirmados + "
              "falso-positivo), somado entre todos os runs listados abaixo."
              "</p></div>")

    body = (
        "<div class='card'>"
        "<p class='muted'>Viewer local read-only. Nenhum dado e enviado "
        "para fora desta maquina.</p>"
        "<a class='btn' href='/launch'>+ novo run</a> "
        "<a class='btn btn-ghost' href='/inbox'>inbox de achados</a> "
        "<a class='btn btn-ghost' href='/history'>historico por alvo</a>"
        "</div>"
        + stats
        + vulnclass_card
        + "".join(sections))
    if not ids:
        body += "<p class='muted'>Nenhum run encontrado nesta pasta.</p>"
    return _page("Runs", body, page_nav=page_nav)


def render_run(summary: dict) -> str:
    """Pagina `/run/<id>` - detalhe do run (fases, achados, tempo)."""
    if not summary:
        return _page("Nao encontrado", "<p>Run nao encontrado.</p>")
    rid = summary.get("run_id", "")
    phases = summary.get("phase_status", {}) or {}
    done = sum(1 for v in phases.values() if str(v) in ("concluida", "done", "ok"))
    total = len(phases) or 1
    is_done = bool(summary.get("done"))
    status_badge = ("<span class='badge badge-done'>concluido</span>" if is_done
                    else "<span class='badge badge-live'><span class='dot'>"
                         "</span>em andamento</span>")

    parts: List[str] = []
    page_nav: List[Tuple[str, str]] = [("#visao-geral", "Visao geral")]
    parts.append(f"<h1>Run <code>{_esc(rid)}</code> {status_badge}</h1>")
    parts.append(
        "<div class='card' id='visao-geral'>"
        f"<p class='muted'>modo={_esc(summary.get('mode',''))} | "
        f"criado={_esc(summary.get('created',''))} | "
        f"eventos={_esc(summary.get('events',0))} | "
        f"terminado={'sim' if summary.get('done') else 'nao'}</p>")

    g = summary.get("graph") or {}
    parts.append(
        f"<p><a href='/run/{_esc(rid)}/graph'>grafo de ativos</a> - "
        f"{_esc(g.get('assets', 0))} ativo(s), "
        f"{_esc(g.get('endpoints', 0))} endpoint(s), "
        f"{_esc(g.get('credentials', 0))} credencial(is), "
        f"{_esc(g.get('vulns', 0))} vuln(s)</p>"
        f"<p><a href='/run/{_esc(rid)}/feed'>feed de raciocinio ao vivo</a> - "
        "acompanhe os eventos deste run em ordem cronologica</p>"
        "</div>")

    # cobertura de reconhecimento ao vivo (Fase 68) ---------------------- #
    cov = summary.get("coverage") or {}
    page_nav.append(("#cobertura", "Cobertura"))
    parts.append("<div class='card' id='cobertura'>")
    parts.append("<h2>Cobertura de reconhecimento</h2>")
    parts.append(
        f"<p>ativos=<b>{_esc(cov.get('assets', 0))}</b> "
        f"({_esc(cov.get('ports_per_asset', 0))} porta(s)/servico(s) em "
        f"media) | endpoints=<b>{_esc(cov.get('endpoints', 0))}</b> "
        f"({_esc(cov.get('endpoints_probed', 0))} com resposta, "
        f"{_esc(cov.get('endpoints_unprobed', 0))} sem probe ainda)</p>"
        f"<p>endpoints protegidos (401/403)=<b>"
        f"{_esc(cov.get('protected_endpoints', 0))}</b> - "
        f"{_esc(cov.get('protected_endpoints_followed_up', 0))} com achado "
        f"associado, <b>{_esc(cov.get('protected_endpoints_unexplored', 0))}"
        " sem nenhum acompanhamento registrado</b></p>")
    if cov.get("protected_endpoints_unexplored"):
        parts.append(
            "<p class='muted'>Lead concreto ainda nao fechado - endpoint "
            "protegido sem achado associado. Nao necessariamente um "
            "problema, mas vale revisao (ou uma diretiva de steering "
            "pedindo pra investigar).</p>")
    parts.append("</div>")

    # HITL via viewer (Fase 23-B) -------------------------------------- #
    pending = summary.get("hitl_pending")
    if pending:
        page_nav.append(("#hitl", "Validacao pendente"))
        parts.append("<div class='card' id='hitl'>")
        parts.append("<h2>Validacao humana pendente</h2>")
        parts.append(
            f"<p class='pill'>kind={_esc(pending.get('kind'))}</p>"
            f"<p>{_esc(pending.get('what'))}</p>"
            f"<form method='POST' action='/api/run/{_esc(rid)}/approve'>"
            f"<input type='hidden' name='kind' value='{_esc(pending.get('kind'))}'>"
            f"<input type='hidden' name='key' value='{_esc(pending.get('key'))}'>"
            "<button class='btn' name='decision' value='aprovar'>Aprovar</button> "
            "<button class='btn btn-ghost' name='decision' value='negar'>Negar</button>"
            "</form>"
            "<p class='muted'>So tem efeito se o run foi iniciado com "
            "<code>--hitl-ui</code> E este viewer tambem subiu com "
            "<code>--hitl-ui</code> - caso contrario a submissao devolve "
            "403 (nunca aprova silenciosamente).</p>")
        parts.append("</div>")

    # steering ao vivo (Fase 66) ---------------------------------------- #
    directives = summary.get("steering_directives") or []
    page_nav.append(("#steering", "Steering"))
    parts.append("<div class='card' id='steering'>")
    parts.append("<h2>Diretivas ao operador (steering ao vivo)</h2>")
    if not is_done:
        parts.append(
            f"<form method='POST' action='/api/run/{_esc(rid)}/steer'>"
            "<input type='text' name='text' placeholder="
            "'ex.: foca no endpoint /admin, ja confirmei SQLi em /login' "
            "style='width:70%'> "
            "<button class='btn' type='submit'>Mandar diretiva</button>"
            "</form>")
    parts.append(
        "<p class='muted'>Vira contexto de PRIORIDADE para o Supervisor na "
        "proxima escolha de tarefa - nunca aprova nem executa nada sozinha; "
        "o Guard/Scope/HITL continua sendo a unica autoridade sobre o que "
        "de fato roda. So tem efeito se o run foi iniciado com "
        "<code>--steering-ui</code> E este viewer tambem subiu com "
        "<code>--steering-ui</code> - caso contrario a submissao devolve "
        "403.</p>"
        "<p class='muted'>Nao digite credenciais reais aqui: a redacao "
        "automatica cobre padroes estruturados (<code>--password</code>, "
        "<code>chave=valor</code>, headers) mas NAO prosa livre.</p>")
    if directives:
        rows = "".join(
            f"<tr><td>{_esc(d.get('author',''))}</td>"
            f"<td>{_esc(d.get('text',''))}</td></tr>"
            for d in directives)
        parts.append("<table><tr><th>De</th><th>Diretiva</th></tr>"
                     + rows + "</table>")
    else:
        parts.append("<p class='muted'>nenhuma diretiva mandada ainda "
                     "neste run.</p>")
    parts.append("</div>")

    # ingestao externa ao vivo (Fase 69 - fundacao de proxy/extensao) ---- #
    captures = summary.get("external_ingest_captures") or []
    page_nav.append(("#ingest", "Ingestao externa"))
    parts.append("<div class='card' id='ingest'>")
    parts.append("<h2>Ingestao externa (proxy/extensao)</h2>")
    if not is_done:
        parts.append(
            f"<form method='POST' action='/api/run/{_esc(rid)}/ingest'>"
            "<input type='text' name='url' placeholder="
            "'URL capturada, ex.: https://alvo.local/admin' style='width:50%'> "
            "<input type='text' name='method' placeholder='GET' "
            "style='width:8%'> "
            "<input type='text' name='status' placeholder='status (opcional)' "
            "style='width:15%'> "
            "<button class='btn' type='submit'>Enviar captura</button>"
            "</form>")
    parts.append(
        "<p class='muted'>Fundacao pra alimentar o grafo com trafego "
        "capturado fora do loop do agente (proxy local, extensao de "
        "browser - a extensao em si fica pra uma fase futura). Cada "
        "captura passa pelo MESMO Scope/denylist de qualquer comando "
        "nativo ANTES de entrar no grafo - uma URL fora de escopo e "
        "registrada em auditoria, nunca aceita em silencio. So tem efeito "
        "se o run foi iniciado com <code>--ingest-ui</code> E este viewer "
        "tambem subiu com <code>--ingest-ui</code> - caso contrario a "
        "submissao devolve 403.</p>")
    if captures:
        rows = "".join(
            f"<tr><td>{_esc(c.get('method',''))}</td>"
            f"<td>{_esc(c.get('url',''))}</td>"
            f"<td>{_esc(c.get('status',''))}</td>"
            f"<td>{_esc(c.get('author',''))}</td></tr>"
            for c in captures)
        parts.append("<table><tr><th>Metodo</th><th>URL</th><th>Status</th>"
                     "<th>De</th></tr>" + rows + "</table>")
    else:
        parts.append("<p class='muted'>nenhuma captura mandada ainda "
                     "neste run.</p>")
    parts.append("</div>")

    # fases ---------------------------------------------------------------- #
    page_nav.append(("#fases", "Fases"))
    parts.append("<div class='card' id='fases'>")
    parts.append("<h2>Progresso por fase</h2>")
    parts.append(_bar(done / total))
    rows = "".join(
        f"<tr><td>{_esc(p)}</td><td>{_esc(st)}</td></tr>"
        for p, st in phases.items())
    parts.append("<table><tr><th>Fase</th><th>Status</th></tr>"
                 + (rows or "<tr><td colspan=2 class='muted'>sem fases "
                           "registradas</td></tr>") + "</table>")
    parts.append("</div>")

    # achados -------------------------------------------------------------- #
    f = summary.get("findings", {})
    page_nav.append(("#achados", "Achados"))
    parts.append("<div class='card' id='achados'>")
    parts.append("<h2>Achados</h2>")
    parts.append(f"<p>total=<b>{_esc(f.get('total',0))}</b> "
                 + "".join(f"<span class='sev sev-{_esc(str(k).lower())}'>"
                           f"{_esc(k)}={_esc(v)}</span>"
                           for k, v in (f.get("by_severity") or {}).items())
                 + "".join(f"<span class='pill'>{_esc(k)}={_esc(v)}</span>"
                           for k, v in (f.get("by_confidence") or {}).items())
                 + "</p>")
    # Fase 68: metrica dupla confirmado (declarado pelo Synth) vs convertido
    # (promovido a confianca alta pela verificacao independente) - o gap e
    # o sinal de quanto do que o modelo "confirma" ainda nao foi de fato
    # verificado de forma independente.
    _conv = f.get("conversion") or {}
    _confirmados = _conv.get("confirmados_pelo_synth", 0)
    _convertidos = _conv.get("convertidos_alta_confianca", 0)
    parts.append(
        f"<p class='pill'>confirmados pelo Synth=<b>{_esc(_confirmados)}</b>"
        f"</p> <p class='pill'>convertidos (confianca alta)="
        f"<b>{_esc(_convertidos)}</b></p>")
    if _confirmados > _convertidos:
        parts.append(
            f"<p class='muted'>{_esc(_confirmados - _convertidos)} achado(s) "
            "confirmado(s) pelo Synth ainda NAO foram promovidos a confianca "
            "alta pela verificacao independente - alegacao, nao prova "
            "(ver pentagent/safety/confidence.py).</p>")
    items = f.get("items") or []
    rows = "".join(
        f"<tr><td>{_esc(i.get('id'))}</td><td>{_esc(i.get('title'))}</td>"
        f"<td><span class='sev sev-{_esc(str(i.get('severity','')).lower())}'>"
        f"{_esc(i.get('severity'))}</span></td><td>{_esc(i.get('status'))}</td>"
        f"<td>{_esc(i.get('confidence_band'))}</td>"
        f"<td>{'sim' if i.get('verified') else 'nao'}</td></tr>"
        for i in items)
    parts.append("<table><tr><th>ID</th><th>Titulo</th><th>Sev</th>"
                 "<th>Status</th><th>Confianca</th><th>Verificado</th></tr>"
                 + (rows or "<tr><td colspan=6 class='muted'>sem achados</td>"
                           "</tr>") + "</table>")
    parts.append("</div>")

    # taxa de sucesso por classe de vulnerabilidade (Fase 29 - task) ------- #
    by_cat = f.get("by_category") or {}
    if by_cat:
        page_nav.append(("#vulnclasse", "Precisao por classe"))
        parts.append("<div class='card' id='vulnclasse'>")
        parts.append("<h2>Precisao por classe de vulnerabilidade</h2>")
        parts.append(_render_category_table(by_cat))
        parts.append(
            "<p class='muted'>Taxa = confirmados / (confirmados + "
            "falso-positivo); achados ainda 'candidato' (nunca verificados) "
            "ficam de fora do calculo. Classificacao deterministica e "
            "offline (categoria estruturada, senao titulo/descricao - ver "
            "pentagent/knowledge/techniques.py).</p>")
        parts.append("</div>")

    # MITRE ATT&CK (Fase 31) ------------------------------------------------ #
    mrows = (summary.get("mitre") or {}).get("rows") or []
    if mrows:
        mcov = (summary.get("mitre") or {}).get("coverage") or {}
        page_nav.append(("#mitre", "MITRE ATT&CK"))
        parts.append("<div class='card' id='mitre'>")
        parts.append("<h2>MITRE ATT&amp;CK</h2>")
        tactics = mcov.get("tactics") or []
        if tactics:
            parts.append(
                "<p class='muted'>kill-chain coberta: "
                + " &rarr; ".join(_esc(t) for t in tactics) + " - "
                f"<a href='/run/{_esc(rid)}/killchain'>ver grafo da "
                "kill-chain</a></p>")
        mtable = "".join(
            f"<tr><td>{_esc(r.get('id'))}</td><td>{_esc(r.get('title'))}</td>"
            f"<td><span class='pill'>{_esc(r.get('technique'))}</span></td>"
            f"<td>{_esc(r.get('tactic'))}</td>"
            f"<td>{_esc(r.get('confidence'))}</td></tr>"
            for r in mrows)
        parts.append(
            "<table><tr><th>ID</th><th>Achado</th><th>Tecnica</th>"
            "<th>Tatica</th><th>Confianca do mapeamento</th></tr>"
            + mtable + "</table>")
        parts.append(
            "<p class='muted'>Mapeamento deterministico e offline "
            "(categoria/titulo/descricao do achado - sem chamada a LLM nem "
            "rede externa); confianca 'alta' quando veio de categoria/"
            "parametro estruturados.</p>")
        parts.append("</div>")

    # tempo (P4) ----------------------------------------------------------- #
    t = summary.get("timing", {})
    page_nav.append(("#tempo", "Eficiencia"))
    parts.append("<div class='card' id='tempo'>")
    parts.append("<h2>Ganho de eficiencia (tempo)</h2>")
    speedup = t.get("speedup")
    parts.append(
        f"<p>tempo total=<b>{_esc(t.get('total_s'))}</b> s | "
        f"ferramenta={_esc(t.get('tool_s'))} s | "
        f"decisao={_esc(t.get('decision_s'))} s | "
        f"manual={_esc(t.get('manual_hours'))} h | "
        f"speedup={_esc(speedup) if speedup is not None else 'nao calculavel'}</p>")
    parts.append("<p class='muted'>Os tempos vem do <code>audit.jsonl</code>; a "
                 "baseline manual e declarada pelo operador, nao estimada pelo "
                 "LLM.</p>")
    parts.append("</div>")

    # custo ---------------------------------------------------------------- #
    c = summary.get("cost", {})
    page_nav.append(("#custo", "Custo"))
    parts.append("<div class='card' id='custo'>")
    parts.append("<h2>Custo</h2>")
    brl = c.get("brl")
    usd = c.get("usd")
    modelo = f"{c.get('provider') or '-'}/{c.get('model') or '-'}"
    # Fase 52: o custo REAL em USD (ja medido/estimado por chamada desde a
    # Fase 15, agregado aqui desde a Fase 50) estava sendo calculado mas
    # nunca mostrado NESTA pagina - so no /dashboard agregado. BRL continua
    # "nao calculado" de proposito (sem tabela de CONVERSAO configurada).
    parts.append(
        f"<p>chamadas LLM=<b>{_esc(c.get('llm_calls'))}</b> | "
        f"custo=<b>{'US$ ' + f'{float(usd):,.4f}' if usd else 'US$ 0.0000'}</b> "
        f"| BRL={_esc(brl) if brl is not None else 'nao calculado'}</p>")
    if c.get("llm_calls"):
        parts.append(
            f"<p class='muted'>provider/modelo={_esc(modelo)} | "
            f"tokens={_esc(c.get('tokens_in', 0))} entrada / "
            f"{_esc(c.get('tokens_out', 0))} saida | "
            f"origem={_esc(c.get('usage_source') or 'nao medido')}</p>")
    parts.append(f"<p class='muted'>{_esc(c.get('basis',''))}</p>")
    parts.append("</div>")

    # diff de superficie entre execucoes (Fase 71) ----------------------- #
    page_nav.append(("#diff", "Comparar execucoes"))
    parts.append("<div class='card' id='diff'>")
    parts.append("<h2>Comparar com outra execucao</h2>")
    parts.append(
        f"<form method='GET' action='/run/{_esc(rid)}/diff'>"
        "<input type='text' name='other' placeholder="
        "'run_id da outra execucao (mesmo alvo)' style='width:60%'> "
        "<button class='btn' type='submit'>Ver diff</button>"
        "</form>"
        "<p class='muted'>Mostra o que mudou entre esta execucao e outra "
        "qualquer ja existente - novos ativos/endpoints/vulns, o que "
        "sumiu e o que mudou de status (ex.: endpoint que era 403 e virou "
        "200). Funciona com quaisquer dois runs em disco, nao precisa de "
        "snapshot salvo antes (ver `pentagent snapshot` pra persistir "
        "fora da runs-dir).</p>")
    parts.append("</div>")

    page_nav.append((f"/run/{rid}/graph", "Grafo de ativos"))
    page_nav.append((f"/run/{rid}/killchain", "Grafo da kill-chain"))
    page_nav.append((f"/run/{rid}/feed", "Feed de raciocinio"))
    refresh = None if summary.get("done") else 5
    return _page(f"Run {rid}", "".join(parts), auto_refresh_s=refresh,
                page_nav=page_nav)


_VERDICT_LABEL = {
    "novo": "Novo (so uma observacao ate agora)",
    "persistente": "Persistente (confirmado em TODAS as campanhas conhecidas)",
    "regressao": "REGRESSAO (oscilou e voltou a confirmar)",
    "ultima_observacao_diverge": "Ultima observacao diverge da anterior "
                                 "(sem evidencia suficiente pra afirmar correcao)",
}


def render_timeline(host: str, runs_dir=None) -> str:
    """Pagina `/timeline/<host>` - visao longitudinal de UM ativo ao longo
    de multiplos engajamentos (Fase 72), combinando marcos de execucao,
    achados correlacionados (Fase 34) e diff de superficie entre
    execucoes consecutivas (Fase 70/71) numa UNICA linha do tempo."""
    from pentagent.reporting.timeline import build_timeline

    events = build_timeline(host, runs_dir)
    if not events:
        return _page(
            "Timeline nao encontrada",
            f"<p>Sem timeline para o host <code>{_esc(host)}</code> "
            "(precisa de pelo menos um run conhecido nesse host).</p>")

    _VERD_LABEL = {
        "novo": "novo", "persistente": "persistente",
        "regressao": "REGRESSAO", "ultima_observacao_diverge": "divergente",
    }
    parts = [f"<h1>Timeline de exposicao - <code>{_esc(host)}</code></h1>",
            "<div class='card'><p class='muted'>Linha do tempo "
            "cronologica combinando execucoes, achados correlacionados "
            "(mesmo evento visto em varias campanhas) e o que mudou na "
            "superficie (ativos/endpoints/vulns) entre execucoes "
            "consecutivas. Nao julga se uma mudanca e boa ou ruim, so "
            "mostra a evolucao.</p></div>"]
    for e in events:
        ts = _esc(e.get("ts") or "-")
        if e["type"] == "run":
            parts.append(
                "<div class='card'>"
                f"<p><span class='badge badge-done'>execucao</span> {ts} - "
                f"<a href='/run/{_esc(e['run_id'])}'>{_esc(e['run_id'])}</a>"
                + (f" ({_esc(e['engagement'])})" if e.get("engagement") else "")
                + "</p></div>")
        elif e["type"] == "finding":
            verdict = e.get("lineage_verdict", "")
            badge_cls = "badge-live" if verdict == "regressao" else "badge-done"
            parts.append(
                "<div class='card'>"
                f"<p><span class='sev sev-{_esc(str(e.get('severity','')).lower())}'>"
                f"{_esc(e.get('severity'))}</span> {ts} - "
                f"{_esc(e.get('title'))} "
                f"<span class='pill'>{_esc(e.get('category') or 'sem categoria')}</span> "
                f"<span class='badge {badge_cls}'>"
                f"{_esc(_VERD_LABEL.get(verdict, verdict))}</span> - "
                f"status={_esc(e.get('status'))} "
                f"(<a href='/run/{_esc(e['run_id'])}#achados'>{_esc(e['run_id'])}</a>)"
                "</p></div>")
        elif e["type"] == "surface_diff":
            d = e["diff"]
            n_new = (len(d["assets"]["new"]) + len(d["endpoints"]["new"])
                     + len(d["vulns"]["new"]))
            n_removed = (len(d["assets"]["removed"]) + len(d["endpoints"]["removed"])
                        + len(d["vulns"]["removed"]))
            n_changed = len(d["endpoints"]["changed"])
            parts.append(
                "<div class='card'>"
                f"<p><span class='badge badge-live'>diff de superficie</span> "
                f"{ts} - "
                f"<a href='/run/{_esc(e['from_run_id'])}/diff?other="
                f"{_esc(e['to_run_id'])}'>{_esc(e['from_run_id'])} &rarr; "
                f"{_esc(e['to_run_id'])}</a>: "
                f"+{n_new} novo(s), -{n_removed} sumido(s), "
                f"~{n_changed} mudou(mudaram) de status</p></div>")
    return _page(f"Timeline - {host}", "".join(parts))


def render_history_index(runs_dir=None) -> str:
    """Pagina `/history` - hosts com mais de um run conhecido, cada um com
    a contagem de linhagens correlacionadas e quantas sao REGRESSAO (Fase
    34 - task: correlacao historica por alvo, complementar ao modo
    RETESTE manual em `pentagent/retest/`)."""
    from pentagent.reporting import history as _history
    by_host = _history.correlate_all(runs_dir)
    rows = []
    for host in sorted(by_host.keys()):
        lineages = by_host[host]
        regressoes = sum(1 for lin in lineages if lin.verdict == _history.REGRESSAO)
        reg_cell = (f"<span class='sev sev-high'>{_esc(regressoes)} "
                    "regressao(oes)</span>" if regressoes else "-")
        rows.append(
            f"<tr><td><a href='/history/{_esc(host)}'>{_esc(host)}</a></td>"
            f"<td>{_esc(len(lineages))}</td><td>{reg_cell}</td>"
            f"<td><a href='/timeline/{_esc(host)}'>ver timeline</a></td></tr>")
    body = (
        "<div class='card'><h1>Historico por alvo</h1>"
        "<p class='muted'>Correlaciona achados do MESMO host entre todos "
        "os runs conhecidos, sem precisar declarar manualmente qual e o "
        "'laudo anterior' (isso continua sendo o modo <code>pentagent "
        "retest</code>, pra reteste formal de um laudo especifico). So "
        "aparecem aqui hosts alimentados por mais de um run - um unico "
        "run ainda nao tem historico pra correlacionar.</p></div>"
        "<table><tr><th>Host</th><th>Linhagens</th><th>Regressoes</th>"
        "<th>Timeline</th></tr>"
        + ("".join(rows) or "<tr><td colspan=4 class='muted'>nenhum host "
                            "com historico ainda</td></tr>")
        + "</table>")
    return _page("Historico por alvo", body)


def render_history(host: str, runs_dir=None) -> str:
    """Pagina `/history/<host>` - linha do tempo de achados correlacionados
    para UM host, mais antigo primeiro (Fase 34 - task)."""
    from pentagent.reporting import history as _history
    by_host = _history.correlate_all(runs_dir)
    lineages = by_host.get(host)
    if lineages is None:
        return _page(
            "Historico nao encontrado",
            f"<p>Sem historico correlacionavel para o host "
            f"<code>{_esc(host)}</code> (precisa de pelo menos dois runs "
            "distintos com achados nesse host).</p>")
    parts = [f"<h1>Historico - <code>{_esc(host)}</code></h1>"
            f"<p><a href='/timeline/{_esc(host)}'>ver timeline de "
            "exposicao deste ativo</a></p>"]
    for lin in lineages:
        badge_cls = ("badge-live" if lin.verdict == _history.REGRESSAO
                    else "badge-done")
        parts.append("<div class='card'>")
        parts.append(f"<h2>{_esc(lin.title)} "
                     f"<span class='pill'>{_esc(lin.category or 'sem categoria')}"
                     "</span></h2>")
        parts.append(f"<p><span class='badge {badge_cls}'>"
                     f"{_esc(_VERDICT_LABEL.get(lin.verdict, lin.verdict))}"
                     "</span></p>")
        rows = "".join(
            f"<tr><td>{_esc(o.created or '-')}</td>"
            f"<td><a href='/run/{_esc(o.run_id)}'>{_esc(o.run_id)}</a></td>"
            f"<td>{_esc(o.engagement or '-')}</td>"
            f"<td><span class='sev sev-{_esc(str(o.severity).lower())}'>"
            f"{_esc(o.severity)}</span></td>"
            f"<td>{_esc(o.status)}</td></tr>"
            for o in lin.observations)
        parts.append(
            "<table><tr><th>Data</th><th>Run</th><th>Engajamento</th>"
            "<th>Severidade</th><th>Status</th></tr>" + rows + "</table>")
        parts.append("</div>")
    return _page(f"Historico - {host}", "".join(parts))


def render_inbox(runs_dir=None, *, status: str = "", severity: str = "",
                 engagement: str = "", category: str = "") -> str:
    """Pagina `/inbox` - triagem central de achados de TODOS os runs
    conhecidos numa lista plana (Fase 36 - task). Filtros opcionais via
    querystring (`?status=candidato&severity=High`); sem filtro, mostra
    tudo na ordem padrao de triagem (candidato > confirmado >
    falso_positivo, por severidade, mais recente primeiro)."""
    from pentagent.reporting import inbox as _inbox
    all_items = _inbox.collect_inbox(runs_dir)
    counts = _inbox.summarize(all_items)
    sev_counts = _inbox.summarize_severity(all_items)
    items = _inbox.sort_for_triage(_inbox.filter_inbox(
        all_items, status=status, severity=severity,
        engagement=engagement, category=category))

    def _filter_link(label: str, **kw) -> str:
        params = {"status": status, "severity": severity,
                 "engagement": engagement, "category": category}
        params.update(kw)
        qs = "&".join(f"{k}={_esc(v)}" for k, v in params.items() if v)
        active = all((params.get(k) or "") == (v or "") for k, v in kw.items())
        cls = "pill pill-active" if active and any(kw.values()) else "pill"
        return f"<a class='{cls}' href='/inbox?{qs}'>{_esc(label)}</a>"

    status_bar = (
        _filter_link("todos", status="") + " " +
        _filter_link(f"candidato ({counts.get('candidato', 0)})", status="candidato") + " " +
        _filter_link(f"confirmado ({counts.get('confirmado', 0)})", status="confirmado") + " " +
        _filter_link(f"falso_positivo ({counts.get('falso_positivo', 0)})", status="falso_positivo"))
    sev_bar = " ".join(
        _filter_link(sev, severity=sev) for sev in
        ("Critical", "High", "Medium", "Low", "Info"))

    rows = "".join(
        f"<tr><td><span class='sev sev-{_esc(i.severity.lower())}'>"
        f"{_esc(i.severity)}</span></td>"
        f"<td>{_esc(i.status)}</td>"
        f"<td>{_esc(i.title)}</td>"
        f"<td>{_esc(i.category or '-')}</td>"
        f"<td>{_esc(i.engagement or '-')}</td>"
        f"<td><a href='/run/{_esc(i.run_id)}#achados'>{_esc(i.run_id)}</a></td>"
        f"<td>{_esc(i.created or '-')}</td></tr>"
        for i in items)
    # Fase 54: cards de estatisticas (ARTEX mostra Total/Pending/Critical/
    # High/Medium/Low) - sempre sobre o TOTAL (independente do filtro
    # aplicado embaixo), pra dar uma visao geral de uma olhada so.
    stats = (
        "<div class='stats'>"
        f"<div class='stat'><div class='n'>{_esc(len(all_items))}</div>"
        "<div class='l'>Total</div></div>"
        f"<div class='stat'><div class='n'>{_esc(counts.get('candidato', 0))}</div>"
        "<div class='l'>Pendentes</div></div>"
        f"<div class='stat'><div class='n'>{_esc(sev_counts.get('Critical', 0))}</div>"
        "<div class='l'>Criticos</div></div>"
        f"<div class='stat'><div class='n'>{_esc(sev_counts.get('High', 0))}</div>"
        "<div class='l'>Altos</div></div>"
        f"<div class='stat'><div class='n'>{_esc(sev_counts.get('Medium', 0))}</div>"
        "<div class='l'>Medios</div></div>"
        f"<div class='stat'><div class='n'>{_esc(sev_counts.get('Low', 0))}</div>"
        "<div class='l'>Baixos</div></div>"
        "</div>")
    body = (
        f"{stats}"
        "<div class='card'><h1>Inbox de achados</h1>"
        "<p class='muted'>Triagem central - todos os achados de todos os "
        "runs conhecidos numa lista so, mais facil de revisar em lote do "
        "que abrir run por run. Cada linha e so um link de volta pro run "
        "de origem; nada e duplicado ou alterado aqui.</p>"
        f"<p>{status_bar}</p><p>{sev_bar}</p></div>"
        f"<p class='muted'>{_esc(len(items))} de {_esc(len(all_items))} "
        "achado(s) (apos filtro)</p>"
        "<table><tr><th>Sev</th><th>Status</th><th>Titulo</th>"
        "<th>Classe</th><th>Engajamento</th><th>Run</th><th>Data</th></tr>"
        + (rows or "<tr><td colspan=7 class='muted'>nenhum achado com "
                   "esse filtro</td></tr>")
        + "</table>")
    return _page("Inbox de achados", body)


def diff_view(run_id: str, other_run_id: str, runs_dir=None) -> Optional[dict]:
    """Diff de superficie entre DUAS execucoes (Fase 71 - peca visual do
    modo continuo/CTEM, construida sobre pentagent.knowledge.snapshot
    (Fase 70)). Usa os grafos AO VIVO dos dois runs (state.json), sem
    exigir snapshot persistido antes - qualquer duas execucoes que ja
    existam em runs-dir podem ser comparadas direto pelo viewer. None se
    QUALQUER um dos dois ids nao resolver (C3: nunca monta caminho com um
    id que nao esteja na listagem conhecida)."""
    from pentagent.knowledge import TargetGraph
    from pentagent.knowledge.snapshot import diff_graphs

    rid = resolve_run_id(run_id, runs_dir)
    other_rid = resolve_run_id(other_run_id, runs_dir)
    if rid is None or other_rid is None:
        return None
    base = _runs_dir(runs_dir)
    state_a = _load_state(base / rid)
    state_b = _load_state(base / other_rid)
    graph_a = getattr(state_a, "graph", None) if state_a else None
    graph_b = getattr(state_b, "graph", None) if state_b else None
    d = diff_graphs(graph_a or TargetGraph(), graph_b or TargetGraph())
    return {
        "from_run_id": rid,
        "to_run_id": other_rid,
        "from_target": list(getattr(state_a, "targets", []) or []) if state_a else [],
        "to_target": list(getattr(state_b, "targets", []) or []) if state_b else [],
        "diff": d,
    }


def render_diff(view: Optional[dict]) -> str:
    """HTML do diff entre duas execucoes (`GET /run/<id>/diff?other=<id>`)."""
    if not view:
        return _page("Nao encontrado",
                     "<p>Um dos dois runs nao foi encontrado.</p>")
    d = view["diff"]
    from_id, to_id = view["from_run_id"], view["to_run_id"]
    parts: List[str] = []
    parts.append(f"<h1>Diff de superficie: <code>{_esc(from_id)}</code> "
                 f"&rarr; <code>{_esc(to_id)}</code></h1>")
    parts.append(
        "<div class='card'>"
        f"<p class='muted'>de: {_esc(', '.join(view['from_target']) or '-')} "
        f"({_esc(from_id)})<br>"
        f"para: {_esc(', '.join(view['to_target']) or '-')} "
        f"({_esc(to_id)})</p>"
        "<p class='muted'>Comparacao DETERMINISTICA (sem LLM) entre os "
        "grafos de duas execucoes - o que e novo, o que sumiu e o que "
        "mudou de estado. O diff so APONTA a mudanca; se ela e uma "
        "regressao ou uma remediacao depende de revisao humana.</p>"
        "</div>")

    def _section(title: str, key: str, render_item=str) -> None:
        sec = d.get(key, {})
        parts.append(f"<div class='card'><h2>{_esc(title)}</h2>")
        new_items = sec.get("new") or []
        removed_items = sec.get("removed") or []
        parts.append(f"<p>novos=<b>{len(new_items)}</b> "
                     f"sumidos=<b>{len(removed_items)}</b>"
                     + (f" mudaram=<b>{len(sec.get('changed') or [])}</b>"
                        if "changed" in sec else "") + "</p>")
        if new_items:
            parts.append("<p class='pill' style='background:#1e4620'>"
                         "+ " + "</p><p class='pill' style='background:#1e4620'>+ ".join(
                             _esc(render_item(i)) for i in new_items) + "</p>")
        if removed_items:
            parts.append("<p class='pill' style='background:#4a1e1e'>"
                         "- " + "</p><p class='pill' style='background:#4a1e1e'>- ".join(
                             _esc(render_item(i)) for i in removed_items) + "</p>")
        if sec.get("changed"):
            rows = "".join(
                f"<tr><td>{_esc(c['url'])}</td>"
                f"<td>{_esc(c['old_status'])} &rarr; {_esc(c['new_status'])}</td>"
                f"<td>{_esc(c['old_method'])} &rarr; {_esc(c['new_method'])}</td></tr>"
                for c in sec["changed"])
            parts.append("<table><tr><th>URL</th><th>Status</th>"
                         "<th>Metodo</th></tr>" + rows + "</table>")
        if not new_items and not removed_items and not sec.get("changed"):
            parts.append("<p class='muted'>sem mudancas.</p>")
        parts.append("</div>")

    _section("Ativos", "assets")
    _section("Endpoints", "endpoints")
    _section("Vulnerabilidades", "vulns",
             render_item=lambda v: f"{v.get('title')} @ {v.get('target')}")

    return _page(f"Diff {from_id} -> {to_id}", "".join(parts))


def render_feed(run_id: str, runs_dir=None, *, limit: int = 300) -> str:
    """Pagina `/run/<id>/feed` - feed de raciocinio ao vivo (Fase 37 - task).

    Traduz a trilha de auditoria (`audit.jsonl`, ja existente) do run num
    feed cronologico legivel, mais recente primeiro, com auto-refresh
    enquanto o run esta em andamento (mesmo padrao meta-refresh de
    `render_run`, sem JS/websocket). Nenhum dado novo e inventado - so
    apresentacao do que a trilha deterministica ja gravou."""
    from pentagent.reporting import feed as _feed
    rid = resolve_run_id(run_id, runs_dir)
    if rid is None:
        return _page("Nao encontrado", "<p>Run nao encontrado.</p>")
    base = _runs_dir(runs_dir)
    run_path = base / rid
    state = _load_state(run_path)
    is_done = bool(getattr(state, "done", False)) if state else False
    raw_events = _read_events(run_path)
    items = _feed.build_feed(raw_events, limit=limit)

    rows = "".join(
        f"<tr><td class='muted'>{_esc(it['ts'])}</td>"
        f"<td><span class='pill'>{_esc(it['label'])}</span></td>"
        f"<td class='sev sev-{_esc(it['severity'])}'>{_esc(it['detail'])}</td></tr>"
        for it in items)
    body = (
        f"<div class='card'><h1>Feed de raciocinio - "
        f"<code>{_esc(rid)}</code></h1>"
        "<p class='muted'>Cada linha vem direto do <code>audit.jsonl</code> "
        "deste run, traduzida pra um resumo legivel - mais recente "
        "primeiro. Nenhum evento e reinterpretado ou inventado aqui; a "
        "trilha deterministica continua sendo a fonte de verdade. "
        f"{_esc(len(raw_events))} evento(s) no total"
        + (f", mostrando os {_esc(len(items))} mais recentes"
           if limit and len(raw_events) > limit else "")
        + ".</p>"
        f"<p><a href='/run/{_esc(rid)}'>&larr; voltar ao run</a></p></div>"
        "<table><tr><th>Quando</th><th>Evento</th><th>Resumo</th></tr>"
        + (rows or "<tr><td colspan=3 class='muted'>sem eventos ainda</td>"
                   "</tr>")
        + "</table>")
    refresh = None if is_done else 5
    return _page(f"Feed - {rid}", body, auto_refresh_s=refresh,
                page_nav=[("#", "Feed de raciocinio"),
                          (f"/run/{rid}", "Voltar ao run")])


def slugify(text: str) -> str:
    """Slug ASCII simples e deterministico (sem libs) para ids de ancora."""
    out = []
    prev_dash = False
    for ch in str(text).strip().lower():
        if ch.isalnum():
            out.append(ch)
            prev_dash = False
        elif not prev_dash:
            out.append("-")
            prev_dash = True
    return "".join(out).strip("-") or "x"


def _page(title: str, body: str, auto_refresh_s: Optional[int] = None,
          page_nav: Optional[List[Tuple[str, str]]] = None) -> str:
    """Fase 35: layout com sidebar persistente (inspirado no console de
    operador de dashboards de seguranca como o ARTEX - sem copiar o visual
    literal, so o padrao de navegacao lateral fixa). ``page_nav`` e uma
    lista opcional de (href, label) com a navegacao especifica da pagina
    atual (ex.: ancoras para as secoes do detalhe de um run, ou para cada
    grupo de engajamento no indice) - sempre somada aos links globais fixos
    (Runs / + Novo run).
    """
    # Fase 22: auto-refresh so para runs EM ANDAMENTO (meta refresh simples,
    # sem JS/websocket - o viewer so re-le os arquivos que ja existem em
    # disco a cada carga). None/0 = sem refresh (pagina estatica).
    refresh_tag = (f"<meta http-equiv='refresh' content='{int(auto_refresh_s)}'>"
                  if auto_refresh_s else "")
    page_links = "".join(f"<a href='{_esc(href)}'>{_esc(label)}</a>"
                         for href, label in (page_nav or []))
    sidebar = (
        "<aside class='sidebar'>"
        "<div class='brand'>🐦‍⬛ LaboraCorvo"
        "<span class='sub'>PentAgent Viewer</span></div>"
        "<nav class='sidenav'>"
        "<div class='navgroup'><div class='navlabel'>Operacao</div>"
        "<a href='/'>Runs</a><a href='/inbox'>Achados</a>"
        "<a href='/ativos'>Ativos</a><a href='/trafego'>Trafego</a>"
        "<a href='/dashboard'>Dashboard</a>"
        "<a href='/launch'>+ Novo run</a>"
        "<a href='/settings'>Configuracoes</a>"
        "<a href='/llm'>LLM</a>"
        "<a href='/usage'>Consumo</a></div>"
        + (f"<div class='navgroup'><div class='navlabel'>Nesta pagina</div>"
           f"{page_links}</div>" if page_links else "")
        + "</nav>"
        "<div class='sidefoot muted'>read-only<br>loopback"
        + (f"<br>atualiza a cada {int(auto_refresh_s)}s"
           if auto_refresh_s else "")
        + "<form method='post' action='/logout' style='margin-top:.6rem'>"
          "<button type='submit' class='btn btn-ghost' style='width:100%;"
          "font-size:.78rem;padding:.35rem .6rem'>Sair</button></form>"
        + "</div>"
        "</aside>")
    return (
        "<!doctype html><html lang='pt-br'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"{refresh_tag}"
        f"<title>PentAgent Viewer - {_esc(title)}</title>"
        f"<style>{_CSS}</style></head><body>"
        "<div class='shell'>"
        f"{sidebar}"
        "<main class='main'><div class='wrap'>"
        f"{body}"
        "<footer>read-only | loopback | dados redigidos (P1.1)"
        + (" | atualiza a cada "
           f"{int(auto_refresh_s)}s (run em andamento)" if auto_refresh_s else "")
        + "</footer>"
        "</div></main>"
        "</div>"
        "</body></html>")


# --------------------------------------------------------------------------- #
# HTTP (read-only)
def _json_bytes(obj) -> bytes:
    return json.dumps(obj, ensure_ascii=False).encode("utf-8")


_PENTEST_TYPES = ("web", "api", "mobile", "ai", "infra", "binary")

# Fase 47: providers conhecidos nativamente por
# `pentagent.llm.DEFAULT_BASE_URLS` (+ "anthropic", resolvido a parte em
# `LLMClient`). Um provider fora desta lista ainda funciona via
# `--base-url` customizado digitado no formulario.
_LLM_PROVIDERS = ("ollama", "openai", "openrouter", "groq", "lmstudio",
                  "anthropic")
_RUN_ID_SAFE_RE = re.compile(r"[^A-Za-z0-9._-]")
_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent


def _new_run_id() -> str:
    """Gera um run-id novo para um launch via web: `web-<timestamp>-<hex>`."""
    ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    return f"web-{ts}-{secrets.token_hex(3)}"


def render_login_page(error: str = "", next_path: str = "/") -> str:
    """Pagina `/login` (Fase 53) - unica pagina HTML alcancavel sem sessao
    valida. Formulario simples usuario+senha, SEM a sidebar/layout de
    `_page` (nao faz sentido mostrar links que o operador ainda nao pode
    acessar)."""
    err_html = f"<p class='err'>{_esc(error)}</p>" if error else ""
    return (
        "<!doctype html><html lang='pt-br'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>PentAgent Viewer - Login</title>"
        f"<style>{_CSS}</style></head><body>"
        "<div class='wrap' style='max-width:360px;margin:3rem auto'>"
        "<div class='card'>"
        "<h1>\U0001f426\u200d\u2b1b LaboraCorvo</h1>"
        "<p class='muted'>PentAgent Viewer</p>"
        f"{err_html}"
        "<form method='post' action='/login'>"
        f"<input type='hidden' name='next' value='{_esc(next_path)}'>"
        "<label>Usuario<input type='text' name='username' required "
        "autofocus></label>"
        "<label>Senha<input type='password' name='password' required>"
        "</label>"
        "<button type='submit' class='btn'>Entrar</button>"
        "</form></div></div></body></html>")


def render_traffic(runs_dir=None, *, tool: str = "") -> str:
    """Pagina `/trafego` (Fase 57) - log de trafego/requisicoes cross-run:
    uma linha por chamada de ferramenta de rede (`pentagent.reporting.
    traffic.HTTP_TRAFFIC_TOOLS`), reconstruida juntando `command_generated`
    + `guard` + `executed` do MESMO `step` em cada `audit.jsonl` conhecido
    - mesma trilha deterministica ja usada pelo feed de raciocinio (Fase
    37), nenhum evento novo e gravado. Mais recente primeiro."""
    from pentagent.reporting import traffic as _traffic
    all_items = _traffic.collect_traffic(runs_dir)
    items = _traffic.collect_traffic(runs_dir, tool=tool) if tool else all_items

    counts: dict = {}
    for it in all_items:
        counts[it.tool] = counts.get(it.tool, 0) + 1

    def _filter_link(label: str, t: str) -> str:
        cls = "pill pill-active" if t == tool else "pill"
        href = f"/trafego?tool={_esc(t)}" if t else "/trafego"
        return f"<a class='{cls}' href='{href}'>{_esc(label)}</a>"

    tool_bar = _filter_link(f"todas ({len(all_items)})", "") + " " + " ".join(
        _filter_link(f"{t} ({n})", t) for t, n in sorted(counts.items()))

    def _verdict_badge(it) -> str:
        if it.approved is True:
            return "<span class='badge badge-done'>aprovado</span>"
        if it.approved is False:
            return ("<span class='badge' style='background:var(--warn-bg);"
                    f"color:var(--warn)'>{_esc(it.verdict or 'bloqueado')}"
                    "</span>")
        return "<span class='muted'>-</span>"

    rows = "".join(
        f"<tr><td class='muted'>{_esc(it.ts or '-')}</td>"
        f"<td><a href='/run/{_esc(it.run_id)}#feed'>{_esc(it.run_id)}</a></td>"
        f"<td>{_esc(it.tool)}</td>"
        f"<td>{_esc(_truncate_cmd(it.command))}</td>"
        f"<td>{_verdict_badge(it)}</td>"
        f"<td>{_esc(it.exit_code if it.exit_code is not None else '-')}</td>"
        f"<td>{_esc(it.duration_s if it.duration_s is not None else '-')}</td>"
        f"<td class='muted'>{_esc(it.phase or '-')}</td></tr>"
        for it in items)
    body = (
        "<div class='card'><h1>Trafego/requisicoes</h1>"
        "<p class='muted'>Uma linha por chamada de ferramenta de rede "
        "contra o alvo, reconstruida a partir da trilha de auditoria "
        "(<code>audit.jsonl</code>) ja gravada de cada run - mesma fonte "
        "do <a href='#'>feed de raciocinio</a> de cada run (Fase 37). "
        "Nenhuma requisicao nova e feita e nenhum evento e "
        "reinterpretado aqui.</p>"
        f"<p>{tool_bar}</p></div>"
        f"<p class='muted'>{_esc(len(items))} de {_esc(len(all_items))} "
        "requisicao(oes) (apos filtro)</p>"
        "<table><tr><th>Quando</th><th>Run</th><th>Ferramenta</th>"
        "<th>Comando</th><th>Guard</th><th>Codigo</th><th>Duracao (s)</th>"
        "<th>Fase</th></tr>"
        + (rows or "<tr><td colspan=8 class='muted'>nenhuma requisicao "
                   "conhecida ainda</td></tr>")
        + "</table>")
    return _page("Trafego/requisicoes", body)


def _truncate_cmd(value, n: int = 140) -> str:
    s = str(value or "")
    return s if len(s) <= n else s[: n - 1] + "…"


def render_assets(runs_dir=None) -> str:
    """Pagina `/ativos` (Fase 56) - inventario de ativos/escopo: um host
    por linha, agregando TODOS os runs/achados conhecidos que ja o
    tocaram (`pentagent.reporting.assets.collect_assets`, agrupamento por
    `target_host()` da Fase 34 - mesmo criterio do `/history`). So
    agregacao de leitura, nenhum dado novo e inventado."""
    from pentagent.reporting import assets as _assets
    items = _assets.collect_assets(runs_dir)

    def _sev_pills(por_sev: dict) -> str:
        out = []
        for sev in ("Critical", "High", "Medium", "Low", "Info"):
            n = por_sev.get(sev, 0)
            if n:
                out.append(f"<span class='sev sev-{sev.lower()}'>"
                           f"{_esc(sev)} {_esc(n)}</span>")
        return "".join(out) or "<span class='muted'>-</span>"

    rows = "".join(
        f"<tr><td><b>{_esc(it.host)}</b></td>"
        f"<td>{_esc(len(it.runs))}</td>"
        f"<td>{_esc(', '.join(it.engagements) or '-')}</td>"
        f"<td>{_esc(it.total_findings)}</td>"
        f"<td>{_esc(it.confirmados)}</td>"
        f"<td>{_sev_pills(it.por_severidade)}</td>"
        f"<td class='muted'>{_esc(it.last_seen or '-')}</td></tr>"
        for it in items)
    body = (
        "<div class='card'><h1>Ativos/escopo</h1>"
        "<p class='muted'>Um host por linha - agrega TODOS os runs e "
        "achados conhecidos que ja tocaram esse ativo (mesmo agrupamento "
        "por host do <a href='/history'>historico por alvo</a>, Fase "
        "34). Util pra ver de relance qual ativo concentra mais achados "
        "confirmados entre campanhas diferentes.</p></div>"
        f"<p class='muted'>{_esc(len(items))} ativo(s) conhecido(s)</p>"
        "<table><tr><th>Ativo</th><th>Runs</th><th>Engajamento(s)</th>"
        "<th>Achados</th><th>Confirmados</th><th>Severidade</th>"
        "<th>Visto por ultimo</th></tr>"
        + (rows or "<tr><td colspan=7 class='muted'>nenhum ativo "
                   "conhecido ainda</td></tr>")
        + "</table>")
    return _page("Ativos/escopo", body)


def render_llm_config(runs_dir=None) -> str:
    """Pagina `/llm` (Fase 55) - mostra, por PAPEL do agente (supervisor/
    executor/synth/verifier/reporter - `pentagent.config.ROLES`), qual
    provider/modelo seria usado numa execucao nova e de ONDE essa escolha
    vem (variavel de ambiente > `config/roles.yaml` > default salvo em
    `/settings`) - o MESMO mapeamento que `pentagent.config.resolve_all`
    ja calcula pro CLI, nunca uma logica nova. So sinaliza se uma chave de
    API foi detectada (variavel de ambiente do provider, ou chave salva em
    `/settings` pro MESMO provider) e se o modelo tem entrada na tabela de
    precos - nunca mostra a chave em si (C1)."""
    from pentagent import config as _config
    from pentagent import pricing as _pricing
    from pentagent.llm import provider_env_var

    saved = load_settings(runs_dir)
    default_provider = saved.get("provider") or "ollama"
    default_model = saved.get("model") or ""
    roles_cfg = _config.load_roles_file()
    mapping = _config.resolve_all(default_provider, default_model)

    def _origem(role: str) -> str:
        env_prov = os.environ.get(f"PENTAGENT_PROVIDER_{role.upper()}")
        env_model = os.environ.get(f"PENTAGENT_MODEL_{role.upper()}")
        if env_prov or env_model:
            return "variavel de ambiente"
        if role in roles_cfg:
            return "config/roles.yaml"
        return "default (/settings)"

    def _chave_detectada(provider: str) -> bool:
        if os.environ.get(provider_env_var(provider)):
            return True
        return bool(saved.get("api_key")) and (saved.get("provider") or "") == provider

    rows = ""
    for role in _config.ROLES:
        provider, model = mapping[role]
        origem = _origem(role)
        chave_ok = _chave_detectada(provider)
        preco_ok = _pricing.price_for(provider, model) is not None
        chave_badge = (f"<span class='badge badge-done'>detectada</span>"
                      if chave_ok else
                      "<span class='badge' style='background:var(--warn-bg);"
                      "color:var(--warn)'>nao detectada</span>")
        preco_badge = (f"<span class='badge badge-done'>tabelado</span>"
                      if preco_ok else
                      "<span class='badge' style='background:var(--info-bg);"
                      "color:var(--info)'>nao tabelado</span>")
        rows += (
            f"<tr><td><b>{_esc(role)}</b></td>"
            f"<td>{_esc(provider or '-')}</td>"
            f"<td>{_esc(model or '-')}</td>"
            f"<td class='muted'>{_esc(origem)}</td>"
            f"<td>{chave_badge}</td>"
            f"<td>{preco_badge}</td></tr>")

    body = (
        "<div class='card'><h1>Configuracao de LLM por papel</h1>"
        "<p class='muted'>Cada papel do agente (supervisor/executor/synth/"
        "verifier/reporter - Fase 1/28) pode rodar num provider/modelo "
        "diferente. Esta pagina so MOSTRA o que uma execucao nova "
        "resolveria agora - mesma precedencia do CLI: variavel de "
        "ambiente <code>PENTAGENT_PROVIDER_&lt;PAPEL&gt;</code>/"
        "<code>PENTAGENT_MODEL_&lt;PAPEL&gt;</code> &gt; "
        "<code>config/roles.yaml</code> &gt; default salvo em "
        "<a href='/settings'>Configuracoes</a>. Nunca inicia nada e nunca "
        "mostra nenhuma chave de API - so se uma foi DETECTADA.</p></div>"
        "<table><tr><th>Papel</th><th>Provider</th><th>Modelo</th>"
        "<th>Origem</th><th>Chave</th><th>Preco</th></tr>"
        + rows + "</table>")
    return _page("Config de LLM", body)


def render_launch_form(error: str = "",
                       defaults: Optional[dict] = None) -> str:
    """Pagina `/launch` - formulario para iniciar um novo run (Fase 25).

    Deliberadamente NAO tem campo de auto-aprovacao (`--yes`): todo run
    lancado por aqui sobe com `--hitl-ui` - comandos CAUTION continuam
    exigindo aprovacao humana, pela mesma pagina do run.

    Fase 53: nao recebe mais token nenhum - a autorizacao do POST pra
    `/api/launch` vem do cookie de sessao (`/login`), nunca de um segredo
    embutido na URL de acao do formulario.

    `defaults` (Fase 48): configuracao persistida em `/settings`
    (`load_settings`) - pre-preenche provider/modelo/base-url pra nao
    precisar redigitar a cada run. A chave de API NUNCA e pre-preenchida
    aqui (mesmo que uma esteja salva) - o campo so aceita uma chave NOVA
    pra este run; a chave salva so e usada como fallback silencioso em
    `launch_run` quando o campo fica em branco.
    """
    defaults = defaults or {}
    err_html = f"<p class='err'>{_esc(error)}</p>" if error else ""
    opts = "".join(f"<option value='{_esc(t)}'>{_esc(t)}</option>"
                   for t in _PENTEST_TYPES)
    provider_atual = defaults.get("provider") or "ollama"
    prov_opts = "".join(
        f"<option value='{_esc(p)}'{' selected' if p == provider_atual else ''}>"
        f"{_esc(p)}</option>"
        for p in _LLM_PROVIDERS)
    action = "/api/launch"
    body = (
        "<h1>Novo run</h1>"
        f"{err_html}"
        "<div class='card'>"
        "<p class='muted'>Inicia um novo run com o MESMO Guard/Scope do "
        "CLI. Comandos CAUTION ainda exigem sua aprovacao nesta mesma "
        "pagina (HITL habilitado automaticamente) - nada e auto-aprovado "
        "por aqui.</p>"
        f"<form method='post' action='{_esc(action)}'>"
        "<label>Alvo(s) autorizado(s) (um por linha)"
        "<textarea name='targets' rows='3' cols='50' required></textarea>"
        "</label>"
        "<label>Tipo de pentest"
        f"<select name='type'>{opts}</select></label>"
        "<label>Escopo adicional (opcional, separado por virgula)"
        "<input type='text' name='scope' size='50'></label>"
        "<label>Engajamento (opcional)"
        "<input type='text' name='engagement' size='50'></label>"
        "<label>Provider do modelo (Fase 47)"
        f"<select name='provider'>{prov_opts}</select></label>"
        "<label>Modelo (opcional - vazio usa o default do provider)"
        "<input type='text' name='model' size='50' "
        f"value='{_esc(defaults.get('model') or '')}' "
        "placeholder='ex: deepseek/deepseek-v4.1-flash-1017'></label>"
        "<label>Base URL customizada (opcional, so se nao usar os "
        "presets acima)"
        "<input type='text' name='base_url' size='50' "
        f"value='{_esc(defaults.get('base_url') or '')}'></label>"
        "<label>Chave de API (opcional, so para ESTE run)"
        "<input type='password' name='api_key' size='50' "
        "autocomplete='off'></label>"
        "<p class='muted'>A chave digitada aqui e usada so para ESTE "
        "run (injetada como variavel de ambiente do processo) - nunca "
        "e salva em disco nem aparece em log. Deixe em branco para "
        "usar a chave salva em <a href='/settings'>Configuracoes</a> "
        "ou a variavel de ambiente ja configurada no servidor do "
        "viewer.</p>"
        "<label>Max. passos"
        "<input type='number' name='max_steps' value='25' min='1' "
        "max='100'></label>"
        "<button class='btn' type='submit'>Iniciar run</button>"
        "</form>"
        "</div>")
    return _page("Novo run", body)


def _build_launch_argv(form: Dict[str, List[str]], run_id: str) -> Tuple[Optional[List[str]], Optional[str]]:
    """Monta o argv de `pentagent run` a partir do formulario. Retorna
    ``(argv, None)`` em sucesso ou ``(None, erro)``.

    Todo valor vindo do operador (alvo/tipo/escopo/engajamento) e passado
    como ``--flag=valor`` (forma com ``=``) - nunca como dois argv
    separados - para que um valor comecando com ``-`` NUNCA seja
    interpretado pelo argparse como uma flag adicional (ex.: um alvo
    digitado como ``--yes`` vira literalmente o alvo ``--yes``, nao a
    flag ``--yes`` do CLI).
    """
    raw_targets = (form.get("targets") or [""])[0]
    targets = [t.strip() for t in raw_targets.splitlines() if t.strip()]
    if not targets:
        return None, "informe ao menos um alvo"

    ptype = (form.get("type") or [""])[0].strip()
    scope = (form.get("scope") or [""])[0].strip()
    engagement = (form.get("engagement") or [""])[0].strip()
    provider = (form.get("provider") or [""])[0].strip()
    model = (form.get("model") or [""])[0].strip()
    base_url = (form.get("base_url") or [""])[0].strip()
    max_steps_raw = (form.get("max_steps") or ["25"])[0].strip()
    try:
        max_steps = int(max_steps_raw or "25")
    except ValueError:
        return None, "max_steps precisa ser um numero inteiro"
    if not 1 <= max_steps <= 100:
        return None, "max_steps precisa estar entre 1 e 100"

    argv = [sys.executable, "-m", "pentagent", "run"]
    for t in targets:
        argv.append(f"--target={t}")
    if ptype:
        argv.append(f"--type={ptype}")
    if scope:
        argv.append(f"--scope={scope}")
    if engagement:
        argv.append(f"--engagement={engagement}")
    if provider:
        argv.append(f"--provider={provider}")
    if model:
        argv.append(f"--model={model}")
    if base_url:
        argv.append(f"--base-url={base_url}")
    argv.append(f"--max-steps={max_steps}")
    argv.append(f"--run-id={run_id}")
    # Nunca --yes: todo CAUTION continua exigindo aprovacao humana via
    # --hitl-ui, pela mesma pagina do run.
    argv.append("--mode=interactive")
    argv.append("--hitl-ui")
    # Fase 47: a chave de API (se o operador digitou uma no formulario)
    # NUNCA entra aqui - ela e injetada como variavel de ambiente do
    # subprocesso em `launch_run`, nunca como argv (ficaria visivel em
    # `ps aux`/logs de processo para qualquer outro usuario local).
    return argv, None


def launch_run(form: Dict[str, List[str]], runs_dir=None
              ) -> Tuple[Optional[str], Optional[str]]:
    """Dispara `pentagent run` em background. Retorna ``(run_id, None)`` em
    sucesso ou ``(None, erro)``. Nunca usa shell=True (sem risco de
    injecao de shell); ver `_build_launch_argv` para a mitigacao de
    injecao de argumento.

    Fase 47: se o formulario trouxer uma chave de API (`api_key`), ela e
    injetada no ambiente do SUBPROCESSO (nunca em argv - evitaria vazar
    em `ps aux` - e nunca gravada em disco nem no log do run) na env var
    "dona" do provider escolhido (`pentagent.llm.provider_env_var`). Sem
    chave no formulario, o subprocesso simplesmente herda o ambiente do
    proprio viewer (ex.: `OPENROUTER_API_KEY` ja exportada antes de subir
    `pentagent viewer`), exatamente como ja funcionava antes desta fase.

    Fase 48: campo vazio no formulario (provider/model/base_url/api_key)
    cai no default persistido em `/settings` (`load_settings`) antes de
    cair no ambiente do servidor - sem nada salvo em `/settings`,
    comportamento identico ao da Fase 47.
    """
    run_id = _RUN_ID_SAFE_RE.sub("-", (form.get("run_id") or [""])[0].strip()) or _new_run_id()

    # Fase 48: campo deixado em branco no formulario de lancar run cai
    # no default persistido em `/settings` (provider/model/base_url) -
    # formulario SEM nada salvo em `/settings` se comporta exatamente
    # como antes desta fase (saved == {}).
    saved = load_settings(runs_dir)
    merged_form = dict(form)
    for campo in ("provider", "model", "base_url"):
        if not (form.get(campo) or [""])[0].strip() and saved.get(campo):
            merged_form[campo] = [saved[campo]]

    argv, err = _build_launch_argv(merged_form, run_id)
    if err:
        return None, err

    env = dict(os.environ)
    api_key = (form.get("api_key") or [""])[0].strip() or saved.get("api_key") or ""
    if api_key:
        from pentagent.llm import provider_env_var
        provider = (merged_form.get("provider") or [""])[0].strip()
        env[provider_env_var(provider)] = api_key

    base = _runs_dir(runs_dir)
    base.mkdir(parents=True, exist_ok=True)
    log_path = base / f"{run_id}.launch.log"
    try:
        with open(log_path, "wb") as log_f:
            subprocess.Popen(  # noqa: S603 - argv e lista, nunca shell=True
                argv, cwd=str(_PROJECT_ROOT), stdin=subprocess.DEVNULL,
                stdout=log_f, stderr=subprocess.STDOUT, close_fds=True,
                env=env)
    except OSError as e:
        return None, f"falha ao iniciar o processo: {e}"
    return run_id, None


_SETTINGS_FILENAME = ".viewer_settings.json"


def _settings_path(runs_dir=None) -> Path:
    """Caminho do arquivo de configuracao persistida do viewer (Fase 48).

    Fica dentro do proprio runs-dir - nao e versionado (ver `.gitignore`),
    permissao 0600 desde a criacao (`save_settings`). Guarda so os
    DEFAULTS de provider/modelo/base-url/chave pra pre-preencher o
    formulario `/launch` - nunca e lido pelo Guard/Scope nem influencia
    qualquer decisao de autorizacao.
    """
    return _runs_dir(runs_dir) / _SETTINGS_FILENAME


def load_settings(runs_dir=None) -> dict:
    """Le a configuracao persistida. Nunca lanca - arquivo ausente,
    corrompido ou ilegivel vira `{}` (defaults vazios, viewer se comporta
    exatamente como antes da Fase 48)."""
    path = _settings_path(runs_dir)
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {
        "provider": str(data.get("provider") or ""),
        "model": str(data.get("model") or ""),
        "base_url": str(data.get("base_url") or ""),
        "api_key": str(data.get("api_key") or ""),
    }


def save_settings(data: dict, runs_dir=None) -> None:
    """Grava a configuracao persistida com permissao 0600 (so o dono do
    processo le) desde a criacao - reforcada com `os.chmod` logo depois,
    mesmo que o arquivo ja existisse com outra permissao (ex.: editado a
    mao). `data` so deve conter as 4 chaves conhecidas; qualquer outra e
    ignorada - nunca grava algo que o operador nao pediu."""
    path = _settings_path(runs_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "provider": str(data.get("provider") or ""),
        "model": str(data.get("model") or ""),
        "base_url": str(data.get("base_url") or ""),
        "api_key": str(data.get("api_key") or ""),
    }
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, raw)
    finally:
        os.close(fd)
    os.chmod(str(path), 0o600)


def _mask_secret(value: str) -> str:
    """Mascara um segredo pra exibicao - NUNCA o valor cru de volta pro
    navegador. Mostra so os ultimos 4 caracteres, o suficiente pro
    operador reconhecer qual chave esta salva sem expor o segredo
    inteiro numa tela que pode aparecer em captura/compartilhamento."""
    value = value or ""
    if len(value) <= 4:
        return "*" * len(value)
    return "*" * (len(value) - 4) + value[-4:]


def apply_settings_form(form: Dict[str, List[str]], runs_dir=None) -> dict:
    """Monta o dict final a gravar a partir do POST de `/settings`.

    Chave vazia no formulario NAO apaga a chave ja salva - evita que o
    operador perca a chave so por reenviar o formulario pra trocar o
    modelo default, por exemplo. So o checkbox explicito
    `clear_api_key=1` remove a chave salva sem definir uma nova.
    """
    current = load_settings(runs_dir)
    provider = (form.get("provider") or [""])[0].strip()
    model = (form.get("model") or [""])[0].strip()
    base_url = (form.get("base_url") or [""])[0].strip()
    new_key = (form.get("api_key") or [""])[0].strip()
    clear_key = (form.get("clear_api_key") or [""])[0].strip() == "1"

    if clear_key:
        api_key = ""
    elif new_key:
        api_key = new_key
    else:
        api_key = current.get("api_key") or ""

    return {
        "provider": provider,
        "model": model,
        "base_url": base_url,
        "api_key": api_key,
    }


def render_settings_form(saved: Optional[dict] = None, error: str = "",
                         notice: str = "") -> str:
    """Pagina `/settings` (Fase 48) - define os DEFAULTS de provider/
    modelo/base-url/chave que pre-preenchem o formulario `/launch`, pra
    nao precisar redigitar a cada run. Fase 53: autorizacao do POST vem do
    cookie de sessao (`/login`) - nenhum token embutido na URL."""
    saved = saved or {}
    err_html = f"<p class='err'>{_esc(error)}</p>" if error else ""
    notice_html = f"<p class='muted'>{_esc(notice)}</p>" if notice else ""
    provider_atual = saved.get("provider") or "ollama"
    prov_opts = "".join(
        f"<option value='{_esc(p)}'{' selected' if p == provider_atual else ''}>"
        f"{_esc(p)}</option>"
        for p in _LLM_PROVIDERS)
    action = "/api/settings"
    chave_atual = saved.get("api_key") or ""
    chave_status = (
        f"<p class='muted'>Chave atual salva: <code>{_esc(_mask_secret(chave_atual))}</code>. "
        "Deixe o campo abaixo em branco para manter essa chave.</p>"
        if chave_atual else
        "<p class='muted'>Nenhuma chave salva ainda.</p>")
    body = (
        "<h1>Configuracoes</h1>"
        f"{err_html}{notice_html}"
        "<div class='card'>"
        "<p class='muted'>Defaults usados para pre-preencher o "
        "formulario '+ Novo run' - nao mudam nenhum run ja em "
        "andamento. Gravado em disco com permissao restrita (so o "
        "operador deste servidor le) - NUNCA versionado, NUNCA enviado "
        "a lugar nenhum alem do proprio provider escolhido quando um "
        "run e lancado.</p>"
        f"<form method='post' action='{_esc(action)}'>"
        "<label>Provider padrao"
        f"<select name='provider'>{prov_opts}</select></label>"
        "<label>Modelo padrao (opcional)"
        "<input type='text' name='model' size='50' "
        f"value='{_esc(saved.get('model') or '')}'></label>"
        "<label>Base URL customizada padrao (opcional)"
        "<input type='text' name='base_url' size='50' "
        f"value='{_esc(saved.get('base_url') or '')}'></label>"
        f"{chave_status}"
        "<label>Chave de API (deixe em branco para manter a atual)"
        "<input type='password' name='api_key' size='50' "
        "autocomplete='off'></label>"
        "<label><input type='checkbox' name='clear_api_key' value='1'> "
        "Remover a chave salva (sem definir uma nova)</label>"
        "<button class='btn' type='submit'>Salvar</button>"
        "</form>"
        "</div>")
    return _page("Configuracoes", body)


_OPENROUTER_KEY_URL = "https://openrouter.ai/api/v1/key"


def fetch_openrouter_usage(api_key: str, timeout: float = 10.0) -> dict:
    """Consulta `GET https://openrouter.ai/api/v1/key` (Fase 49) com a
    chave informada. Nunca lanca - rede fora do ar, timeout, chave
    invalida ou resposta inesperada viram um dict de erro estruturado,
    pra pagina mostrar uma mensagem util em vez de derrubar o viewer.
    Usa a mesma factory `HttpClient` do resto do projeto (Fase 45) so
    por consistencia de codigo - nao ha nada a disfarcar numa chamada
    administrativa e autenticada como esta."""
    api_key = (api_key or "").strip()
    if not api_key:
        return {"ok": False, "error": "nenhuma chave informada"}
    try:
        with HttpClient(timeout=timeout) as client:
            r = client.get(_OPENROUTER_KEY_URL,
                           headers={"Authorization": f"Bearer {api_key}"})
    except HttpClientError as e:
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}
    if r.status_code == 401:
        return {"ok": False, "error": "chave invalida ou expirada (HTTP 401)"}
    if r.status_code != 200:
        return {"ok": False,
                "error": f"resposta inesperada da OpenRouter (HTTP {r.status_code})"}
    try:
        payload = r.json()
    except ValueError:
        return {"ok": False, "error": "resposta da OpenRouter nao e JSON valido"}
    data = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(data, dict):
        return {"ok": False, "error": "resposta da OpenRouter em formato inesperado"}
    return {"ok": True, "data": data}


def render_usage_page(saved: Optional[dict] = None, result: Optional[dict] = None) -> str:
    """Pagina `/usage` (Fase 49) - consumo/creditos da OpenRouter para a
    chave salva em `/settings`. So funciona quando o provider salvo e
    EXATAMENTE "openrouter" (unico provider com um endpoint de auth/key
    padronizado que o projeto conhece hoje) - outro provider mostra uma
    orientacao em vez de tentar adivinhar um endpoint que pode nem
    existir."""
    saved = saved or {}
    provider = saved.get("provider") or ""
    api_key = saved.get("api_key") or ""

    if not api_key:
        body = (
            "<h1>Consumo (OpenRouter)</h1>"
            "<div class='card'><p class='muted'>Nenhuma chave salva "
            "ainda. Salve uma chave da OpenRouter em "
            "<a href='/settings'>Configuracoes</a> para ver o consumo "
            "aqui.</p></div>")
        return _page("Consumo", body)

    if provider != "openrouter":
        body = (
            "<h1>Consumo (OpenRouter)</h1>"
            f"<div class='card'><p class='muted'>A chave salva e para o "
            f"provider <code>{_esc(provider)}</code> - este painel hoje "
            "so sabe consultar consumo da OpenRouter. Salve uma chave "
            "da OpenRouter em <a href='/settings'>Configuracoes</a> "
            "para ver o consumo aqui.</p></div>")
        return _page("Consumo", body)

    result = result or {}
    if not result.get("ok"):
        erro = _esc(result.get("error") or "erro desconhecido")
        body = (
            "<h1>Consumo (OpenRouter)</h1>"
            f"<div class='card'><p class='err'>Nao foi possivel "
            f"consultar o consumo: {erro}</p></div>")
        return _page("Consumo", body)

    d = result["data"]

    def _usd(v):
        return "-" if v is None else f"US$ {float(v):,.4f}"

    limite = d.get("limit")
    restante = d.get("limit_remaining")
    linhas = [
        ("Uso total", _usd(d.get("usage"))),
        ("Uso hoje", _usd(d.get("usage_daily"))),
        ("Uso essa semana", _usd(d.get("usage_weekly"))),
        ("Uso esse mes", _usd(d.get("usage_monthly"))),
        ("Limite da chave",
         _usd(limite) if limite is not None else "sem limite definido"),
        ("Limite restante", _usd(restante) if restante is not None else "-"),
        ("Tier gratuito", "sim" if d.get("is_free_tier") else "nao"),
    ]
    rows_html = "".join(
        f"<tr><td>{_esc(k)}</td><td>{_esc(v)}</td></tr>" for k, v in linhas)
    label = _esc(d.get("label") or "")
    body = (
        "<h1>Consumo (OpenRouter)</h1>"
        f"<div class='card'><p class='muted'>Chave: <code>{label}</code> "
        "(ja mascarada pela propria OpenRouter)</p>"
        f"<table><tr><th>Metrica</th><th>Valor</th></tr>{rows_html}</table>"
        "</div>")
    return _page("Consumo", body)


class ViewerHandler(BaseHTTPRequestHandler):
    """Handler read-only por padrao. `runs_dir`/`token`/`hitl_enabled` sao
    atributos de classe. `hitl_enabled` (Fase 23-B, default False) e a UNICA
    excecao ao read-only: quando True, habilita `POST /api/run/<id>/approve`
    para responder um portao HITL ESPECIFICO que o PROPRIO agente abriu
    (nunca um comando arbitrario) - ver `pentagent.reporting.hitl_bridge`.
    """

    runs_dir = None
    username = "admin"
    password = ""
    sessions: Dict[str, float] = {}
    hitl_enabled = False
    launch_enabled = False
    steering_enabled = False
    ingest_enabled = False
    server_version = "PentAgentViewer/1.0"

    # -- infra ---------------------------------------------------------- #
    def log_message(self, fmt, *args):  # silencia o log padrao no stderr
        return

    def _send(self, code: int, body: bytes, ctype: str = "text/html; charset=utf-8"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _redirect(self, location: str):
        self.send_response(303)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    _SESSION_COOKIE = "pentagent_session"
    _SESSION_TTL_S = 43200  # 12h (Fase 53)

    def _extract_session_id(self) -> str:
        """Le o cookie de sessao (Fase 53) - nunca um segredo em query
        string (ficaria em logs de proxy/historico do navegador)."""
        cookie_header = self.headers.get("Cookie") or ""
        if not cookie_header:
            return ""
        jar = SimpleCookie()
        try:
            jar.load(cookie_header)
        except Exception:
            return ""
        if self._SESSION_COOKIE in jar:
            return jar[self._SESSION_COOKIE].value
        return ""

    def _create_session(self) -> str:
        """Gera uma sessao nova (Fase 53) - so chamado DEPOIS de validar
        usuario/senha em `/login`. Guardada em memoria do processo
        (`self.sessions`, isolada por servidor - nunca em disco, nunca a
        senha em si)."""
        sid = secrets.token_urlsafe(32)
        self.sessions[sid] = time.time() + self._SESSION_TTL_S
        return sid

    def _session_cookie_header(self, sid: str, max_age: int) -> str:
        return (f"{self._SESSION_COOKIE}={sid}; Path=/; HttpOnly; "
               f"SameSite=Lax; Max-Age={max_age}")

    def _check_basic_auth(self) -> bool:
        """C10 (Fase 53): acesso programatico via `Authorization: Basic`,
        mesmas credenciais do login - tempo constante
        (`hmac.compare_digest`)."""
        header = self.headers.get("Authorization") or ""
        if not header.startswith("Basic "):
            return False
        try:
            decoded = base64.b64decode(header[6:].strip()).decode("utf-8")
            given_user, given_pass = decoded.split(":", 1)
        except Exception:
            return False
        return (given_user == self.username
                and hmac.compare_digest(given_pass, self.password))

    def _authorized(self, query: dict) -> bool:
        """Fase 53: sem senha configurada, tudo passa (igual ao token
        antes dele) - senao, exige sessao valida (cookie de `/login`) OU
        Basic Auth (C10). `query` fica na assinatura so por compatibilidade
        com as chamadas existentes em do_GET/do_POST."""
        if not self.password:
            return True
        sid = self._extract_session_id()
        if sid:
            exp = self.sessions.get(sid)
            if exp and exp > time.time():
                return True
            if exp is not None:
                self.sessions.pop(sid, None)  # expirada - limpa
        return self._check_basic_auth()

    # -- rotas ---------------------------------------------------------- #
    def do_GET(self):  # noqa: N802 (API do BaseHTTPRequestHandler)
        u = urlparse(self.path)
        path = u.path.rstrip("/") or "/"
        query = parse_qs(u.query)

        if path == "/login":
            # Fase 53: unica pagina HTML alcancavel sem sessao valida.
            next_path = (query.get("next") or ["/"])[0]
            if not next_path.startswith("/") or next_path.startswith("//"):
                next_path = "/"  # nunca redireciona pra fora do proprio viewer
            self._send(200, render_login_page(
                next_path=next_path).encode("utf-8"))
            return

        if not self._authorized(query):
            if path.startswith("/api/"):
                self._send(401, b"unauthorized", "text/plain; charset=utf-8")
                return
            next_q = quote(self.path, safe="")
            self._redirect(f"/login?next={next_q}")
            return

        if path == "/":
            self._send(200, render_index(self.runs_dir).encode("utf-8"))
            return

        if path == "/inbox":
            self._send(200, render_inbox(
                self.runs_dir,
                status=(query.get("status") or [""])[0],
                severity=(query.get("severity") or [""])[0],
                engagement=(query.get("engagement") or [""])[0],
                category=(query.get("category") or [""])[0],
            ).encode("utf-8"))
            return

        if path == "/history":
            self._send(200, render_history_index(self.runs_dir).encode("utf-8"))
            return

        m_hist = re.fullmatch(r"/history/([^/]+)", path)
        if m_hist:
            host = unquote(m_hist.group(1))
            self._send(200, render_history(host, self.runs_dir).encode("utf-8"))
            return

        m_tl = re.fullmatch(r"/timeline/([^/]+)", path)
        if m_tl:
            host = unquote(m_tl.group(1))
            self._send(200, render_timeline(host, self.runs_dir).encode("utf-8"))
            return

        if path == "/dashboard":
            # Fase 50: so leitura, mesma classe de seguranca de / /inbox
            # /history (C8) - sem opt-in extra, sem chamada de rede.
            self._send(200, render_dashboard(self.runs_dir).encode("utf-8"))
            return

        if path == "/llm":
            # Fase 55: so leitura, mesma classe de seguranca de /dashboard
            # (C11) - sem opt-in extra, sem chamada de rede.
            self._send(200, render_llm_config(self.runs_dir).encode("utf-8"))
            return

        if path == "/ativos":
            # Fase 56: so leitura, mesma classe de seguranca de /llm (C12)
            # - sem opt-in extra, sem chamada de rede.
            self._send(200, render_assets(self.runs_dir).encode("utf-8"))
            return

        if path == "/trafego":
            # Fase 57: so leitura, mesma classe de seguranca de /ativos
            # (C13) - sem opt-in extra, nenhuma requisicao nova e feita.
            self._send(200, render_traffic(
                self.runs_dir,
                tool=(query.get("tool") or [""])[0],
            ).encode("utf-8"))
            return

        if path == "/launch":
            if not self.launch_enabled:
                self._send(403, b"launch via viewer desabilitado neste "
                           b"viewer (suba com --launch-ui e --password)",
                           "text/plain; charset=utf-8")
                return
            defaults = load_settings(self.runs_dir)
            self._send(200, render_launch_form(
                defaults=defaults).encode("utf-8"))
            return

        if path == "/settings":
            # Fase 48: mesmo opt-in de /launch (C5/C6) - nao faz sentido
            # configurar defaults pra uma funcionalidade que esta
            # desligada neste viewer.
            if not self.launch_enabled:
                self._send(403, b"configuracoes via viewer desabilitadas "
                           b"neste viewer (suba com --launch-ui e --password)",
                           "text/plain; charset=utf-8")
                return
            saved = load_settings(self.runs_dir)
            notice = ("Configuracoes salvas."
                      if (query.get("saved") or [""])[0] == "1" else "")
            self._send(200, render_settings_form(
                saved, notice=notice).encode("utf-8"))
            return

        if path == "/usage":
            # Fase 49: mesmo opt-in de /launch e /settings (C5/C6/C7) - so
            # faz sentido mostrar consumo de uma chave que o operador ja
            # escolheu confiar ao viewer via Configuracoes.
            if not self.launch_enabled:
                self._send(403, b"consumo via viewer desabilitado neste "
                           b"viewer (suba com --launch-ui e --password)",
                           "text/plain; charset=utf-8")
                return
            saved = load_settings(self.runs_dir)
            result = None
            if saved.get("api_key") and (saved.get("provider") or "") == "openrouter":
                result = fetch_openrouter_usage(saved["api_key"])
            self._send(200, render_usage_page(saved, result).encode("utf-8"))
            return

        m_run = re.fullmatch(r"/run/([^/]+)", path)
        if m_run:
            s = run_summary(m_run.group(1), self.runs_dir)
            if s is None:
                self._send(404, b"run nao encontrado",
                           "text/plain; charset=utf-8")
                return
            self._send(200, render_run(s).encode("utf-8"))
            return

        m_graph = re.fullmatch(r"/run/([^/]+)/graph", path)
        if m_graph:
            v = graph_view(m_graph.group(1), self.runs_dir)
            if v is None:
                self._send(404, b"run nao encontrado",
                           "text/plain; charset=utf-8")
                return
            self._send(200, render_graph(v).encode("utf-8"))
            return

        m_diff = re.fullmatch(r"/run/([^/]+)/diff", path)
        if m_diff:
            other = (query.get("other") or [""])[0]
            v = diff_view(m_diff.group(1), other, self.runs_dir)
            if v is None:
                self._send(404, b"um dos dois runs nao foi encontrado",
                           "text/plain; charset=utf-8")
                return
            self._send(200, render_diff(v).encode("utf-8"))
            return

        m_feed = re.fullmatch(r"/run/([^/]+)/feed", path)
        if m_feed:
            rid_feed = resolve_run_id(m_feed.group(1), self.runs_dir)
            if rid_feed is None:
                self._send(404, b"run nao encontrado",
                           "text/plain; charset=utf-8")
                return
            self._send(200, render_feed(rid_feed, self.runs_dir).encode("utf-8"))
            return

        m_kc = re.fullmatch(r"/run/([^/]+)/killchain", path)
        if m_kc:
            vkc = kill_chain_view(m_kc.group(1), self.runs_dir)
            if vkc is None:
                self._send(404, b"run nao encontrado",
                           "text/plain; charset=utf-8")
                return
            self._send(200, render_kill_chain(vkc).encode("utf-8"))
            return

        m_api_t = re.fullmatch(r"/api/run/([^/]+)/timing", path)
        if m_api_t:
            d = run_timing(m_api_t.group(1), self.runs_dir)
            if d is None:
                self._send(404, b'{"error":"run nao encontrado"}',
                           "application/json")
                return
            self._send(200, _json_bytes(d), "application/json")
            return

        m_api = re.fullmatch(r"/api/run/([^/]+)", path)
        if m_api:
            d = run_summary(m_api.group(1), self.runs_dir)
            if d is None:
                self._send(404, b'{"error":"run nao encontrado"}',
                           "application/json")
                return
            self._send(200, _json_bytes(d), "application/json")
            return

        self._send(404, b"nao encontrado", "text/plain; charset=utf-8")

    def _readonly(self):
        self._send(405, b"viewer e read-only (apenas GET)",
                   "text/plain; charset=utf-8")

    def do_POST(self):  # noqa: N802
        """Fase 23-B: UNICA rota de escrita, e so quando `hitl_enabled`.

        Responde EXATAMENTE um portao HITL ja aberto pelo agente
        (`kind`+`key` vindos de `hitl_pending.json`) - nunca aceita um
        comando arbitrario. Qualquer outro caminho cai no mesmo 405 de
        sempre (C2 preservado para tudo que nao for esta rota).
        """
        u = urlparse(self.path)
        path = u.path.rstrip("/") or "/"
        query = parse_qs(u.query)

        if path == "/api/launch":
            if not self._authorized(query):
                self._send(401, b"unauthorized", "text/plain; charset=utf-8")
                return
            if not self.launch_enabled:
                self._send(403, b"launch via viewer desabilitado neste "
                           b"viewer (suba com --launch-ui e --password)",
                           "text/plain; charset=utf-8")
                return
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            raw = self.rfile.read(length) if length > 0 else b""
            form = parse_qs(raw.decode("utf-8", "replace"))
            run_id, err = launch_run(form, self.runs_dir)
            if err:
                defaults = load_settings(self.runs_dir)
                self._send(400, render_launch_form(
                    error=err, defaults=defaults).encode("utf-8"))
                return
            self._redirect(f"/run/{run_id}")
            return

        if path == "/api/settings":
            # Fase 48: mesmo opt-in de /api/launch - grava os defaults
            # persistidos, nunca inicia run nenhum.
            if not self._authorized(query):
                self._send(401, b"unauthorized", "text/plain; charset=utf-8")
                return
            if not self.launch_enabled:
                self._send(403, b"configuracoes via viewer desabilitadas "
                           b"neste viewer (suba com --launch-ui e --password)",
                           "text/plain; charset=utf-8")
                return
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            raw = self.rfile.read(length) if length > 0 else b""
            form = parse_qs(raw.decode("utf-8", "replace"))
            settings = apply_settings_form(form, self.runs_dir)
            save_settings(settings, self.runs_dir)
            self._redirect("/settings?saved=1")
            return

        if path == "/login":
            # Fase 53: unica rota de escrita alcancavel sem sessao valida -
            # so cria sessao depois de validar usuario/senha explicitamente
            # aqui (hmac.compare_digest - tempo constante).
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            raw = self.rfile.read(length) if length > 0 else b""
            form = parse_qs(raw.decode("utf-8", "replace"))
            given_user = (form.get("username") or [""])[0]
            given_pass = (form.get("password") or [""])[0]
            next_path = (form.get("next") or ["/"])[0]
            if not next_path.startswith("/") or next_path.startswith("//"):
                next_path = "/"
            ok = bool(self.password) and given_user == self.username \
                and hmac.compare_digest(given_pass, self.password)
            if not ok:
                body = render_login_page(
                    error="Usuario ou senha invalidos.",
                    next_path=next_path).encode("utf-8")
                self.send_response(401)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                return
            sid = self._create_session()
            self.send_response(303)
            self.send_header("Location", next_path)
            self.send_header("Content-Length", "0")
            self.send_header("Set-Cookie", self._session_cookie_header(
                sid, self._SESSION_TTL_S))
            self.end_headers()
            return

        if path == "/logout":
            sid = self._extract_session_id()
            if sid:
                self.sessions.pop(sid, None)
            self.send_response(303)
            self.send_header("Location", "/login")
            self.send_header("Content-Length", "0")
            self.send_header("Set-Cookie", self._session_cookie_header("", 0))
            self.end_headers()
            return

        if self._handle_steer(path, query):
            return

        if self._handle_ingest(path, query):
            return

        m = re.fullmatch(r"/api/run/([^/]+)/approve", path)
        if not m:
            self._readonly()
            return
        if not self._authorized(query):
            self._send(401, b"unauthorized", "text/plain; charset=utf-8")
            return
        if not self.hitl_enabled:
            self._send(403, b"HITL via viewer desabilitado neste viewer "
                       b"(suba com --hitl-ui)", "text/plain; charset=utf-8")
            return
        rid = resolve_run_id(m.group(1), self.runs_dir)
        if rid is None:
            self._send(404, b"run nao encontrado",
                       "text/plain; charset=utf-8")
            return

        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        raw = self.rfile.read(length) if length > 0 else b""
        form = parse_qs(raw.decode("utf-8", "replace"))
        kind = (form.get("kind") or [""])[0].strip()
        key = (form.get("key") or [""])[0].strip()
        decision = (form.get("decision") or [""])[0].strip().lower()
        if not kind or not key:
            self._send(400, b"kind/key obrigatorios",
                       "text/plain; charset=utf-8")
            return

        approved = decision in ("aprovar", "s", "sim", "y", "yes", "approve")
        run_path = _runs_dir(self.runs_dir) / rid
        _hitl.write_decision(run_path, kind, key, approved)
        self._redirect(f"/run/{rid}")
        return

    def _handle_steer(self, path: str, query: dict) -> bool:
        """Fase 66: POST /api/run/<id>/steer - unica escrita nova desta
        fase. Grava uma diretiva de TEXTO na fila (steering_bridge) - nunca
        aprova/executa nada, nunca toca hitl_decision.json nem o escopo do
        run. Devolve True se a rota bateu (independente do resultado), pra
        do_POST saber que nao precisa cair no 405 generico."""
        m = re.fullmatch(r"/api/run/([^/]+)/steer", path)
        if not m:
            return False
        if not self._authorized(query):
            self._send(401, b"unauthorized", "text/plain; charset=utf-8")
            return True
        if not self.steering_enabled:
            self._send(403, b"steering via viewer desabilitado neste "
                       b"viewer (suba com --steering-ui)",
                       "text/plain; charset=utf-8")
            return True
        rid = resolve_run_id(m.group(1), self.runs_dir)
        if rid is None:
            self._send(404, b"run nao encontrado",
                       "text/plain; charset=utf-8")
            return True
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        raw = self.rfile.read(length) if length > 0 else b""
        form = parse_qs(raw.decode("utf-8", "replace"))
        text = (form.get("text") or [""])[0].strip()
        run_path = _runs_dir(self.runs_dir) / rid
        try:
            _steer.append_directive(run_path, text, author=self.username)
        except ValueError as e:
            self._send(400, str(e).encode("utf-8"),
                       "text/plain; charset=utf-8")
            return True
        self._redirect(f"/run/{rid}")
        return True

    def _handle_ingest(self, path: str, query: dict) -> bool:
        """Fase 69: POST /api/run/<id>/ingest - fundacao de ingestao ao
        vivo (proxy/extensao). Grava uma captura HTTP (url/metodo/status)
        na fila (ingest_bridge) - NAO muta o grafo aqui diretamente (quem
        faz isso, com Scope ja validado, e o Orchestrator a cada passo via
        _apply_external_ingest). Devolve True se a rota bateu, igual ao
        padrao de _handle_steer."""
        m = re.fullmatch(r"/api/run/([^/]+)/ingest", path)
        if not m:
            return False
        if not self._authorized(query):
            self._send(401, b"unauthorized", "text/plain; charset=utf-8")
            return True
        if not self.ingest_enabled:
            self._send(403, b"ingestao externa via viewer desabilitada "
                       b"neste viewer (suba com --ingest-ui)",
                       "text/plain; charset=utf-8")
            return True
        rid = resolve_run_id(m.group(1), self.runs_dir)
        if rid is None:
            self._send(404, b"run nao encontrado",
                       "text/plain; charset=utf-8")
            return True
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        raw = self.rfile.read(length) if length > 0 else b""
        form = parse_qs(raw.decode("utf-8", "replace"))
        url = (form.get("url") or [""])[0].strip()
        method = (form.get("method") or ["GET"])[0].strip() or "GET"
        status_raw = (form.get("status") or [""])[0].strip()
        status = int(status_raw) if status_raw.isdigit() else None
        run_path = _runs_dir(self.runs_dir) / rid
        try:
            _ingest.append_capture(run_path, url, method=method,
                                   status=status, author=self.username)
        except ValueError as e:
            self._send(400, str(e).encode("utf-8"),
                       "text/plain; charset=utf-8")
            return True
        self._redirect(f"/run/{rid}")
        return True

    do_PUT = do_DELETE = do_PATCH = _readonly


def build_server(runs_dir=None, host: str = DEFAULT_HOST, port: int = DEFAULT_PORT,
                 username: str = "", password: str = "",
                 hitl_enabled: bool = False,
                 launch_enabled: bool = False,
                 steering_enabled: bool = False,
                 ingest_enabled: bool = False,
                 ) -> Tuple[ThreadingHTTPServer, str]:
    """Cria o servidor HTTP local. Retorna (server, host).

    C4: bind fora do loopback EXIGE senha explicita - nunca expomos a rede
    em silencio. `hitl_enabled` (Fase 23-B, default False) habilita a UNICA
    escrita que este viewer aceita (`POST /api/run/<id>/approve`) - sem ela,
    o viewer permanece 100% read-only como sempre foi. `launch_enabled`
    (Fase 25, default False) e mais sensivel ainda - inicia uma ACAO NOVA
    (`pentagent run`) - por isso exige senha SEMPRE, mesmo em bind loopback
    (unica rota com essa exigencia extra), e liga `hitl_enabled`
    automaticamente mesmo que o operador nao tenha passado `--hitl-ui`.

    Fase 53: `username`/`password` substituem o `token` unico das Fases
    14-52 - login interativo em `/login` + sessao por cookie (C9), ou Basic
    Auth pra scripts (C10); nunca mais um segredo colado na URL. Sem
    `username` explicito, vira "admin" (operador unico - cadastro de
    varias contas fica fora de escopo aqui).
    """
    if not is_loopback(host) and not password:
        raise ViewerError(
            f"bind em {host!r} nao e loopback: exige --password explicito "
            "(fail-closed)")
    if launch_enabled and not password:
        raise ViewerError(
            "--launch-ui exige --password explicito mesmo em bind loopback "
            "(fail-closed - launch inicia uma acao nova, diferente de "
            "approve/read-only)")
    password = password or ""
    username = username or "admin"
    hitl_enabled = bool(hitl_enabled) or bool(launch_enabled)

    handler = type("_BoundViewerHandler", (ViewerHandler,), {
        "runs_dir": _runs_dir(runs_dir),
        "username": username,
        "password": password,
        "sessions": {},
        "hitl_enabled": hitl_enabled,
        "launch_enabled": bool(launch_enabled),
        "steering_enabled": bool(steering_enabled),
        "ingest_enabled": bool(ingest_enabled),
    })
    server = ThreadingHTTPServer((host, port), handler)
    server.daemon_threads = True
    return server, host


def serve(runs_dir=None, host: str = DEFAULT_HOST, port: int = DEFAULT_PORT,
          username: str = "", password: str = "", hitl_enabled: bool = False,
          launch_enabled: bool = False, steering_enabled: bool = False,
          ingest_enabled: bool = False) -> int:
    """Sobe o viewer (bloqueante). Retorna 0 ao encerrar."""
    server, bound = build_server(runs_dir=runs_dir, host=host, port=port,
                                 username=username, password=password,
                                 hitl_enabled=hitl_enabled,
                                 launch_enabled=launch_enabled,
                                 steering_enabled=steering_enabled,
                                 ingest_enabled=ingest_enabled)
    modo = " [read-only]"
    if launch_enabled:
        modo = " [LAUNCH-UI habilitado - inicia runs novos via web]"
    elif hitl_enabled:
        modo = " [HITL-UI habilitado]"
    if steering_enabled:
        modo += " [STEERING-UI habilitado]"
    if ingest_enabled:
        modo += " [INGEST-UI habilitado]"
    print(f"PentAgent viewer em http://{bound}:{port}  "
          f"[runs-dir={_runs_dir(runs_dir)}]{modo}")
    if not is_loopback(host):
        print("AVISO: bind nao-loopback; protegido por login usuario/senha.")
    print("Ctrl+C para encerrar.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0
