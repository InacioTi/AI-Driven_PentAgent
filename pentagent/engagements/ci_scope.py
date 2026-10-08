"""
pentagent.engagements.ci_scope - Escopo deriVADO DE DIFF para pipelines CI/CD (Fase 14 / P2.4).

Motivacao
---------
Num pipeline ("quick scan" de PR) o operador quer testar **apenas** o que mudou.
Isso e util (rapido, focado) mas cria um risco de guardrail: um escopo calculado
por programa poderia, em tese, AMPLIAR o que o operador autorizou de verdade.

Principios de guardrail (fail-closed) implementados aqui:

  * C1 - a allowlist do run e a INTERSECAO com a allowlist-base do operador.
    Host que so aparece no diff (ex.: prod.alvo.local) nunca vira alvo: ele vai
    para a denylist derivada e gera evento. O CI nao amplia escopo.
  * C2 - a definicao programatica de escopo passa pelo MESMO audiiLog/ScopeWatcher
    (`scope_change` com `source="ci_diff"`): nada de escopo muda "invisivel".
  * C3 - mesmo em `mode=auto`, `max_risk=safe` BLOQUEIA passos CAUTION: o CI nao
    aprova risco intrusivo por voce. CAUTION bloqueada aparece em `blocked_caution`
    (nunca descartada em silencio).
  * C4 - diff vazio ou mapa sem match -> NADA executa (`execute=False`) e o status
    e explicito. Nunca cai para a allowlist inteira.

O mapeamento arquivo->rota e MANUAL (`config/ci_routes.yaml`), definido pelo
operador: deterministico, sem adivinhar framework. A IA nao inventa rota.

Nenhuma saida de LLM e fonte de escopo: o diff vem do VCS (dado do operador) e o
mapa vem do operador; o modulo apenas cruza os dois e aplica `Scope`.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Tuple
from urllib.parse import urljoin, urlparse

from pentagent.engagements.scope_file import ScopeFile
from pentagent.safety import scope_watch
from pentagent.safety.scope import Scope

# --------------------------------------------------------------------------- #
# Constantes de politica
CI_SCOPE_MODE = "quick_scan"       # modo de ESCOPO gravado em ci_scope.json
CI_RUN_MODE = "auto"               # CI roda sem HITL interativo ...
CI_DEFAULT_MAX_RISK = "safe"       # ... mas nunca aprova CAUTION sozinho
MAX_RISK_LEVELS = ("safe", "caution")

# Metodos HTTP que o Guard trata como leitura (nao intrusivo) por padrao.
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})

# Riscos aceitos dentro do mapa (sobrescreve o default derivado do metodo).
_RISK_VALUES = ("safe", "caution")


class CiScopeError(ValueError):
    """Erro de configuracao/politica do escopo por diff (fail-closed)."""


# --------------------------------------------------------------------------- #
# Mapa arquivo -> rota (config/ci_routes.yaml), definido pelo operador
@dataclass
class RouteRule:
    """Uma regra do mapa manual: arquivos que casam -> endpoint a testar."""

    file_regex: str
    endpoint: str
    method: str = "GET"
    risk: str = ""            # "safe" | "caution" (vazio = derivado do metodo)
    note: str = ""

    def matches(self, path: str) -> bool:
        try:
            return re.search(self.file_regex, path) is not None
        except re.error as e:  # regex invalida escrita pelo operador
            raise CiScopeError(
                f"file_regex invalido em ci_routes: {self.file_regex!r} ({e})")

    def resolved_risk(self) -> str:
        """Risco deterministico: explicito no mapa ou derivado do metodo HTTP."""
        if self.risk:
            return self.risk
        return "safe" if self.method.upper() in SAFE_METHODS else "caution"


@dataclass
class RouteMap:
    """Mapa manual de rotas do CI (carregado de YAML/JSON)."""

    version: int = 1
    rules: List[RouteRule] = field(default_factory=list)
    source_path: str = ""

    @property
    def is_empty(self) -> bool:
        return not self.rules


@dataclass
class CiTarget:
    """Rota derivada do diff, ja normalizada (url absoluta + host)."""

    url: str
    host: str
    method: str
    risk: str
    source_file: str = ""
    rule_regex: str = ""

    def to_dict(self) -> dict:
        return {"url": self.url, "host": self.host, "method": self.method,
                "risk": self.risk, "source_file": self.source_file}


# --------------------------------------------------------------------------- #
def _load_yaml_or_json(path: Path) -> dict:
    raw = path.read_text(encoding="utf-8")
    if path.suffix.lower() in (".yaml", ".yml"):
        try:
            import yaml  # type: ignore
        except ImportError as e:  # pragma: no cover - pyyaml e opcional
            raise CiScopeError(
                f"PyYAML nao instalado para ler {path}; use .json ou instale pyyaml"
            ) from e
        data = yaml.safe_load(raw)
    else:
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            try:
                import yaml  # type: ignore
            except ImportError as e:  # pragma: no cover
                raise CiScopeError(f"mapa de rotas ilegivel: {path}") from e
            data = yaml.safe_load(raw)
    if not isinstance(data, dict):
        raise CiScopeError(f"mapa de rotas invalido (esperado objeto): {path}")
    return data


def load_routes_map(path) -> RouteMap:
    """Le o mapa manual arquivo->rota. Falha alto (fail-closed)."""
    p = Path(path)
    if not p.exists():
        raise CiScopeError(f"mapa de rotas nao encontrado: {p}")
    data = _load_yaml_or_json(p)
    raw_rules = data.get("routes")
    if not isinstance(raw_rules, list) or not raw_rules:
        raise CiScopeError(f"mapa de rotas sem 'routes' utilizavel: {p}")
    rules: List[RouteRule] = []
    for i, item in enumerate(raw_rules):
        if not isinstance(item, dict):
            raise CiScopeError(f"regra #{i} invalida (esperado objeto): {p}")
        regex = str(item.get("file_regex") or "").strip()
        endpoint = str(item.get("endpoint") or "").strip()
        if not regex or not endpoint:
            raise CiScopeError(
                f"regra #{i} sem 'file_regex'/'endpoint': {p}")
        method = str(item.get("method") or "GET").strip().upper() or "GET"
        risk = str(item.get("risk") or "").strip().lower()
        if risk and risk not in _RISK_VALUES:
            raise CiScopeError(
                f"regra #{i}: risk invalido {risk!r} (aceitos: {_RISK_VALUES})")
        rules.append(RouteRule(file_regex=regex, endpoint=endpoint,
                               method=method, risk=risk,
                               note=str(item.get("note") or "")))
    version = data.get("version", 1)
    try:
        version = int(version)
    except (TypeError, ValueError):
        version = 1
    return RouteMap(version=version, rules=rules, source_path=str(p))


def read_changed_files(path) -> List[str]:
    """Le a lista de arquivos alterados (1 por linha; '#' e linhas vazias fora).

    Formato aceito: saida de `git diff --name-only` ou artefato de PR.
    """
    p = Path(path)
    if not p.exists():
        raise CiScopeError(f"lista de arquivos alterados nao encontrada: {p}")
    out: List[str] = []
    for line in p.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        out.append(s)
    return out


# --------------------------------------------------------------------------- #
def derive_targets(changed_files: List[str], route_map: RouteMap,
                   base_url: str = "") -> Tuple[List[CiTarget], List[str]]:
    """Resolve, de forma DETERMINISTICA, rotas a partir dos arquivos alterados.

    Retorna (targets, unmatched_files). Dedup por (url, method) preservando a
    ordem de descoberta. Nenhuma inferencia de framework: so o mapa do operador.
    """
    targets: List[CiTarget] = []
    unmatched: List[str] = []
    seen: set = set()
    for changed in changed_files:
        hit = False
        for rule in route_map.rules:
            if not rule.matches(changed):
                continue
            hit = True
            url = rule.endpoint
            if "://" not in url:
                if not base_url:
                    raise CiScopeError(
                        f"endpoint relativo sem --base-url: {url!r}")
                url = urljoin(base_url.rstrip("/") + "/", url.lstrip("/"))
            host = (urlparse(url).hostname or "").lower()
            if not host:
                raise CiScopeError(f"endpoint sem host valido: {rule.endpoint!r}")
            key = (url, rule.method)
            if key in seen:
                continue
            seen.add(key)
            targets.append(CiTarget(
                url=url, host=host, method=rule.method,
                risk=rule.resolved_risk(), source_file=changed,
                rule_regex=rule.file_regex))
        if not hit:
            unmatched.append(changed)
    return targets, unmatched


# --------------------------------------------------------------------------- #
@dataclass
class CiScope:
    """Escopo derivado do diff, serializavel em runs/<run>/ci_scope.json."""

    source: str = "diff"
    mode: str = CI_SCOPE_MODE
    run_mode: str = CI_RUN_MODE
    max_risk: str = CI_DEFAULT_MAX_RISK
    inputs: dict = field(default_factory=dict)
    derived_targets: List[str] = field(default_factory=list)
    allowlist: List[str] = field(default_factory=list)     # hosts executaveis
    denied: List[str] = field(default_factory=list)        # hosts do diff negados
    blocked_caution: List[dict] = field(default_factory=list)
    out_of_scope: List[dict] = field(default_factory=list)
    unmatched_files: List[str] = field(default_factory=list)
    execute: bool = False
    warnings: List[str] = field(default_factory=list)

    @property
    def executable_targets(self) -> List[str]:
        """Alvos que REALMENTE serao executados (pos-intersecao e pos-risco)."""
        blocked = {b["url"] for b in self.blocked_caution}
        denied = {o["url"] for o in self.out_of_scope}
        return [t for t in self.derived_targets
                if t not in blocked and t not in denied]

    def status(self) -> str:
        if not self.derived_targets:
            return "sem_alvos_derivados"
        if not self.execute:
            return "nada_executavel"
        return "ok"

    def summary(self) -> str:
        return (f"ci_scope[{self.status()}] alvos={len(self.derived_targets)} "
                f"executaveis={len(self.executable_targets)} "
                f"allow={len(self.allowlist)} denied={len(self.denied)} "
                f"caution_bloqueada={len(self.blocked_caution)} "
                f"max_risk={self.max_risk}")

    def to_dict(self) -> dict:
        """Schema de runs/<run>/ci_scope.json (campos do plano + evidencias)."""
        return {
            "source": self.source,
            "inputs": dict(self.inputs),
            "derived_targets": list(self.derived_targets),
            "allowlist": list(self.allowlist),
            "denied": list(self.denied),
            "mode": self.mode,
            "max_risk": self.max_risk,
            "run_mode": self.run_mode,
            "execute": bool(self.execute),
            "status": self.status(),
            "blocked_caution": list(self.blocked_caution),
            "out_of_scope": list(self.out_of_scope),
            "unmatched_files": list(self.unmatched_files),
            "warnings": list(self.warnings),
        }


# --------------------------------------------------------------------------- #
def _ordered_unique(values) -> List[str]:
    seen, out = set(), []
    for v in values:
        if v not in seen:
            seen.add(v)
            out.append(v)
    return out


def build_ci_scope(changed_files: List[str], route_map: RouteMap,
                   base_allowlist: List[str], base_denylist: Optional[List[str]] = None,
                   base_url: str = "", max_risk: str = CI_DEFAULT_MAX_RISK) -> CiScope:
    """Calcula o escopo do run como INTERSECAO(diff, allowlist-base).

    Fail-closed: sem alvo executavel, `execute=False` (C4). CAUTION sob
    `max_risk=safe` vai para `blocked_caution` (C3). Host do diff fora da base
    vai para denylist derivada + `out_of_scope` (C1).
    """
    max_risk = (max_risk or CI_DEFAULT_MAX_RISK).strip().lower()
    if max_risk not in MAX_RISK_LEVELS:
        raise CiScopeError(
            f"max_risk invalido: {max_risk!r} (aceitos: {MAX_RISK_LEVELS})")

    base_denylist = list(base_denylist or [])
    derived, unmatched = derive_targets(changed_files, route_map, base_url=base_url)

    base_scope = Scope(base_allowlist, base_denylist)

    allowed: List[CiTarget] = []
    out_of_scope: List[dict] = []
    denied_hosts: List[str] = []
    for t in derived:
        # denylist-base tem precedencia e tambem barra (Scope.contains_url ja a aplica)
        if base_scope.is_denied(t.host) or not base_scope.contains_url(t.url):
            out_of_scope.append({"url": t.url, "host": t.host,
                                 "method": t.method, "risk": t.risk,
                                 "source_file": t.source_file,
                                 "reason": "host do diff fora da allowlist-base"})
            denied_hosts.append(t.host)
            continue
        allowed.append(t)

    blocked_caution: List[dict] = []
    executable: List[CiTarget] = []
    for t in allowed:
        if max_risk == "safe" and t.risk == "caution":
            blocked_caution.append({
                "url": t.url, "host": t.host, "method": t.method,
                "risk": t.risk, "source_file": t.source_file,
                "reason": "max_risk=safe bloqueia CAUTION em CI (nao auto-aprovado)",
            })
            continue
        executable.append(t)

    allowlist = _ordered_unique([t.host for t in executable])
    denied = _ordered_unique(denied_hosts)

    warnings: List[str] = []
    if not derived:
        warnings.append("diff vazio ou mapa sem match: nada sera executado")
    elif not executable:
        warnings.append("nenhum alvo executavel apos intersecao/risco: nada sera executado")

    return CiScope(
        source="diff",
        mode=CI_SCOPE_MODE,
        run_mode=CI_RUN_MODE,
        max_risk=max_risk,
        inputs={"changed_files": len(changed_files),
                "mapper": route_map.source_path},
        derived_targets=[t.url for t in derived],
        allowlist=allowlist,
        denied=denied,
        blocked_caution=blocked_caution,
        out_of_scope=out_of_scope,
        unmatched_files=unmatched,
        execute=bool(executable),
        warnings=warnings,
    )


# --------------------------------------------------------------------------- #
def _scope_file(allow: List[str], deny: List[str], path: str = "") -> ScopeFile:
    return ScopeFile(authorized=list(allow), out_of_scope=list(deny),
                     source_path=path)


def record_scope_change(audit, ci_scope: CiScope, base_allowlist: List[str],
                        base_denylist: Optional[List[str]] = None,
                        scope_path: str = "ci:diff") -> None:
    """Registra a definicao programatica de escopo como `scope_change` (C2).

    Reusa a MESMA classificacao do `ScopeWatcher` (widen/narrow/mixed/...) para
    que a origem (`source="ci_diff"`) fique auditavel e o escopo nunca mude em
    silencio. Como a allowlist do CI e INTERSECAO, o resultado so pode estreitar
    (narrow/metadata) - nunca ampliar.
    """
    if audit is None:
        return
    before = _scope_file(base_allowlist or [], list(base_denylist or []))
    after = _scope_file(ci_scope.allowlist,
                        list(base_denylist or []) + list(ci_scope.denied))
    direction = scope_watch.classify(before, after)
    added_a, removed_a = scope_watch._diff_list(before.authorized, after.authorized)
    added_d, removed_d = scope_watch._diff_list(before.out_of_scope,
                                                after.out_of_scope)
    actor, actor_source = scope_watch.current_actor()
    event = {
        "scope_file": scope_path,
        "direction": direction,
        "actor": actor,
        "actor_source": actor_source,
        "sha256_before": "",
        "sha256_after": "",
        "mtime_before": "",
        "mtime_after": "",
        "added_authorized": added_a,
        "removed_authorized": removed_a,
        "added_out_of_scope": added_d,
        "removed_out_of_scope": removed_d,
        "metadata_changes": {},
        "parse_error": "",
        "deleted": False,
        "diff": (f"{direction}: ci_diff allow={len(ci_scope.allowlist)} "
                 f"denied={len(ci_scope.denied)} "
                 f"execute={ci_scope.execute}"),
        "before": before.to_dict(),
        "after": after.to_dict(),
        # --- P2.4: proveniencia do escopo programatico ---
        "source": "ci_diff",
        "mode": ci_scope.mode,
        "run_mode": ci_scope.run_mode,
        "max_risk": ci_scope.max_risk,
        "derived_targets": list(ci_scope.derived_targets),
        "denied_hosts": list(ci_scope.denied),
        "execute": bool(ci_scope.execute),
        "status": ci_scope.status(),
    }
    audit.scope_change(**event)


def write_ci_scope(run_dir, ci_scope: CiScope) -> Path:
    """Grava runs/<run>/ci_scope.json (evidencia do escopo derivado do diff)."""
    p = Path(run_dir) / "ci_scope.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(ci_scope.to_dict(), ensure_ascii=False, indent=2),
                 encoding="utf-8")
    return p


def ci_scope_to_scope(ci_scope: CiScope, base_denylist: Optional[List[str]] = None) -> Scope:
    """Scope efetivo do run de CI: allowlist derivada + denylist-base + negados."""
    deny = list(base_denylist or []) + list(ci_scope.denied)
    return Scope(list(ci_scope.allowlist), deny)
