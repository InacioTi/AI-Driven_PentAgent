"""
Testes da Fase 14 / P2.4 - CI/CD com escopo derivado de DIFF ("quick scan").

Problema tratado: num pipeline o escopo e calculado por PROGRAMA (lista de
arquivos do PR -> rotas). Isso e comodo mas cria risco de guardrail: um escopo
programatico poderia AMPLIAR o que o operador autorizou de verdade.

Decisoes de guardrail verificadas aqui:
  * C1 - allowlist do CI = INTERSECAO com a base; host que so existe no diff
    (ex.: prod) vai para denylist derivada e NUNCA vira alvo;
  * C2 - o escopo programatico passa pelo AuditLog como `scope_change` com
    `source="ci_diff"`: nenhuma mudanca de escopo fica invisivel;
  * C3 - `max_risk=safe` (padrao do CI, `mode=auto`) BLOQUEIA CAUTION; a CAUTION
    bloqueada e registrada em `blocked_caution`, nao descartada em silencio;
  * C4 - diff vazio / mapa sem match -> nada executa (fail-closed), nunca cai
    para a allowlist inteira;
  * a IA nao infere rota: o mapa arquivo->rota e manual (deterministico).
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from pentagent.engagements.ci_scope import (
    CI_RUN_MODE,
    CiScopeError,
    build_ci_scope,
    ci_scope_to_scope,
    derive_targets,
    load_routes_map,
    read_changed_files,
    record_scope_change,
    write_ci_scope,
)
from pentagent.safety.audit import AuditLog

# Allowlist-base do operador. Usamos hosts EXATOS de proposito: uma entrada
# com o dominio-pai ("alvo.local") autorizaria TODOS os subdominios por
# casamento de sufixo (ver safety/scope._HostMatcher) - inclusive prod.
BASE_ALLOW = ["staging.alvo.local", "admin.alvo.local"]
BASE_DENY = ["admin.alvo.local"]   # denylist tem precedencia sobre a base


# --------------------------------------------------------------------------- #
# Helpers
def _map_file(tmp_path: Path, routes, version: int = 1, name: str = "ci_routes.yaml") -> Path:
    p = tmp_path / name
    import yaml
    p.write_text(yaml.safe_dump({"version": version, "routes": routes}),
                 encoding="utf-8")
    return p


def _changed(tmp_path: Path, files, name: str = "pr_files.txt") -> Path:
    p = tmp_path / name
    p.write_text("\n".join(files) + "\n", encoding="utf-8")
    return p


ORDERS_RULE = {"file_regex": r"src/api/orders/.*\.py$",
               "endpoint": "https://staging.alvo.local/api/orders"}
USERS_POST_RULE = {"file_regex": r"src/api/users/.*\.py$",
                   "endpoint": "https://staging.alvo.local/api/users",
                   "method": "POST"}
PROD_RULE = {"file_regex": r"src/prod/.*\.py$",
             "endpoint": "https://prod.alvo.local/api/orders"}


# --------------------------------------------------------------------------- #
# C1 - intersecao de escopo / host do diff fora da base -> denied
def test_in_scope_route_is_derived_and_executable(tmp_path):
    rm = load_routes_map(_map_file(tmp_path, [ORDERS_RULE]))
    files = read_changed_files(_changed(tmp_path, ["src/api/orders/views.py"]))
    cs = build_ci_scope(files, rm, BASE_ALLOW, BASE_DENY)

    assert cs.derived_targets == ["https://staging.alvo.local/api/orders"]
    assert cs.allowlist == ["staging.alvo.local"]
    assert cs.execute is True
    assert cs.status() == "ok"
    assert cs.denied == []


def test_host_only_in_diff_is_denied_and_not_executed(tmp_path):
    rm = load_routes_map(_map_file(tmp_path, [ORDERS_RULE, PROD_RULE]))
    files = read_changed_files(_changed(
        tmp_path, ["src/api/orders/views.py", "src/prod/settings.py"]))
    cs = build_ci_scope(files, rm, BASE_ALLOW, BASE_DENY)

    # prod NUNCA entra na allowlist e vira denylist derivada + out_of_scope
    assert "prod.alvo.local" in cs.denied
    assert "prod.alvo.local" not in cs.allowlist
    assert [o["host"] for o in cs.out_of_scope] == ["prod.alvo.local"]
    assert "https://prod.alvo.local/api/orders" not in cs.executable_targets
    assert "https://staging.alvo.local/api/orders" in cs.executable_targets


def test_allowlist_never_widens_beyond_base(tmp_path):
    rm = load_routes_map(_map_file(tmp_path, [ORDERS_RULE, PROD_RULE]))
    files = read_changed_files(_changed(
        tmp_path, ["src/api/orders/views.py", "src/prod/settings.py"]))
    cs = build_ci_scope(files, rm, BASE_ALLOW, BASE_DENY)
    # toda host derivada e coberta pela allowlist-base (interseccao, nunca amplia)
    for host in cs.allowlist:
        assert any(host == b or host.endswith("." + b) for b in BASE_ALLOW)


def test_base_denylist_has_precedence_over_diff(tmp_path):
    rm = load_routes_map(_map_file(tmp_path, [{
        "file_regex": r"src/admin/.*\.py$",
        "endpoint": "https://admin.alvo.local/api/admin"}]))
    files = read_changed_files(_changed(tmp_path, ["src/admin/views.py"]))
    cs = build_ci_scope(files, rm, BASE_ALLOW, BASE_DENY)
    assert cs.execute is False
    assert cs.out_of_scope and cs.out_of_scope[0]["host"] == "admin.alvo.local"
    assert "admin.alvo.local" in cs.denied


# --------------------------------------------------------------------------- #
# C2 - scope_change com source=ci_diff registrado
def test_scope_change_logged_with_ci_diff_source(tmp_path):
    rm = load_routes_map(_map_file(tmp_path, [ORDERS_RULE, PROD_RULE]))
    files = read_changed_files(_changed(
        tmp_path, ["src/api/orders/views.py", "src/prod/settings.py"]))
    cs = build_ci_scope(files, rm, BASE_ALLOW, BASE_DENY)

    audit = AuditLog(tmp_path / "run")
    record_scope_change(audit, cs, BASE_ALLOW, BASE_DENY, scope_path="ci:diff")

    events = [e for e in audit.read_all() if e["event"] == "scope_change"]
    assert len(events) == 1
    ev = events[0]
    assert ev["source"] == "ci_diff"
    assert ev["mode"] == "quick_scan"
    assert ev["run_mode"] == CI_RUN_MODE
    assert ev["derived_targets"] == cs.derived_targets
    assert ev["execute"] is True
    # o diff do escopo e NARROW (o CI nunca amplia a allowlist-base)
    assert ev["direction"] == "narrow"
    assert "prod.alvo.local" in ev["added_out_of_scope"]


def test_record_scope_change_is_noop_without_audit(tmp_path):
    rm = load_routes_map(_map_file(tmp_path, [ORDERS_RULE]))
    files = read_changed_files(_changed(tmp_path, ["src/api/orders/views.py"]))
    cs = build_ci_scope(files, rm, BASE_ALLOW, BASE_DENY)
    record_scope_change(None, cs, BASE_ALLOW, BASE_DENY)  # nao deve explodir


# --------------------------------------------------------------------------- #
# C3 - max_risk=safe bloqueia CAUTION mesmo em mode=auto
def test_max_risk_safe_blocks_caution(tmp_path):
    rm = load_routes_map(_map_file(tmp_path, [USERS_POST_RULE]))
    files = read_changed_files(_changed(tmp_path, ["src/api/users/views.py"]))
    cs = build_ci_scope(files, rm, BASE_ALLOW, BASE_DENY)  # max_risk default = safe
    assert cs.run_mode == "auto"
    assert cs.execute is False
    assert cs.executable_targets == []
    assert len(cs.blocked_caution) == 1
    blocked = cs.blocked_caution[0]
    assert blocked["host"] == "staging.alvo.local"
    assert blocked["risk"] == "caution"
    assert "max_risk=safe" in blocked["reason"]
    assert cs.status() == "nada_executavel"


def test_get_route_is_safe_and_executes(tmp_path):
    rm = load_routes_map(_map_file(tmp_path, [ORDERS_RULE]))
    files = read_changed_files(_changed(tmp_path, ["src/api/orders/views.py"]))
    cs = build_ci_scope(files, rm, BASE_ALLOW, BASE_DENY)
    assert cs.blocked_caution == []
    assert "https://staging.alvo.local/api/orders" in cs.executable_targets


def test_max_risk_caution_allows_caution(tmp_path):
    rm = load_routes_map(_map_file(tmp_path, [USERS_POST_RULE]))
    files = read_changed_files(_changed(tmp_path, ["src/api/users/views.py"]))
    cs = build_ci_scope(files, rm, BASE_ALLOW, BASE_DENY, max_risk="caution")
    assert cs.execute is True
    assert cs.blocked_caution == []
    assert "staging.alvo.local" in cs.allowlist


def test_invalid_max_risk_rejected(tmp_path):
    rm = load_routes_map(_map_file(tmp_path, [ORDERS_RULE]))
    files = read_changed_files(_changed(tmp_path, ["src/api/orders/views.py"]))
    with pytest.raises(CiScopeError):
        build_ci_scope(files, rm, BASE_ALLOW, BASE_DENY, max_risk="danger")


# --------------------------------------------------------------------------- #
# C4 - fail-closed: diff vazio / mapa sem match -> nada executa
def test_empty_diff_executes_nothing(tmp_path):
    rm = load_routes_map(_map_file(tmp_path, [ORDERS_RULE]))
    files = read_changed_files(_changed(tmp_path, []))
    cs = build_ci_scope(files, rm, BASE_ALLOW, BASE_DENY)
    assert cs.execute is False
    assert cs.derived_targets == []
    assert cs.allowlist == []
    assert cs.status() == "sem_alvos_derivados"
    assert cs.warnings


def test_map_without_match_executes_nothing_and_reports_unmatched(tmp_path):
    rm = load_routes_map(_map_file(tmp_path, [ORDERS_RULE]))
    files = read_changed_files(_changed(tmp_path, ["docs/readme.md"]))
    cs = build_ci_scope(files, rm, BASE_ALLOW, BASE_DENY)
    assert cs.execute is False
    assert cs.unmatched_files == ["docs/readme.md"]
    # nunca cai para a allowlist inteira
    assert cs.allowlist == []


# --------------------------------------------------------------------------- #
# Determinismo do mapa manual (sem inferencia de framework)
def test_routes_map_is_manual_and_deterministic(tmp_path):
    rm = load_routes_map(_map_file(tmp_path, [ORDERS_RULE]))
    files = ["src/api/orders/views.py", "src/api/orders/models.py"]
    t1, u1 = derive_targets(files, rm)
    t2, u2 = derive_targets(files, rm)
    assert [t.url for t in t1] == [t.url for t in t2]
    assert len(t1) == 1          # dedup por URL+metodo
    assert u1 == u2 == []


def test_regex_error_is_fail_closed(tmp_path):
    rm = load_routes_map(_map_file(
        tmp_path, [{"file_regex": "(", "endpoint": "https://x.alvo.local/a"}]))
    with pytest.raises(CiScopeError):
        derive_targets(["a.py"], rm)


# --------------------------------------------------------------------------- #
# Mapa / arquivos: erros explicitos
def test_missing_routes_map_raises(tmp_path):
    with pytest.raises(CiScopeError):
        load_routes_map(tmp_path / "nao_existe.yaml")


def test_routes_map_without_routes_raises(tmp_path):
    p = tmp_path / "empty.yaml"
    p.write_text("version: 1\n", encoding="utf-8")
    with pytest.raises(CiScopeError):
        load_routes_map(p)


def test_rule_without_endpoint_raises(tmp_path):
    with pytest.raises(CiScopeError):
        load_routes_map(_map_file(tmp_path, [{"file_regex": "a"}]))


def test_invalid_rule_risk_raises(tmp_path):
    with pytest.raises(CiScopeError):
        load_routes_map(_map_file(tmp_path, [
            {"file_regex": "a", "endpoint": "https://x.alvo.local", "risk": "todas"}]))


def test_missing_changed_files_raises(tmp_path):
    with pytest.raises(CiScopeError):
        read_changed_files(tmp_path / "nope.txt")


def test_changed_files_ignores_comments_and_blanks(tmp_path):
    p = tmp_path / "f.txt"
    p.write_text("# comentario\n\nsrc/a.py\n  src/b.py  \n", encoding="utf-8")
    assert read_changed_files(p) == ["src/a.py", "src/b.py"]


def test_relative_endpoint_requires_base_url(tmp_path):
    rm = load_routes_map(_map_file(
        tmp_path, [{"file_regex": r"src/a\.py$", "endpoint": "/api/a"}]))
    with pytest.raises(CiScopeError):
        derive_targets(["src/a.py"], rm)
    targets, _ = derive_targets(["src/a.py"], rm,
                                base_url="https://staging.alvo.local")
    assert targets[0].url == "https://staging.alvo.local/api/a"


# --------------------------------------------------------------------------- #
# Serializacao / schema
def test_ci_scope_json_schema(tmp_path):
    rm = load_routes_map(_map_file(tmp_path, [ORDERS_RULE, PROD_RULE]))
    files = read_changed_files(_changed(
        tmp_path, ["src/api/orders/views.py", "src/prod/settings.py"]))
    cs = build_ci_scope(files, rm, BASE_ALLOW, BASE_DENY)
    p = write_ci_scope(tmp_path / "run", cs)

    data = json.loads(p.read_text(encoding="utf-8"))
    assert data["source"] == "diff"
    assert data["mode"] == "quick_scan"
    assert data["max_risk"] == "safe"
    assert data["inputs"]["changed_files"] == 2
    assert data["inputs"]["mapper"].endswith("ci_routes.yaml")
    assert data["derived_targets"] == cs.derived_targets
    assert data["allowlist"] == ["staging.alvo.local"]
    assert data["denied"] == ["prod.alvo.local"]
    assert data["execute"] is True
    for key in ("source", "inputs", "derived_targets", "allowlist", "denied",
                "mode", "max_risk"):
        assert key in data


def test_ci_scope_to_scope_enforces_intersection_and_denylist(tmp_path):
    rm = load_routes_map(_map_file(tmp_path, [ORDERS_RULE, PROD_RULE]))
    files = read_changed_files(_changed(
        tmp_path, ["src/api/orders/views.py", "src/prod/settings.py"]))
    cs = build_ci_scope(files, rm, BASE_ALLOW, BASE_DENY)
    scope = ci_scope_to_scope(cs, BASE_DENY)

    assert scope.contains_url("https://staging.alvo.local/api/orders") is True
    assert scope.contains_url("https://prod.alvo.local/api/orders") is False
    assert scope.contains_url("https://outro.exemplo.com/x") is False
