"""
Testes da Fase 14 / P2.2 - alvo por SPEC (OpenAPI 2/3 e Postman).

Verifica: parse deterministico; risco derivado do metodo; TODO endpoint passa
por `Scope.contains_url`; host do contrato fora da allowlist e ignorado
(fail-closed); spec invalido gera `spec_parse_degraded` e nao derruba o fluxo.
"""
from __future__ import annotations

import json

import pytest

from pentagent.engagements import api_spec as A
from pentagent.safety.audit import AuditLog
from pentagent.safety.scope import Scope

OPENAPI3 = {
    "openapi": "3.0.3",
    "info": {"title": "t", "version": "1"},
    "servers": [{"url": "https://api.alvo.local"}],
    "paths": {
        "/users/{id}": {
            "get": {"parameters": [{"name": "id"}], "security": [{"bearer": []}]}},
        "/orders": {"post": {"parameters": [{"name": "body"}]}},
    },
}

OPENAPI2 = {
    "swagger": "2.0", "info": {"title": "t", "version": "1"},
    "host": "api.alvo.local", "basePath": "/v1", "schemes": ["https"],
    "paths": {"/ping": {"get": {}}},
}

POSTMAN = {
    "info": {"name": "col", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
    "item": [
        {"name": "folder", "item": [
            {"name": "a", "request": {"method": "GET", "url": {"raw": "https://api.alvo.local/a"}}},
            {"name": "b", "request": {"method": "DELETE", "url": "https://api.alvo.local/b"}},
        ]},
    ],
}


def _write(tmp_path, data, name="spec.json"):
    p = tmp_path / name
    p.write_text(json.dumps(data), encoding="utf-8")
    return str(p)


# --------------------------------------------------------------------------- #
def test_detect_kind():
    assert A.detect_kind(OPENAPI3) == "openapi3"
    assert A.detect_kind(OPENAPI2) == "openapi2"
    assert A.detect_kind(POSTMAN) == "postman"


def test_parse_openapi3_and_scope(tmp_path):
    scope = Scope(["api.alvo.local"])
    spec = A.load_and_scope(_write(tmp_path, OPENAPI3), scope)
    assert spec.source == "openapi3"
    assert spec.base_url == "https://api.alvo.local"
    assert spec.total == 2 and spec.testable == 2
    by_path = {e.path: e for e in spec.endpoints}
    assert by_path["/users/{id}"].risk == "safe"
    assert by_path["/users/{id}"].auth == "bearer"
    assert by_path["/orders"].risk == "caution"
    assert by_path["/users/{id}"].resolved_url == "https://api.alvo.local/users/{id}"


def test_parse_openapi2(tmp_path):
    spec = A.load_and_scope(_write(tmp_path, OPENAPI2),
                            Scope(["api.alvo.local"]))
    assert spec.base_url == "https://api.alvo.local/v1"
    assert spec.endpoints[0].resolved_url == "https://api.alvo.local/v1/ping"


def test_parse_postman(tmp_path):
    spec = A.load_and_scope(_write(tmp_path, POSTMAN, "col.json"),
                            Scope(["api.alvo.local"]))
    assert spec.source == "postman"
    assert spec.total == 2
    methods = {e.method: e.risk for e in spec.endpoints}
    assert methods["GET"] == "safe" and methods["DELETE"] == "caution"


def test_out_of_scope_endpoint_is_skipped_with_event(tmp_path):
    scope = Scope(["outro.local"])
    spec = A.load_and_scope(_write(tmp_path, OPENAPI3), scope)
    assert spec.testable == 0
    assert spec.skipped_out_of_scope == 2
    assert all(not e.in_scope for e in spec.endpoints)


def test_malicious_server_host_ignored(tmp_path):
    # C3: sem base_url autorizado, o host do contrato (metadata IP) nao esta na
    # allowlist -> nenhum endpoint testavel (fail-closed).
    evil = dict(OPENAPI3, servers=[{"url": "http://169.254.169.254"}])
    spec = A.load_and_scope(_write(tmp_path, evil), Scope(["api.alvo.local"]))
    assert spec.testable == 0
    assert all(not e.in_scope for e in spec.endpoints)


def test_authorized_base_url_has_precedence(tmp_path):
    # C3: base_url do operador vence o `servers` do contrato (metadata IP).
    evil = dict(OPENAPI3, servers=[{"url": "http://169.254.169.254"}])
    spec = A.load_and_scope(_write(tmp_path, evil), Scope(["api.alvo.local"]),
                            base_url="https://api.alvo.local")
    assert spec.base_url == "https://api.alvo.local"
    assert spec.testable == 2


def test_unresolvable_host_marked_unparseable(tmp_path):
    # C4: spec sem base_url/servers -> nao inventa host.
    no_host = dict(OPENAPI3)
    no_host.pop("servers")
    spec = A.load_and_scope(_write(tmp_path, no_host), Scope(["api.alvo.local"]))
    assert spec.unparseable == 2
    assert all(e.skip_reason for e in spec.endpoints)


def test_invalid_spec_degrades(tmp_path, caplog):
    p = tmp_path / "bad.json"
    p.write_text("{not json", encoding="utf-8")
    audit = AuditLog(tmp_path / "run")
    with pytest.raises(A.ApiSpecError):
        A.load_and_scope(str(p), Scope(["a.local"]), audit=audit)
    events = [e["event"] for e in audit.read_all()]
    assert "spec_parse_degraded" in events


def test_spec_loaded_event_has_stats(tmp_path):
    audit = AuditLog(tmp_path / "run")
    A.load_and_scope(_write(tmp_path, OPENAPI3), Scope(["api.alvo.local"]),
                     audit=audit)
    loaded = [e for e in audit.read_all() if e["event"] == "spec_loaded"][0]
    assert loaded["total"] == 2 and loaded["testable"] == 2
    assert loaded["sha256"]


def test_unsupported_format_rejected(tmp_path):
    from pentagent.engagements import api_spec
    with pytest.raises(api_spec.ApiSpecError):
        A.load_spec(_write(tmp_path, {"hello": "world"}))
