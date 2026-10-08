"""
Testes da Fase 10 - perfis de tipo de pentest (checklists OWASP/MITRE),
escopo estruturado (allowlist/denylist) e precedencia do Guard.
"""
from __future__ import annotations

import json

import pytest

from pentagent.engagements.profiles import (
    PROFILES, ChecklistItem, Engagement, load_type, normalize_type,
)
from pentagent.engagements.scope_file import ScopeFile, load_scope_file
from pentagent.safety.scope import Scope

# nomes de tipo de pentest exigidos pelo usuario (Web, Mobile, API, IA, Infra)
REQUIRED_TYPES = ["web", "api", "mobile", "ai", "infra"]


# --------------------------------------------------------------------------- #
# Perfis / checklists
def test_tipos_embutidos_presentes():
    for t in REQUIRED_TYPES:
        assert t in PROFILES, f"tipo ausente: {t}"
        eng = PROFILES[t]
        assert eng.items, f"{t} sem itens de checklist"
        assert eng.standard, f"{t} sem padrao publico de referencia"


def test_checklist_tem_fases_validas():
    from pentagent.memory import PHASES
    for eng in PROFILES.values():
        for item in eng.items:
            assert item.phase in PHASES, f"{eng.id}: fase invalida {item.phase}"
            assert item.id and item.title


def test_web_usa_wstg_e_ai_usa_llm_atlas():
    assert "WSTG" in PROFILES["web"].standard
    assert "LLM" in PROFILES["ai"].standard.upper()
    assert "ATLAS" in PROFILES["ai"].standard.upper()


def test_normalize_aliases():
    assert normalize_type("IA") == "ai"
    assert normalize_type("Infrastructure") == "infra"
    assert normalize_type("rest-api") == "api"
    assert normalize_type("android") == "mobile"


def test_load_type_por_apelido():
    assert load_type("IA").id == "ai"
    assert load_type("rede").id == "infra"


def test_load_type_desconhecido_levanta():
    with pytest.raises(ValueError):
        load_type("nao-existe")
    with pytest.raises(ValueError):
        load_type("")


def test_initial_checklist_status_pendente():
    eng = load_type("web")
    cl = eng.initial_checklist()
    assert len(cl) == len(eng.items)
    assert all(c["status"] == "pendente" and c["approved"] is False for c in cl)
    # todo item preserva id/fase/gate/risk
    assert all({"id", "phase", "gate", "risk"} <= set(c) for c in cl)


def test_by_phase_e_phases():
    eng = load_type("web")
    recon = eng.by_phase("recon")
    assert recon and all(i.phase == "recon" for i in recon)
    # phases ordenadas conforme a metodologia canonica
    assert eng.phases() == [p for p in ["recon", "enumerate", "test", "exploit",
                                        "verify"] if p in eng.phases()]


def test_to_dict_engagement():
    eng = load_type("api")
    d = eng.to_dict()
    assert d["id"] == "api" and d["standard"]
    assert d["items"] and d["items"][0]["id"]


def test_load_type_customizado_sobrescreve(tmp_path):
    custom = {
        "id": "web", "name": "Web Custom", "standard": "Padrao Interno",
        "description": "checklist proprio",
        "items": [
            {"id": "C-01", "phase": "recon", "title": "Passo 1", "gate": True},
            {"id": "C-02", "phase": "test", "title": "Passo 2", "risk": "caution"},
        ],
    }
    (tmp_path / "web.json").write_text(json.dumps(custom), encoding="utf-8")
    eng = load_type("web", types_dir=tmp_path)
    assert eng.source == "custom"
    assert eng.standard == "Padrao Interno"
    assert [i.id for i in eng.items] == ["C-01", "C-02"]
    assert eng.items[0].gate is True


def test_checklist_item_roundtrip():
    it = ChecklistItem(id="X-1", phase="test", title="t", tools=("cmd",),
                       risk="caution", gate=True)
    assert ChecklistItem.from_dict(it.to_dict()) == it


# --------------------------------------------------------------------------- #
# Escopo estruturado
def test_scope_file_json_basico(tmp_path):
    data = {
        "engagement": "Cliente X", "pentest_type": "web",
        "authorization": "CISO - contrato 42",
        "authorized": ["app.cliente.com", "10.0.0.0/24"],
        "out_of_scope": ["10.0.0.5", "legado.cliente.com"],
        "window": {"start": "2026-01-01", "end": "2026-01-31"},
        "notes": "sem testes destrutivos",
    }
    p = tmp_path / "scope.json"
    p.write_text(json.dumps(data), encoding="utf-8")
    sf = load_scope_file(p)
    assert isinstance(sf, ScopeFile)
    assert sf.engagement == "Cliente X"
    assert sf.pentest_type == "web"
    assert sf.authorized == ["app.cliente.com", "10.0.0.0/24"]
    assert sf.out_of_scope == ["10.0.0.5", "legado.cliente.com"]
    assert sf.window_start == "2026-01-01" and sf.window_end == "2026-01-31"
    assert "autorizados=2" in sf.summary()


def test_scope_file_aliases_pt(tmp_path):
    data = {"alvos_autorizados": "a.com, b.com",
            "nao_autorizados": ["x.com"], "tipo": "api", "nome": "Eng PT"}
    p = tmp_path / "scope.json"
    p.write_text(json.dumps(data), encoding="utf-8")
    sf = load_scope_file(p)
    assert sf.authorized == ["a.com", "b.com"]  # string com virgulas
    assert sf.out_of_scope == ["x.com"]
    assert sf.pentest_type == "api"
    assert sf.engagement == "Eng PT"


def test_scope_file_inexistente(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_scope_file(tmp_path / "nao_existe.json")


# --------------------------------------------------------------------------- #
# Guard: precedencia da denylist
def test_denylist_tem_precedencia():
    sc = Scope(["10.0.0.0/24", "app.com"], deny_entries=["10.0.0.5"])
    assert sc.contains_host("10.0.0.1") is True
    assert sc.contains_host("10.0.0.5") is False       # negado mesmo no CIDR
    assert sc.is_denied("10.0.0.5") is True
    assert sc.contains_host("app.com") is True


def test_loopback_permitido_por_padrao():
    sc = Scope(["10.0.0.0/24"])
    assert sc.contains_host("127.0.0.1") is True
    assert sc.contains_host("localhost") is True


def test_loopback_pode_ser_negado():
    sc = Scope(["10.0.0.0/24"], deny_entries=["127.0.0.1"])
    assert sc.contains_host("127.0.0.1") is False


def test_check_command_reporta_denylist():
    sc = Scope(["10.0.0.0/24"], deny_entries=["10.0.0.5"])
    ok, reason = sc.check_command("nmap_scan 10.0.0.5")
    assert ok is False and "NAO autorizado" in reason
    ok, reason = sc.check_command("nmap_scan 192.168.0.1")
    assert ok is False and "fora do escopo" in reason
    ok, reason = sc.check_command("http_probe http://10.0.0.1/")
    assert ok is True and reason == ""
