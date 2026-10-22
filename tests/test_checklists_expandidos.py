"""
Fase 20 - Checklists expandidos (web/api/infra/cloud mais completos).

Cobre a adicao de itens WSTG/CIS/IMDS que faltavam nos tipos de pentest
existentes, usando apenas ferramentas JA registradas (nenhuma ferramenta
nova foi criada so para isto) - garante que cada ChecklistItem novo
referencia uma ferramenta valida e que o conjunto de IDs continua unico
em todo o catalogo.
"""
from __future__ import annotations

import pytest

from pentagent.engagements.profiles import PROFILES
from pentagent.tools.base import NATIVE_TOOLS
from pentagent.tools.spec import get_spec


def _tool_exists(name: str) -> bool:
    return name == "cmd" or name in NATIVE_TOOLS or get_spec(name) is not None


def test_todos_os_ids_de_checklist_sao_unicos_no_catalogo():
    seen = set()
    for eng in PROFILES.values():
        for item in eng.items:
            assert item.id not in seen, f"ID duplicado entre tipos: {item.id}"
            seen.add(item.id)


def test_todas_as_ferramentas_referenciadas_existem():
    for tid, eng in PROFILES.items():
        for item in eng.items:
            for tool in item.tools:
                assert _tool_exists(tool), (
                    f"{tid}/{item.id} referencia ferramenta inexistente: "
                    f"{tool}")


@pytest.mark.parametrize("item_id", [
    "WSTG-CONF-02", "WSTG-CONF-07", "WSTG-ATHZ-02", "WSTG-ATHZ-03",
    "WSTG-SESS-02", "WSTG-SESS-04", "WSTG-INPV-02", "WSTG-INPV-03",
    "WSTG-INPV-04",
])
def test_novos_itens_web_presentes(item_id):
    eng = PROFILES["web"]
    assert eng.get(item_id) is not None, f"{item_id} ausente do tipo web"


def test_novo_item_api_versionamento_presente():
    eng = PROFILES["api"]
    item = eng.get("API-CONF-01")
    assert item is not None
    assert item.tools == ("dirfuzz",)


@pytest.mark.parametrize("item_id", ["CIS-DNS-01", "CIS-SNMP-01", "CIS-SSH-01"])
def test_novos_itens_infra_presentes(item_id):
    eng = PROFILES["infra"]
    assert eng.get(item_id) is not None, f"{item_id} ausente do tipo infra"


def test_novo_item_cloud_imds_presente_e_gated():
    eng = PROFILES["cloud"]
    item = eng.get("CLOUD-ENUM-04")
    assert item is not None
    assert item.risk == "caution"
    assert item.gate is True
    assert item.tools == ("http_request",)


def test_contagem_total_de_itens_cresceu_o_suficiente():
    """Checagem grosseira de que a expansao realmente aconteceu (nao um
    no-op) - cada tipo tocado ganhou pelo menos os itens esperados."""
    assert len(PROFILES["web"].items) >= 29
    assert len(PROFILES["api"].items) >= 13
    assert len(PROFILES["infra"].items) >= 16
    assert len(PROFILES["cloud"].items) >= 7
