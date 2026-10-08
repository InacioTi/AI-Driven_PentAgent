"""
Testes da Fase 12 - tipos de pentest customizados e edicao de checklists.

Cobre: descoberta de tipos (embutidos + customizados), scaffold/validate,
insercao e remocao de itens de checklist, override de um tipo embutido por um
arquivo customizado e o dispatch dos subcomandos da CLI (`types list/show/new/
validate/add-item/rm-item`).
"""
from __future__ import annotations

import json

from pentagent.engagements.profiles import (
    PROFILES,
    add_item_to_type,
    engagement_to_type_dict,
    list_all_types,
    list_custom_type_ids,
    load_type,
    remove_item_from_type,
    scaffold_type,
    validate_type_data,
    write_type_file,
)


def _item(iid, phase="recon", title="Passo", risk="safe", gate=False):
    return {"id": iid, "phase": phase, "title": title, "description": "",
            "category": "X", "tools": ["bin_info"], "risk": risk, "gate": gate}


# --------------------------------------------------------------------------- #
def test_binary_e_um_tipo_embutido_com_aliases():
    assert "binary" in PROFILES
    eng = load_type("binario")
    assert eng.id == "binary"
    assert len(eng.items) >= 10
    # todos os itens tem fase valida
    for it in eng.items:
        assert it.phase in ("recon", "enumerate", "test", "exploit", "verify")


def test_list_all_types_inclui_customizados(tmp_path):
    scaffold_type("iot-lab", name="IoT Lab", types_dir=tmp_path)
    ids = [t.id for t in list_all_types(types_dir=tmp_path)]
    assert "iot-lab" in ids
    assert "binary" in ids  # embutido continua presente
    assert "iot-lab" in list_custom_type_ids(tmp_path)


def test_scaffold_e_reload(tmp_path):
    p = scaffold_type("meu-tipo", name="Meu Tipo", standard="Interno",
                      types_dir=tmp_path)
    assert p.exists()
    data = json.loads(p.read_text(encoding="utf-8"))
    assert data["id"] == "meu-tipo"
    # o tipo customizado passa a ser resolvido por load_type
    eng = load_type("meu-tipo", types_dir=tmp_path)
    assert eng.id == "meu-tipo" and eng.source == "custom"


def test_scaffold_from_clona_checklist(tmp_path):
    scaffold_type("bin-copy", base_id="binary", types_dir=tmp_path)
    eng = load_type("bin-copy", types_dir=tmp_path)
    assert len(eng.items) == len(PROFILES["binary"].items)


def test_custom_sobrescreve_embutido(tmp_path):
    base = engagement_to_type_dict(load_type("web"))
    base["id"] = "web"
    base["name"] = "Web sobrescrito"
    base["items"] = [_item("ONLY-01")]
    write_type_file(base, types_dir=tmp_path)
    eng = load_type("web", types_dir=tmp_path)
    assert eng.source == "custom"
    assert eng.name == "Web sobrescrito"
    assert [i.id for i in eng.items] == ["ONLY-01"]


def test_add_e_remove_item(tmp_path):
    scaffold_type("editavel", types_dir=tmp_path)
    add_item_to_type("editavel", _item("ITEM-A", phase="test"), types_dir=tmp_path)
    add_item_to_type("editavel", _item("ITEM-B", phase="exploit", gate=True),
                     types_dir=tmp_path)
    eng = load_type("editavel", types_dir=tmp_path)
    ids = [i.id for i in eng.items]
    assert "ITEM-A" in ids and "ITEM-B" in ids
    # add-item com mesmo id substitui (nao duplica)
    add_item_to_type("editavel", _item("ITEM-A", title="Novo titulo"),
                     types_dir=tmp_path)
    eng = load_type("editavel", types_dir=tmp_path)
    assert [i.title for i in eng.items if i.id == "ITEM-A"] == ["Novo titulo"]

    remove_item_from_type("editavel", "ITEM-B", types_dir=tmp_path)
    ids2 = [i.id for i in load_type("editavel", types_dir=tmp_path).items]
    assert "ITEM-B" not in ids2 and "ITEM-A" in ids2


def test_add_item_materializa_embutido(tmp_path):
    """Editar um tipo embutido sem arquivo custom cria o arquivo na hora."""
    add_item_to_type("api", _item("API-EXTRA", phase="test"), types_dir=tmp_path)
    eng = load_type("api", types_dir=tmp_path)
    assert eng.source == "custom"
    assert "API-EXTRA" in [i.id for i in eng.items]


def test_remove_item_inexistente_falha(tmp_path):
    scaffold_type("x-tipo", types_dir=tmp_path)
    try:
        remove_item_from_type("x-tipo", "NAO-EXISTE", types_dir=tmp_path)
    except ValueError as e:
        assert "NAO-EXISTE" in str(e)
    else:  # pragma: no cover
        raise AssertionError("deveria levantar ValueError")


# --------------------------------------------------------------------------- #
def test_validate_type_data_detecta_erros():
    ok, erros = validate_type_data({"id": "", "items": []})
    assert not ok and erros
    ok, erros = validate_type_data({
        "id": "t", "items": [
            {"id": "DUP", "phase": "recon", "title": "a"},
            {"id": "DUP", "phase": "fase-invalida", "title": "b"},
        ]})
    assert not ok
    assert any("duplicado" in e for e in erros)
    assert any("phase" in e for e in erros)
    ok, erros = validate_type_data({
        "id": "t", "items": [{"id": "A", "phase": "test", "title": "x",
                              "risk": "safe"}]})
    assert ok, erros


# --------------------------------------------------------------------------- #
def test_cli_types_new_add_validate_rm(tmp_path, capsys):
    from pentagent.cli import main

    tdir = str(tmp_path)
    assert main(["types", "new", "--id", "cli-tipo", "--name", "CLI Tipo",
                 "--dir", tdir]) == 0
    path = tmp_path / "cli-tipo.json"
    assert path.exists()

    assert main(["types", "add-item", "--id", "cli-tipo", "--item-id", "C-01",
                 "--phase", "recon", "--title", "Item CLI", "--tools",
                 "bin_info,bin_hash", "--risk", "caution", "--gate",
                 "--types-dir", tdir]) == 0
    assert main(["types", "validate", "--file", str(path)]) == 0
    assert main(["types", "show", "--id", "cli-tipo", "--types-dir", tdir]) == 0
    out = capsys.readouterr().out
    assert "C-01" in out

    # list mostra o custom
    assert main(["types", "list", "--types-dir", tdir]) == 0
    capsys.readouterr()

    assert main(["types", "rm-item", "--id", "cli-tipo", "--item-id", "C-01",
                 "--types-dir", tdir]) == 0
    data = json.loads(path.read_text(encoding="utf-8"))
    assert "C-01" not in [i["id"] for i in data["items"]]


def test_cli_types_list_json(tmp_path, capsys):
    from pentagent.cli import main

    assert main(["types", "list", "--json", "--types-dir", str(tmp_path)]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert any(t["id"] == "binary" for t in payload)


def test_cli_types_new_recusa_duplicado(tmp_path, capsys):
    from pentagent.cli import main

    tdir = str(tmp_path)
    assert main(["types", "new", "--id", "dup-tipo", "--dir", tdir]) == 0
    assert main(["types", "new", "--id", "dup-tipo", "--dir", tdir]) == 2
    out = capsys.readouterr().out
    assert "ja existe" in out
    # --force sobrescreve
    assert main(["types", "new", "--id", "dup-tipo", "--dir", tdir,
                 "--force"]) == 0


def test_cli_types_alias_atalho(tmp_path, capsys):
    from pentagent.cli import main

    assert main(["types", "--id", "binary"]) == 0
    assert "BIN-RECON-01" in capsys.readouterr().out
