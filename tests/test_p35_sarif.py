"""
Testes da Fase 14 / P3.5 - exportacao SARIF 2.1.0 / DefectDojo / Faraday.

Problema tratado: o relatorio Markdown nao entra no fluxo de triagem de quem
consome achados em ferramentas de gestao de vulnerabilidade. Este modulo
(`pentagent.reporting.sarif`) exporta os MESMOS achados estruturados para SARIF
2.1.0 (GitHub Code Scanning), DefectDojo e Faraday.

Guardrails verificados aqui:
  * a exportacao e DETERMINISTICA (ordena por id; sem timestamp no corpo);
  * o SARIF e um MEIO DE ENTREGA - leva severidade/status/confianca/CVSS no
    proprio registro para o humano triar, sem re-avaliar o achado;
  * o texto do LLM (titulo/descricao) entra apenas como mensagem (P1.4);
  * o fingerprint e estavel (id:alvo:categoria) para dedup/ingestao incremental.
"""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from pentagent.reporting import sarif as S


def mk(**kw) -> SimpleNamespace:
    base = dict(id="F-1", title="SQLi", severity="High", category="sql-injection",
                target="http://alvo.local/app?id=1", phase="test",
                status="candidato", description="desc", remediation="corrigir",
                evidence="ev", parameter="id", cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L",
                cvss_score=9.4, cvss_severity="Critical", confidence=0.4,
                confidence_band="media", evidence_raw_path="",
                evidence_sha256="", evidence_verified=False)
    base.update(kw)
    return SimpleNamespace(**base)


def _state(findings):
    return SimpleNamespace(findings=findings, run_id="run-1", provider="mock",
                           model="mock")


# --------------------------------------------------------------------------- #
# to_sarif - estrutura
def test_to_sarif_estrutura_basica():
    doc = S.to_sarif(_state([mk()]))
    assert doc["version"] == "2.1.0"
    assert doc["$schema"].endswith("sarif-schema-2.1.0.json")
    assert len(doc["runs"]) == 1
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == S.TOOL_NAME
    assert len(run["results"]) == 1
    assert run["properties"]["findings"] == 1
    assert run["properties"]["runId"] == "run-1"


def test_to_sarif_vazio():
    doc = S.to_sarif(_state([]))
    assert doc["runs"][0]["results"] == []
    assert doc["runs"][0]["tool"]["driver"]["rules"] == []


def test_level_mapeado_por_severidade():
    doc = S.to_sarif(_state([
        mk(id="F-1", severity="Critical"), mk(id="F-2", severity="High"),
        mk(id="F-3", severity="Medium"), mk(id="F-4", severity="Low"),
        mk(id="F-5", severity="Info")]))
    got = [r["level"] for r in doc["runs"][0]["results"]]
    assert got == ["error", "error", "warning", "note", "note"]


def test_rules_deduplicadas_por_categoria():
    doc = S.to_sarif(_state([mk(id="F-1", category="xss"),
                             mk(id="F-2", category="xss")]))
    assert len(doc["runs"][0]["tool"]["driver"]["rules"]) == 1


def test_rules_ordenadas_e_com_level():
    doc = S.to_sarif(_state([mk(id="F-1", category="xss", severity="Medium"),
                             mk(id="F-2", category="sqli", severity="High")]))
    rules = doc["runs"][0]["tool"]["driver"]["rules"]
    assert [r["id"] for r in rules] == sorted(r["id"] for r in rules)


def test_results_ordenados_por_id():
    doc = S.to_sarif(_state([mk(id="F-3"), mk(id="F-1"), mk(id="F-2")]))
    ids = [r["partialFingerprints"]["pentagentFindingId"].split(":")[0]
           for r in doc["runs"][0]["results"]]
    assert ids == ["F-1", "F-2", "F-3"]


def test_fingerprint_estavel_com_alvo_e_rule():
    doc = S.to_sarif(_state([mk(id="F-1", category="sql-injection")]))
    fp = doc["runs"][0]["results"][0]["partialFingerprints"]["pentagentFindingId"]
    assert fp.startswith("F-1:")
    assert fp.endswith("PA-sql-injection")


def test_properties_levam_cvss_confianca_e_status():
    doc = S.to_sarif(_state([mk()]))
    props = doc["runs"][0]["results"][0]["properties"]
    assert props["severity"] == "High"
    assert props["status"] == "candidato"
    assert props["cvssScore"] == 9.4
    assert props["cvssSeverity"] == "Critical"
    assert props["confidence"] == 0.4
    assert props["parameter"] == "id"


def test_properties_evidencia_bruta_quando_existe():
    doc = S.to_sarif(_state([mk(evidence_raw_path="runs/x/evidence/F-1/exploit.txt",
                                evidence_sha256="abc123")]))
    props = doc["runs"][0]["results"][0]["properties"]
    assert props["evidencePath"].endswith("exploit.txt")
    assert props["evidenceSha256"] == "abc123"


def test_sem_cvss_nao_inclui_propriedades_de_cvss():
    doc = S.to_sarif(_state([mk(cvss_score=0.0)]))
    props = doc["runs"][0]["results"][0]["properties"]
    assert "cvssScore" not in props


def test_artifact_uri_web_e_host():
    assert S._artifact_uri("http://x/y") == "http://x/y"
    assert S._artifact_uri("10.0.0.5") == "//10.0.0.5"
    assert S._artifact_uri("") == "unknown"


def test_to_sarif_e_deterministico():
    st = _state([mk(id="F-1"), mk(id="F-2", category="xss")])
    assert S.to_sarif(st) == S.to_sarif(st)


def test_run_dir_acrescenta_uri_base(tmp_path):
    doc = S.to_sarif(_state([mk()]), run_dir=tmp_path)
    assert "PENTAGENT_RUNDIR" in doc["runs"][0]["originalUriBaseIds"]


# --------------------------------------------------------------------------- #
# DefectDojo / Faraday
def test_defectdojo_mapeia_campos():
    rows = S.to_defectdojo(_state([mk()]))
    assert isinstance(rows, list) and len(rows) == 1
    r = rows[0]
    assert r["title"] == "SQLi"
    assert r["severity"] == "High"
    assert r["active"] is True
    assert r["unique_id_from_tool"] == "F-1"
    assert r["vuln_id_from_tool"] == "PA-sql-injection"
    assert r["cvssv3_score"] == 9.4


def test_defectdojo_falso_positivo_fica_inativo():
    rows = S.to_defectdojo(_state([mk(status="falso_positivo")]))
    assert rows[0]["active"] is False


def test_defectdojo_verified_vem_da_evidencia_independente():
    rows = S.to_defectdojo(_state([mk(evidence_verified=True)]))
    assert rows[0]["verified"] is True
    rows2 = S.to_defectdojo(_state([mk(status="confirmado",
                                       evidence_verified=False)]))
    assert rows2[0]["verified"] is False  # 'confirmado' do Synth nao basta


def test_faraday_envelope_e_status():
    doc = S.to_faraday(_state([mk(id="F-1"),
                               mk(id="F-2", status="falso_positivo")]))
    assert doc["command"] == "pentagent"
    assert isinstance(doc["vulns"], list) and len(doc["vulns"]) == 2
    assert doc["vulns"][0]["status"] == "open"
    assert doc["vulns"][1]["status"] == "closed"
    assert doc["vulns"][0]["severity"] == "high"


# --------------------------------------------------------------------------- #
# Escrita em disco
def test_write_all_grava_tres_formatos(tmp_path):
    out = S.write_all(_state([mk()]), tmp_path)
    assert set(out) == {"sarif", "defectdojo", "faraday"}
    for path in out.values():
        assert path and json.loads(Path(path).read_text(encoding="utf-8")) is not None


def test_write_sarif_arquivo_valido(tmp_path):
    p = S.write_sarif(_state([mk()]), tmp_path)
    doc = json.loads(p.read_text(encoding="utf-8"))
    assert doc["version"] == "2.1.0"


def test_write_all_ignora_formato_desconhecido(tmp_path):
    out = S.write_all(_state([mk()]), tmp_path, formats=["sarif", "nada"])
    assert set(out) == {"sarif"}
