"""
Fase 33 (task #33) - cadeia de custodia da evidencia.

A captura bruta (P2.3, pentagent/safety/evidence.py) ja gravava o texto
cru + SHA-256 por achado, mas nao havia como provar DEPOIS DO FATO que a
sequencia de capturas de um run nao foi reordenada/editada/apagada, nem
que os arquivos em disco nao foram alterados desde a coleta - os dois
requisitos de uma cadeia de custodia no sentido forense.

`pentagent/safety/custody.py` resolve isso com um livro-razao append-only
encadeado por hash (`evidence/custody.jsonl`) e uma verificacao
determinista e offline (`verify_custody_chain`) com DUAS checagens
independentes: integridade do encadeamento e integridade dos arquivos
referenciados. `capture_evidence()` (evidence.py) passou a alimentar esse
livro-razao automaticamente - nenhum chamador precisou mudar.
"""
from __future__ import annotations

from pathlib import Path

from pentagent.memory import Finding, RunState
from pentagent.reporting.report import generate_report
from pentagent.safety.custody import (_ledger_path, custody_section,
                                      record_custody_event,
                                      verify_custody_chain)
from pentagent.safety.evidence import capture_evidence


def test_sem_nenhuma_captura_relatorio_vazio_e_ok(tmp_path):
    report = verify_custody_chain(tmp_path)
    assert report.entries == 0
    assert report.ok
    assert custody_section(tmp_path) == ""


def test_capture_evidence_alimenta_o_livro_razao_automaticamente(tmp_path):
    capture_evidence(tmp_path, "F-1", "control", "cmd ctrl", "saida controle")
    capture_evidence(tmp_path, "F-1", "exploit", "cmd exploit", "saida exploit")
    assert _ledger_path(tmp_path).exists()
    report = verify_custody_chain(tmp_path)
    assert report.entries == 2
    assert report.ok


def test_cadeia_encadeada_por_hash_entre_entradas(tmp_path):
    e1 = record_custody_event(tmp_path, "F-1", "control", "a" * 64, ts="t1")
    e2 = record_custody_event(tmp_path, "F-1", "exploit", "b" * 64, ts="t2")
    assert e1["prev_hash"] == "0" * 64
    assert e2["prev_hash"] == e1["entry_hash"]
    assert e1["entry_hash"] != e2["entry_hash"]


def test_deteccao_de_violacao_quando_arquivo_e_alterado_apos_captura(tmp_path):
    cap = capture_evidence(tmp_path, "F-1", "exploit", "cmd", "conteudo original")
    # simula adulteracao: o arquivo de evidencia e reescrito depois da captura
    Path(cap.path).write_text("conteudo ADULTERADO", encoding="utf-8")
    report = verify_custody_chain(tmp_path)
    assert report.chain_intact  # o livro-razao em si nao foi tocado
    assert not report.files_intact
    assert not report.ok
    assert any("NAO bate" in p or "alterada" in p for p in report.problems)


def test_deteccao_de_violacao_quando_livro_razao_e_editado(tmp_path):
    capture_evidence(tmp_path, "F-1", "control", "cmd", "saida 1")
    capture_evidence(tmp_path, "F-1", "exploit", "cmd", "saida 2")
    ledger = _ledger_path(tmp_path)
    lines = ledger.read_text(encoding="utf-8").splitlines()
    # adultera a PRIMEIRA entrada depois de gravada (ex.: alguem tenta
    # trocar o comando registrado sem recalcular o hash da cadeia)
    lines[0] = lines[0].replace('"cmd"', '"cmd-trocado"')
    ledger.write_text("\n".join(lines) + "\n", encoding="utf-8")
    report = verify_custody_chain(tmp_path)
    assert not report.chain_intact
    assert not report.ok


def test_deteccao_de_violacao_quando_entrada_e_removida(tmp_path):
    capture_evidence(tmp_path, "F-1", "control", "cmd", "saida 1")
    capture_evidence(tmp_path, "F-1", "exploit", "cmd", "saida 2")
    capture_evidence(tmp_path, "F-2", "exploit", "cmd", "saida 3")
    ledger = _ledger_path(tmp_path)
    lines = ledger.read_text(encoding="utf-8").splitlines()
    del lines[1]  # remove a entrada do meio - quebra o encadeamento seguinte
    ledger.write_text("\n".join(lines) + "\n", encoding="utf-8")
    report = verify_custody_chain(tmp_path)
    assert not report.chain_intact


def test_custody_section_reporta_intacta(tmp_path):
    capture_evidence(tmp_path, "F-1", "exploit", "cmd", "saida")
    md = custody_section(tmp_path)
    assert "Cadeia de Custodia" in md
    assert "INTACTA" in md


def test_custody_section_reporta_violacao(tmp_path):
    cap = capture_evidence(tmp_path, "F-1", "exploit", "cmd", "saida")
    Path(cap.path).write_text("adulterado", encoding="utf-8")
    md = custody_section(tmp_path)
    assert "VIOLACAO DETECTADA" in md


def test_generate_report_inclui_secao_de_custodia_quando_ha_captura(tmp_path):
    st = RunState(run_id="run-cust", created="2026-11-26T10:00:00",
                 targets=["https://alvo.local"], scope=["alvo.local"],
                 provider="mock", model="mock", mode="auto")
    st.findings.append(Finding(id="F-1", title="SQLi", severity="High",
                               target="t", phase="exploit", category="sqli",
                               status="confirmado", evidence_raw_path="x"))
    capture_evidence(tmp_path, "F-1", "exploit", "cmd", "saida real")
    out = generate_report(st, tmp_path)
    text = Path(out).read_text(encoding="utf-8")
    assert "Cadeia de Custodia da Evidencia" in text


def test_generate_report_sem_captura_nao_inclui_secao_de_custodia(tmp_path):
    st = RunState(run_id="run-sem-cust", created="2026-11-26T10:00:00",
                 targets=["https://alvo.local"], scope=["alvo.local"],
                 provider="mock", model="mock", mode="auto")
    out = generate_report(st, tmp_path)
    text = Path(out).read_text(encoding="utf-8")
    assert "Cadeia de Custodia da Evidencia" not in text
