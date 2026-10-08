"""
Testes da Fase 14 / P3.2 - anexo de evidencia BRUTA reproduzivel por achado.

Problema tratado: a captura crua do P2.3 ficava em disco, mas o laudo nao
carregava, para CADA achado, as tres coisas que um terceiro precisa para
REE XECUTAR e CONFERIR sem confiar no texto do relatorio:

  1. o comando exato que foi rodado;
  2. o caminho do arquivo de evidencia em disco (portavel no laudo);
  3. o SHA-256 do conteudo observado.

Este modulo (`pentagent.safety.evidence`) acrescenta:

  * `reproduce_command` - comando shell que reexecuta o passo e confere o
    SHA-256 gravado no manifesto (fail-closed: sem comando registrado, "");
  * `evidence_section` - bloco Markdown por achado (vazio se o achado nunca
    passou pelo caminho independente - nunca inventa caminho/SHA);
  * `write_index` - indice agregado `evidence/INDEX.md` (None se nao ha nada),
    determinista (ordenado por id).

Guardrails verificados aqui:
  * nada de shell=True do nosso lado (o comando e TEXTO para o operador);
  * a secao so referencia caminhos/hashes que REALMENTE existem no manifesto;
  * o indice nunca e criado vazio e e idempotente no conteudo.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

from pentagent.memory import Finding
from pentagent.safety import evidence as E


def mk(**kw) -> Finding:
    base = dict(id="F-1", title="Achado de teste", severity="High",
                target="http://alvo.local", phase="test", status="candidato")
    base.update(kw)
    return Finding(**base)


# --------------------------------------------------------------------------- #
# 1) Captura bruta: bytes exatos e hash coerente
def test_capture_grava_bytes_exatos_e_sha(tmp_path: Path):
    cap = E.capture_evidence(tmp_path, "F-9", "exploit", "probe x",
                             "linha1\nlinha2\n", "ok")
    raw = Path(cap.path).read_bytes()
    assert raw == b"linha1\nlinha2\n"  # sem traducao de fim de linha
    assert hashlib.sha256(raw).hexdigest() == cap.sha256
    assert cap.lines == 2 and cap.chars == len("linha1\nlinha2\n")


def test_capture_preserva_manifesto_entre_kinds(tmp_path: Path):
    ctrl = E.capture_evidence(tmp_path, "F-9", "control", "c", "404", "ok")
    exp = E.capture_evidence(tmp_path, "F-9", "exploit", "e", "200", "ok")
    man = json.loads((Path(exp.path).parent / "manifest.json").read_text("utf-8"))
    assert man["finding_id"] == "F-9"
    assert man["control"]["sha256"] == ctrl.sha256
    assert man["exploit"]["sha256"] == exp.sha256


# --------------------------------------------------------------------------- #
# 2) reproduce_command - fail-closed
def test_reproduce_command_sem_manifesto_e_vazio(tmp_path: Path):
    assert E.reproduce_command(tmp_path, "inexistente") == ""


def test_reproduce_command_sem_comando_registrado_e_vazio(tmp_path: Path):
    E.capture_evidence(tmp_path, "F-1", "exploit", "", "saida", "ok")
    assert E.reproduce_command(tmp_path, "F-1", "exploit") == ""


def test_reproduce_command_contem_comando_e_sha(tmp_path: Path):
    cap = E.capture_evidence(tmp_path, "F-1", "exploit",
                             "nmap -sV alvo.local", "PORT 80 open\n", "ok")
    repro = E.reproduce_command(tmp_path, "F-1", "exploit")
    assert "nmap -sV alvo.local" in repro
    assert "sha256sum" in repro
    assert cap.sha256 in repro  # o operador sabe o hash esperado


# --------------------------------------------------------------------------- #
# 3) evidence_section - vazia quando nao ha captura
def test_evidence_section_vazia_sem_captura(tmp_path: Path):
    assert E.evidence_section(mk(), tmp_path) == ""


def test_evidence_section_inclui_caminho_sha_suporte_e_reproducao(tmp_path: Path):
    ctrl = E.capture_evidence(tmp_path, "F-1", "control", "probe ctrl",
                              "HTTP/1.1 404", "ok")
    exp = E.capture_evidence(tmp_path, "F-1", "exploit", "probe exp",
                             "HTTP/1.1 200 CorpLab/1.0.7", "ok")
    f = mk(evidence_raw_path=exp.path, evidence_sha256=exp.sha256,
           evidence_control_path=ctrl.path, evidence_support="2/3 tokens ancorados")
    sec = E.evidence_section(f, tmp_path)
    assert "exploit.txt" in sec
    assert exp.sha256 in sec
    assert "control.txt" in sec
    assert "2/3 tokens ancorados" in sec
    assert "```bash" in sec and "sha256sum" in sec


def test_evidence_section_usa_caminho_relativo(tmp_path: Path):
    exp = E.capture_evidence(tmp_path, "F-1", "exploit", "c", "o", "ok")
    f = mk(evidence_raw_path=exp.path, evidence_sha256=exp.sha256)
    sec = E.evidence_section(f, tmp_path)
    # o caminho portavel nao deve vazar o diretorio absoluto do tmp_path
    assert str(tmp_path) not in sec
    assert "evidence/F-1/exploit.txt" in sec


def test_evidence_section_sem_sha_nao_inventa_hash(tmp_path: Path):
    exp = E.capture_evidence(tmp_path, "F-1", "exploit", "c", "o", "ok")
    f = mk(evidence_raw_path=exp.path, evidence_sha256="")
    sec = E.evidence_section(f, tmp_path)
    assert "SHA-256" not in sec


# --------------------------------------------------------------------------- #
# 4) write_index - indice agregado
def test_write_index_none_sem_capturas(tmp_path: Path):
    assert E.write_index(tmp_path, [mk(), mk(id="F-2")]) is None
    assert not (tmp_path / "evidence" / "INDEX.md").exists()


def test_write_index_agrega_ordenado_por_id(tmp_path: Path):
    exp2 = E.capture_evidence(tmp_path, "F-2", "exploit", "cmd2", "obs2", "ok")
    exp1 = E.capture_evidence(tmp_path, "F-1", "exploit", "cmd1", "obs1", "ok")
    f1 = mk(id="F-1", evidence_raw_path=exp1.path, evidence_sha256=exp1.sha256)
    f2 = mk(id="F-2", evidence_raw_path=exp2.path, evidence_sha256=exp2.sha256)
    out = E.write_index(tmp_path, [f2, f1])  # ordem invertida de proposito
    assert out and Path(out).exists()
    txt = Path(out).read_text(encoding="utf-8")
    assert txt.index("F-1") < txt.index("F-2")
    assert "| Achado | Severidade | Captura (exploit) | SHA-256 | Reproduzivel |" in txt
    assert "## F-1 -" in txt and "## F-2 -" in txt


def test_write_index_e_deterministico(tmp_path: Path):
    exp = E.capture_evidence(tmp_path, "F-1", "exploit", "c", "o", "ok")
    f = mk(id="F-1", evidence_raw_path=exp.path, evidence_sha256=exp.sha256)
    out1 = E.write_index(tmp_path, [f])
    txt1 = Path(out1).read_text(encoding="utf-8")
    out2 = E.write_index(tmp_path, [f])
    txt2 = Path(out2).read_text(encoding="utf-8")
    assert txt1 == txt2


def test_write_index_marca_reproducivel_quando_ha_comando(tmp_path: Path):
    com = E.capture_evidence(tmp_path, "F-1", "exploit", "cmd", "o", "ok")
    sem = E.capture_evidence(tmp_path, "F-2", "exploit", "", "o", "ok")
    fs = [mk(id="F-1", evidence_raw_path=com.path, evidence_sha256=com.sha256),
          mk(id="F-2", evidence_raw_path=sem.path, evidence_sha256=sem.sha256)]
    txt = Path(E.write_index(tmp_path, fs)).read_text(encoding="utf-8")
    linhas = [ln for ln in txt.splitlines() if ln.startswith("| F-")]
    assert any(ln.rstrip().endswith("| sim |") for ln in linhas)
    assert any(ln.rstrip().endswith("| nao |") for ln in linhas)


def test_evidence_duck_typing_nao_quebra_com_objeto_estranho(tmp_path: Path):
    # achado sem os campos P3.2 -> secao vazia, sem excecao
    assert E.evidence_section(SimpleNamespace(id="X", title="t"), tmp_path) == ""
