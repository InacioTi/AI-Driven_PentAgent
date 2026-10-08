"""
Testes da Fase 14 / P3.4 - CVSS v3.1 BASE deterministico por achado.

Problema tratado: a severidade era um rotulo textual atribuido pelo Synth (LLM,
dado nao confiavel). Dois achados "High" nao tinham metrica reproduzivel. Este
modulo (`pentagent.safety.cvss`) deriva o vetor e o score BASE dos SINAIS
ESTRUTURADOS do achado (categoria/alvo) via formula oficial FIRST - nunca de
estimativa do LLM.

Guardrails verificados aqui:
  * a formula usa o `roundup` oficial (arredonda para CIMA em 1 casa);
  * a mesma entrada estruturada produz SEMPRE o mesmo vetor/score;
  * alvo estritamente local reduz o vetor de ataque (AV:L);
  * `apply` grava os campos e e idempotente, sem reclassificar status;
  * o vetor e um PONTO DE PARTIDA (o relatorio avisa que o operador revisa).
"""
from __future__ import annotations

from pentagent.memory import Finding
from pentagent.safety import cvss as C


def mk(**kw) -> Finding:
    base = dict(id="F-1", title="Achado de teste", severity="High",
                target="http://alvo.local", phase="test", status="candidato")
    base.update(kw)
    return Finding(**base)


# --------------------------------------------------------------------------- #
# vector_string / severity_of
def test_vector_string_formato_oficial():
    v = C.vector_string("N", "L", "N", "N", "H", "H", "H", "U")
    assert v == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def test_severity_of_fronteiras():
    assert C.severity_of(0.0) == "None"
    assert C.severity_of(3.9) == "Low"
    assert C.severity_of(4.0) == "Medium"
    assert C.severity_of(6.9) == "Medium"
    assert C.severity_of(7.0) == "High"
    assert C.severity_of(8.9) == "High"
    assert C.severity_of(9.0) == "Critical"
    assert C.severity_of(10.0) == "Critical"


# --------------------------------------------------------------------------- #
# score_vector - formula oficial FIRST
def test_score_vector_rce_remoto_conhecido():
    # AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H -> 9.8 (valor canonico CVSS)
    assert C.score_vector("N", "L", "N", "N", "H", "H", "H", "U") == 9.8


def test_score_vector_sem_impacto_zera():
    assert C.score_vector("N", "L", "N", "N", "N", "N", "N", "U") == 0.0


def test_score_vector_scope_changed_aumenta():
    sem = C.score_vector("N", "L", "L", "N", "H", "L", "N", "U")
    com = C.score_vector("N", "L", "L", "N", "H", "L", "N", "C")
    assert com > sem


# --------------------------------------------------------------------------- #
# score_finding - derivacao por categoria
def test_score_finding_por_categoria_sql():
    cv = C.score_finding(mk(category="sql-injection", title="SQLi no parametro id"))
    assert cv.source == "categoria"
    assert "C:H/I:H/A:L" in cv.vector
    assert cv.score > 0


def test_score_finding_local_reduz_av():
    remoto = C.score_finding(mk(category="sql-injection",
                                target="http://alvo.remoto"))
    local = C.score_finding(mk(category="sql-injection",
                               target="http://127.0.0.1:8000/x"))
    assert "AV:N" in remoto.vector
    assert "AV:L" in local.vector
    assert local.score < remoto.score


def test_score_finding_fallback_por_severidade():
    cv = C.score_finding(mk(category="", title="algo generico", severity="High"))
    assert cv.source == "severidade"
    assert "C:H/I:H/A:N" in cv.vector


def test_score_finding_default_quando_sem_pistas():
    cv = C.score_finding(mk(category="", title="x", severity=""))
    assert cv.source == "default"
    assert cv.score == 0.0 and cv.severity == "None"


def test_score_finding_e_deterministico():
    f = mk(category="path-traversal", target="http://alvo.local")
    a = C.score_finding(f)
    b = C.score_finding(f)
    assert a.to_dict() == b.to_dict()


def test_score_finding_rationale_registra_origem():
    cv = C.score_finding(mk(category="xss", title="XSS refletido"))
    assert "vetor derivado de categoria" in cv.rationale
    assert "score base=" in cv.rationale


# --------------------------------------------------------------------------- #
# apply / markdown / summary
def test_apply_grava_campos_e_e_idempotente():
    f = mk(category="sql-injection")
    C.apply([f])
    snap = (f.cvss_vector, f.cvss_score, f.cvss_severity)
    assert f.cvss_vector.startswith("CVSS:3.1/") and f.cvss_score > 0
    C.apply([f])
    assert (f.cvss_vector, f.cvss_score, f.cvss_severity) == snap


def test_apply_nao_reclassifica_status_nem_severidade():
    f = mk(category="sql-injection", severity="Critical", status="confirmado")
    C.apply([f])
    assert f.status == "confirmado" and f.severity == "Critical"


def test_apply_nao_quebra_com_objeto_estranho():
    class Estranho:
        __slots__ = ()

    C.apply([Estranho()])  # nao deve levantar


def test_markdown_line_tem_vetor_score_e_fonte():
    ln = C.markdown_line(mk(category="sql-injection"))
    assert "CVSS v3.1" in ln and "CVSS:3.1/" in ln and "[categoria]" in ln


def test_markdown_table_vazia_e_cabecalho():
    assert C.markdown_table([]) == "_Nenhum achado para pontuar._"
    t = C.markdown_table([mk(id="F-1", title="a | b", category="sql-injection")])
    assert t.splitlines()[0].startswith("| Achado")
    assert "\\|" in t  # pipe do titulo escapado


def test_summary_conta_todos_os_ratings():
    fs = [mk(id="F-1", category="sql-injection"),          # High
          mk(id="F-2", category="xss"),                    # Medium/Low
          mk(id="F-3", category="", title="x", severity="")]  # None
    s = C.summary(fs)
    assert set(s) == {"None", "Low", "Medium", "High", "Critical"}
    assert sum(s.values()) == len(fs)
    assert s["None"] == 1
