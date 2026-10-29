"""
Testes da deduplicacao DETERMINISTICA de achados quase-duplicados no
relatorio final (Fase 21) - pentagent/reporting/dedup.py.

Cobre: a parte pendente explicitamente apontada no README ("Limitacoes
conhecidas") - o Sintetizador pode gerar >1 Finding a partir do MESMO
evento real com texto levemente diferente, driblando o dedup ESTRUTURADO
e EXATO ja existente em RunState.merge_findings (Fase 4).
"""
from __future__ import annotations

from pentagent.memory import Finding, RunState
from pentagent.reporting.dedup import dedupe_for_report
from pentagent.reporting.report import generate_report


def mk(id_, title, target="http://x/", description="", evidence="",
       category="", parameter="", severity="High", status="candidato"):
    return Finding(id=id_, title=title, severity=severity, target=target,
                    phase="test", description=description, evidence=evidence,
                    remediation="", status=status, category=category,
                    parameter=parameter)


# --------------------------------------------------------------------------- #
# 1. Unidade - dedupe_for_report
def test_dedupe_funde_texto_quase_identico_mesmo_alvo():
    fs = [
        mk("F-01", "Injecao SQL no parametro user",
           description="Erro de banco ao injetar aspa simples no campo user.",
           evidence="HTTP 500 com traceback SQLite", category="sqli"),
        mk("F-02", "Injecao SQL possivel no campo user (login)",
           description="Erro de banco ao injetar aspa simples no campo user.",
           evidence="HTTP 500 com traceback SQLite", category="sqli"),
    ]
    res = dedupe_for_report(fs)
    assert len(res.kept) == 1
    assert res.kept[0].id == "F-01"
    assert res.folded == {"F-01": ["F-02"]}
    assert res.folded_count == 1


def test_dedupe_nao_funde_alvos_diferentes():
    fs = [
        mk("F-01", "Injecao SQL", target="http://a/", description="x" * 50),
        mk("F-02", "Injecao SQL", target="http://b/", description="x" * 50),
    ]
    res = dedupe_for_report(fs)
    assert len(res.kept) == 2
    assert res.folded == {}


def test_dedupe_nao_funde_categorias_estruturadas_diferentes_mesmo_com_texto_parecido():
    fs = [
        mk("F-01", "Falha de validacao no campo user",
           description="comportamento inesperado observado no campo user",
           category="sqli"),
        mk("F-02", "Falha de validacao no campo user",
           description="comportamento inesperado observado no campo user",
           category="xss"),
    ]
    res = dedupe_for_report(fs)
    assert len(res.kept) == 2, "categorias estruturadas diferentes nao devem ser fundidas"


def test_dedupe_nao_funde_achados_genuinamente_distintos_mesmo_alvo():
    fs = [
        mk("F-01", "Injecao SQL no login", target="http://x/",
           description="aspa simples causa erro 500 de banco no campo user",
           category="sqli"),
        mk("F-02", "Cross-Site Scripting refletido no campo busca", target="http://x/",
           description="payload <script> refletido sem sanitizacao no campo q",
           category="xss"),
    ]
    res = dedupe_for_report(fs)
    assert len(res.kept) == 2
    assert res.folded == {}


def test_dedupe_preserva_ordem_de_insercao_e_lista_vazia():
    assert dedupe_for_report([]).kept == []
    fs = [mk("F-01", "a", description="x" * 30), mk("F-02", "b", target="http://y/")]
    res = dedupe_for_report(fs)
    assert [f.id for f in res.kept] == ["F-01", "F-02"]


def test_dedupe_tres_quase_duplicados_fundem_todos_sob_o_primeiro():
    fs = [
        mk("F-01", "Backup exposto em /backup.zip",
           description="arquivo de backup acessivel publicamente sem autenticacao",
           category="backup"),
        mk("F-02", "Arquivo de backup acessivel em /backup.zip",
           description="arquivo de backup acessivel publicamente sem autenticacao",
           category="backup"),
        mk("F-03", "Arquivo de backup exposto em /backup.zip sem autenticacao",
           description="arquivo de backup acessivel publicamente sem autenticacao",
           category="backup"),
    ]
    res = dedupe_for_report(fs)
    assert len(res.kept) == 1
    assert sorted(res.folded["F-01"]) == ["F-02", "F-03"]


# --------------------------------------------------------------------------- #
# 2. Integracao - generate_report usa a lista deduplicada
def _base_state(findings):
    st = RunState(run_id="r-dedup", created="2026-01-01T00:00:00",
                  targets=["http://x"], scope=["http://x"], provider="mock",
                  model="mock", mode="dry")
    st.findings = findings
    return st


def test_report_mostra_contagem_deduplicada_e_nota_de_fusao(tmp_path):
    fs = [
        mk("F-01", "Injecao SQL no parametro user", target="http://x/",
           description="Erro de banco ao injetar aspa simples no campo user.",
           evidence="HTTP 500 com traceback SQLite", category="sqli"),
        mk("F-02", "Injecao SQL possivel no campo user (login)", target="http://x/",
           description="Erro de banco ao injetar aspa simples no campo user.",
           evidence="HTTP 500 com traceback SQLite", category="sqli"),
        mk("F-03", "robots.txt revela /admin", target="http://x/robots.txt",
           description="Disallow /admin.", category="recon"),
    ]
    out = generate_report(_base_state(fs), tmp_path)
    txt = out.read_text(encoding="utf-8")
    assert "Foram identificados **2 achados**" in txt
    assert "Deduplicacao determin" in txt
    assert "F-02 -> F-01" in txt
    # o achado dobrado nao aparece como secao PRINCIPAL propria em "Achados Detalhados"
    assert txt.count("### 1.") == 1
    assert txt.count("### 2.") == 1
    assert "### 3." not in txt


def test_report_sem_quase_duplicados_nao_mostra_nota(tmp_path):
    fs = [
        mk("F-01", "Injecao SQL no login", target="http://x/",
           description="aspa simples causa erro 500 de banco no campo user",
           category="sqli"),
        mk("F-02", "robots.txt revela /admin", target="http://x/robots.txt",
           description="Disallow /admin.", category="recon"),
    ]
    out = generate_report(_base_state(fs), tmp_path)
    txt = out.read_text(encoding="utf-8")
    assert "Foram identificados **2 achados**" in txt
    assert "Deduplicacao determin" not in txt
