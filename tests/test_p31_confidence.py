"""
Testes da Fase 14 / P3.1 - score de confianca DETERMINISTICO por achado.

Problema tratado: o status do achado era binario (`candidato` | `confirmado` |
`falso_positivo`). Dois achados "confirmados" no relatorio podiam ter forcas
completamente diferentes - um com captura crua reproduzivel (request/response
observado e ancorado, caminho P2.3) e outro com o Synth apenas escrevendo
`status="confirmado"` no JSON, sem passar por nenhuma evidencia. Tratar os dois
como iguais achata a confianca real e permite que a ALEGACAO do modelo (dado nao
confiavel, P1.4) se apresente com a mesma forca de uma PROVA.

Regra implementada: `pentagent.safety.confidence.score_finding` deriva um score
0..1 dos sinais JA registrados no achado (nada de LLM):

  * captura crua reproduzivel (caminho independente P2.3) -> faixa pode ser alta;
  * captura crua SEM promocao pelos dois sinais -> teto em `media`;
  * `confirmado` DECLARADO pelo Synth sem o caminho independente -> teto
    `CAP_UNVERIFIED`, nunca `alta` (risco residual do P2.4);
  * heuristica do Synth com evidencia textual -> `media`;
  * sem evidencia e sem verificacao -> `nao_avaliada`.

Decisoes de guardrail verificadas aqui:

  * o score NUNCA promove nem reclassifica `status`/`severity` do achado - apenas
    expoe a confianca (a autoridade final continua sendo o operador);
  * a faixa `alta` exige captura crua E promocao efetiva;
  * nada do texto do alvo entra no rotulo alem do que ja existe (P1.4);
  * `apply` e idempotente e nunca quebra o run por causa do rotulo.
"""
from __future__ import annotations

from pathlib import Path

from pentagent.memory import Finding, RunState
from pentagent.reporting import report as report_mod
from pentagent.safety import confidence as C


def mk(**kw) -> Finding:
    """Achado minimo com os campos que o scorer consulta."""
    base = dict(id="F-1", title="Achado de teste", severity="High",
                target="http://alvo.local", phase="recon", status="candidato")
    base.update(kw)
    return Finding(**base)


def verified_full(**kw) -> Finding:
    """Captura crua reproduzivel com ancoragem e contraste maximos."""
    base = dict(status="confirmado", evidence="evidencia do exploit",
                evidence_verified=True, evidence_support_ratio=1.0,
                evidence_diff_added=20, evidence_diff_removed=20)
    base.update(kw)
    return mk(**base)


# --------------------------------------------------------------------------- #
# band_of - limiares (inclusivos no piso da faixa)
# --------------------------------------------------------------------------- #
def test_band_of_alta_no_limiar():
    assert C.band_of(C.THRESHOLD_ALTA) == C.BAND_ALTA
    assert C.band_of(1.0) == C.BAND_ALTA


def test_band_of_media_faixa():
    assert C.band_of(C.THRESHOLD_MEDIA) == C.BAND_MEDIA
    assert C.band_of(0.749) == C.BAND_MEDIA


def test_band_of_baixa_faixa():
    assert C.band_of(0.349) == C.BAND_BAIXA
    assert C.band_of(0.001) == C.BAND_BAIXA


def test_band_of_zero_e_negativo_nao_avaliada():
    assert C.band_of(0.0) == C.BAND_NAO_AVALIADA
    assert C.band_of(-1.0) == C.BAND_NAO_AVALIADA
    assert C.band_of(None) == C.BAND_NAO_AVALIADA


def test_bands_contem_todas_as_faixas():
    assert set(C.BANDS) == {C.BAND_ALTA, C.BAND_MEDIA, C.BAND_BAIXA,
                            C.BAND_NAO_AVALIADA}
    for b in C.BANDS:
        assert b in C.BAND_DESC


# --------------------------------------------------------------------------- #
# score_finding - casos por trilha
# --------------------------------------------------------------------------- #
def test_falso_positivo_descartado_zera():
    conf = C.score_finding(mk(status="falso_positivo",
                              evidence_verified=True,
                              evidence_support_ratio=1.0))
    assert conf.score == 0.0
    assert conf.band == C.BAND_BAIXA
    assert "falso_positivo" in conf.reason


def test_confirmado_com_captura_atinge_alta():
    conf = C.score_finding(verified_full())
    assert conf.band == C.BAND_ALTA
    assert conf.score == 1.0
    assert "promovido pelos dois sinais" in conf.reason


def test_captura_crua_sem_promocao_fica_no_teto_de_media():
    """Captura bruta forte, mas SEM promocao pelos dois sinais: nao e `alta`."""
    conf = C.score_finding(verified_full(status="candidato"))
    assert conf.score == C.CAP_UNPROMOTED
    assert conf.band == C.BAND_MEDIA
    assert conf.score < C.THRESHOLD_ALTA
    assert "NAO promovido" in conf.reason


def test_confirmado_declarado_sem_captura_nunca_e_alta():
    """Risco residual do P2.4: `confirmado` so declarado pelo Synth."""
    conf = C.score_finding(mk(status="confirmado", evidence="texto alegado",
                              evidence_verified=False))
    assert conf.score < C.THRESHOLD_ALTA
    assert conf.band == C.BAND_MEDIA
    assert "DECLARADO pelo Synth" in conf.reason


def test_confirmado_declarado_sem_evidencia_tem_score_menor():
    com = C.score_finding(mk(status="confirmado", evidence="x"))
    sem = C.score_finding(mk(status="confirmado", evidence=""))
    assert sem.score < com.score
    assert sem.band == C.BAND_MEDIA


def test_confirmado_declarado_sem_evidencia_nem_verificacao():
    sem = C.score_finding(mk(status="confirmado", evidence=""))
    assert sem.band == C.BAND_MEDIA  # 0.40 >= THRESHOLD_MEDIA


def test_heuristica_sem_confirmacao_fica_media():
    conf = C.score_finding(mk(status="candidato", evidence="algo observado"))
    assert conf.score == round(C.THRESHOLD_MEDIA, 3)
    assert conf.band == C.BAND_MEDIA
    assert "heuristica do Synth" in conf.reason


def test_sem_evidencia_nem_verificacao_nao_avaliada():
    conf = C.score_finding(mk(status="candidato", evidence=""))
    assert conf.score == 0.0
    assert conf.band == C.BAND_NAO_AVALIADA
    assert "nada a avaliar" in conf.reason


# --------------------------------------------------------------------------- #
# Score e monotono nos sinais; verificacao via evidence_raw_path
# --------------------------------------------------------------------------- #
def test_ancoragem_e_contraste_afetam_o_score():
    fraco = C.score_finding(verified_full(evidence_support_ratio=0.0,
                                          evidence_diff_added=0,
                                          evidence_diff_removed=0))
    forte = C.score_finding(verified_full(evidence_support_ratio=1.0,
                                          evidence_diff_added=20,
                                          evidence_diff_removed=20))
    assert fraco.score < forte.score


def test_evidence_raw_path_tambem_marca_verificado():
    a = mk(status="confirmado", evidence="x", evidence_verified=True,
           evidence_support_ratio=1.0, evidence_diff_added=20,
           evidence_diff_removed=20)
    b = mk(status="confirmado", evidence="x", evidence_verified=False,
           evidence_raw_path="runs/x/evidence/F-1/exploit.txt",
           evidence_support_ratio=1.0, evidence_diff_added=20,
           evidence_diff_removed=20)
    assert C.score_finding(a).score == C.score_finding(b).score
    assert C.score_finding(b).band == C.BAND_ALTA


def test_support_ratio_e_contraste_saturam():
    conf = C.score_finding(verified_full(evidence_support_ratio=5.0,
                                         evidence_diff_added=999,
                                         evidence_diff_removed=999))
    assert conf.score == 1.0
    assert conf.signals["support_ratio"] == 1.0
    assert conf.signals["contrast"] == 1.0


def test_signals_guardam_sinal_estruturado_sem_texto_do_alvo():
    conf = C.score_finding(verified_full())
    assert conf.signals["status"] == "confirmado"
    assert conf.signals["verified"] is True
    assert conf.signals["diff_added"] == 20
    assert conf.signals["diff_removed"] == 20
    assert conf.signals["has_evidence_text"] is True


# --------------------------------------------------------------------------- #
# score_findings / bands_summary / markdown_table
# --------------------------------------------------------------------------- #
def test_score_findings_preserva_a_ordem():
    f1, f2 = mk(id="F-1"), mk(id="F-2", status="confirmado",
                              evidence="x")
    pairs = C.score_findings([f1, f2])
    assert [p[0].id for p in pairs] == ["F-1", "F-2"]


def test_bands_summary_conta_todas_as_faixas_mesmo_zeradas():
    fs = [verified_full(id="F-1"), mk(id="F-2"), mk(id="F-3", evidence="x")]
    counts = C.bands_summary(fs)
    assert set(counts) == set(C.BANDS)
    assert counts[C.BAND_ALTA] == 1
    assert counts[C.BAND_MEDIA] == 1  # F-3 heuristica
    assert counts[C.BAND_NAO_AVALIADA] == 1  # F-2 sem nada
    assert sum(counts.values()) == len(fs)


def test_markdown_table_vazia():
    assert C.markdown_table([]) == "_Nenhum achado para pontuar._"


def test_markdown_table_tem_cabecalho_e_escapa_pipe():
    fs = [mk(id="F-1", title="titulo | com pipe", status="confirmado",
             evidence="x")]
    table = C.markdown_table(fs)
    assert table.splitlines()[0].startswith("| Achado")
    assert "\\|" in table
    assert "F-1" in table


# --------------------------------------------------------------------------- #
# apply - grava campos, nunca promove/reclassifica, idempotente
# --------------------------------------------------------------------------- #
def test_apply_grava_campos_e_e_idempotente():
    f = verified_full()
    C.apply([f])
    assert f.confidence == 1.0
    assert f.confidence_band == C.BAND_ALTA
    assert f.confidence_reason
    snapshot = (f.confidence, f.confidence_band, f.confidence_reason)
    C.apply([f])
    assert (f.confidence, f.confidence_band, f.confidence_reason) == snapshot


def test_apply_nao_reclassifica_status_nem_severidade():
    f = mk(status="confirmado", severity="Critical", evidence="x")
    C.apply([f])
    assert f.status == "confirmado"
    assert f.severity == "Critical"
    assert f.confidence_band in C.BANDS


def test_apply_nao_quebra_com_objeto_estranho():
    class Estranho:
        __slots__ = ()

    C.apply([Estranho()])  # nao deve levantar


def test_confidence_to_dict_arredonda():
    d = C.score_finding(verified_full()).to_dict()
    assert d["score"] == 1.0
    assert d["band"] == C.BAND_ALTA
    assert isinstance(d["signals"], dict)


# --------------------------------------------------------------------------- #
# Integracao com o relatorio (P3.1 exibido no report.md)
# --------------------------------------------------------------------------- #
def _state(findings) -> RunState:
    return RunState(run_id="run-p31", created="2026-01-01T00:00:00",
                    targets=["http://alvo.local"], scope=["http://alvo.local"],
                    provider="mock", model="mock", findings=findings)


def test_report_exibe_secao_de_confianca(tmp_path: Path):
    state = _state([verified_full(title="Certa"),
                    mk(id="F-2", status="confirmado", evidence="alegada")])
    out = report_mod.generate_report(state, tmp_path)
    md = out.read_text(encoding="utf-8")
    assert "## Confianca dos Achados" in md
    assert "Distribuicao por faixa:" in md
    # a secao por achado aparece com faixa + score
    assert "- **Confianca:**" in md
    assert "Score deterministico" in md


def test_report_mostra_alta_para_prova_e_media_para_alegacao(tmp_path: Path):
    state = _state([verified_full(title="Prova"),
                    mk(id="F-2", title="Alegacao", status="confirmado",
                       evidence="texto")])
    md = report_mod.generate_report(state, tmp_path).read_text(encoding="utf-8")
    conf_lines = [ln for ln in md.splitlines() if ln.startswith("- **Confianca:**")]
    assert any("alta (1.00)" in ln for ln in conf_lines)
    assert any("media (" in ln for ln in conf_lines)


def test_report_sem_achados_nao_tem_secao_de_confianca(tmp_path: Path):
    md = report_mod.generate_report(_state([]), tmp_path).read_text(
        encoding="utf-8")
    assert "## Confianca dos Achados" not in md
