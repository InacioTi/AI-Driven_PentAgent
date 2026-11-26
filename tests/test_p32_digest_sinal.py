"""
Fase 32 - digest de saida de comando prioriza linhas com SINAL.

Inspirado no Modulo de Parsing do PentestGPT (arxiv 2308.06782): o digest
usado no historico do run (`RunState.add_history`) truncava cegamente por
posicao (so cabeca+cauda), o que descarta qualquer linha relevante (erro,
status HTTP, CVE, flag, indicio de bloqueio) que caia no MEIO de uma saida
longa e ruidosa - ex.: banner extenso de ferramenta antes da linha que
realmente importa. Agora essas linhas sao extraidas e priorizadas.
"""
from __future__ import annotations

from pentagent.memory import MAX_DIGEST_CHARS, digest


def test_digest_curto_nao_e_alterado():
    assert digest("saida pequena", 100) == "saida pequena"


def test_digest_sem_linhas_cai_no_truncamento_simples():
    blob = "x" * 50
    out = digest(blob, 20)
    assert "[saida truncada]" in out
    assert "[LINHAS COM SINAL]" not in out


def test_digest_resgata_linha_de_erro_perdida_no_meio(tmp_path=None):
    noise = "INFO: fingerprint de versao, nada de interessante aqui\n" * 200
    body = noise + "HTTP/1.1 500 Internal Server Error - SQL syntax error\n" + noise
    assert len(body) > MAX_DIGEST_CHARS

    naive_head_tail = body[:600] + body[-600:]
    assert "500 Internal Server Error" not in naive_head_tail, (
        "pre-condicao do teste: a linha de sinal precisa estar FORA do que "
        "um truncamento ingenuo de cabeca+cauda capturaria")

    out = digest(body, 1200)
    assert "[LINHAS COM SINAL]" in out
    assert "500 Internal Server Error" in out
    assert len(out) <= 1200 + 300  # tolerancia para os marcadores/cabecalho


def test_digest_sem_sinal_reconhecivel_cai_no_truncamento_simples():
    body = ("linha generica sem nada de especial repetida muitas vezes\n"
           * 300)
    out = digest(body, 500)
    assert "[LINHAS COM SINAL]" not in out
    assert "[saida truncada]" in out


def test_digest_preserva_cve_e_flag():
    body = "ruido\n" * 300 + "achado: CVE-2026-12345 critico\nflag{teste}\n" + "ruido\n" * 300
    out = digest(body, 800)
    assert "CVE-2026-12345" in out
    assert "flag{teste}" in out
