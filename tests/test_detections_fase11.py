"""
Testes da Fase 11 - engenharia de deteccao (MITRE -> Sigma/SPL/KQL) e nivel de
pegada ("noise") das ferramentas.

Inspirado na fase de detection engineering do pentest-ai-agents (0xSteph): para
cada tecnica ATT&CK observada derivamos regras de deteccao acionaveis para o
time blue. A geracao e determinista (sem LLM).
"""
from __future__ import annotations

from pentagent.memory import Finding
from pentagent.reporting import detections
from pentagent.tools.spec import (
    NOISE_LEVELS, NOISE_ORDER, max_noise, noise_of,
)


def _finding(tech_title, fid="F-01", target="app.exemplo.com"):
    return Finding(id=fid, title=tech_title, severity="High", target=target,
                   phase="test")


# --------------------------------------------------------------------------- #
# Detection engineering
def test_sigma_rule_tem_logsource_e_tecnica():
    rule = detections.sigma_rule(_finding("SQL injection"))
    assert "title:" in rule and "logsource:" in rule
    assert "condition: selection" in rule
    assert "T1190" in rule          # exploit public-facing app
    assert "attack." in rule


def test_splunk_e_kql_mencionam_tecnica():
    f = _finding("SQL injection")
    assert "T1190" in detections.splunk_query(f)
    assert "T1190" in detections.kql_query(f)


def test_logsource_por_tecnica_bruteforce():
    # achado de forca bruta -> categoria de log de autenticacao
    f = _finding("Brute force no login", fid="F-02")
    rule = detections.sigma_rule(f)
    assert "category: auth" in rule


def test_build_pack_uma_entrada_por_achado():
    findings = [_finding("SQL injection", "F-01"),
                _finding("Brute force", "F-02")]
    pack = detections.build_pack(findings)
    assert pack["count"] == 2
    for r in pack["rules"]:
        assert r["finding_id"] and r["technique_id"]
        assert r["sigma"] and r["splunk"] and r["kql"]


def test_markdown_section_vazia_e_com_achado():
    empty = detections.markdown_section([])
    assert "Engenharia de Deteccao" in empty
    full = detections.markdown_section([_finding("SQL injection")])
    assert "## Engenharia de Deteccao" in full
    assert "```yaml" in full and "Sigma" in full


# --------------------------------------------------------------------------- #
# Nivel de pegada (noise) das ferramentas
def test_noise_of_conhecidos_e_desconhecidos():
    assert noise_of("http_probe app.exemplo.com") == "quiet"
    assert noise_of("sqlmap_run --url http://x") == "loud"
    assert noise_of("nmap_scan -sV alvo") == "moderate"
    # ferramenta desconhecida cai no default seguro
    assert noise_of("ferramenta_inexistente") in NOISE_LEVELS


def test_max_noise_agrega_o_maior():
    assert max_noise("quiet", "moderate") == "moderate"
    assert max_noise("quiet", "loud", "moderate") == "loud"
    assert max_noise("quiet") == "quiet"
    assert order_is_monotonic()


def order_is_monotonic():
    return (NOISE_ORDER["quiet"] < NOISE_ORDER["moderate"]
            < NOISE_ORDER["loud"])
