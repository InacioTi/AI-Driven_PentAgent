"""
Fase 28 - multi-agente especializado (recon/exploit/verify/report).

recon/enumerate/test/exploit ja eram fases do orquestrador e "verify" ja
era um papel dedicado (Fase 2, `pentagent/verifier.py`); faltava o papel
"report". Este modulo cobre o novo papel "reporter" (Fase 1 - roteamento
por papel, `pentagent/config.py`) e a narrativa executiva opcional que ele
escreve em `pentagent/reporting/report.py` - sempre best-effort: nunca
bloqueia a geracao do relatorio, e a lista determinista de achados
continua a fonte de verdade independente da narrativa existir ou nao.
"""
from __future__ import annotations

from pathlib import Path


from pentagent import config as role_config
from pentagent.memory import Finding, RunState
from pentagent.reporting.report import (generate_executive_narrative,
                                        generate_report)


def test_reporter_e_um_papel_reconhecido():
    assert "reporter" in role_config.ROLES


def test_reporter_resolve_para_default_sem_config(tmp_path, monkeypatch):
    for role in role_config.ROLES:
        monkeypatch.delenv(f"PENTAGENT_PROVIDER_{role.upper()}", raising=False)
        monkeypatch.delenv(f"PENTAGENT_MODEL_{role.upper()}", raising=False)
    mapping = role_config.resolve_all("ollama", "llama3.2",
                                      roles_path=tmp_path / "nao-existe.yaml")
    assert mapping["reporter"] == ("ollama", "llama3.2")


def _state_com_achados() -> RunState:
    st = RunState(run_id="run-rep", created="2026-11-26T10:00:00",
                 targets=["https://alvo.local"], scope=["alvo.local"],
                 provider="mock", model="mock", mode="auto")
    st.findings.append(Finding(id="F-1", title="SQLi", severity="High",
                               target="https://alvo.local", phase="exploit",
                               category="sqli", status="confirmado"))
    return st


class _FakeClient:
    def __init__(self, response: str = "Narrativa de teste."):
        self.response = response
        self.calls = []

    def chat(self, system, user, max_tokens=1600):
        self.calls.append((system, user))
        return self.response


class _BoomClient:
    def chat(self, system, user, max_tokens=1600):
        raise RuntimeError("falha de rede simulada")


# --------------------------------------------------------------------------- #
def test_generate_executive_narrative_vazia_sem_client():
    st = _state_com_achados()
    assert generate_executive_narrative(st, st.findings, client=None) == ""


def test_generate_executive_narrative_usa_o_client(monkeypatch):
    st = _state_com_achados()
    client = _FakeClient("Risco alto identificado no alvo principal.")
    narrative = generate_executive_narrative(st, st.findings, client=client)
    assert narrative == "Risco alto identificado no alvo principal."
    # os fatos passados ao LLM sao os MESMOS numeros deterministicos
    _, user = client.calls[0]
    assert "1 High" in user
    assert "sqli" in user


def test_generate_executive_narrative_nunca_propaga_excecao():
    st = _state_com_achados()
    # nunca deve levantar, mesmo com um client que sempre falha
    assert generate_executive_narrative(st, st.findings, client=_BoomClient()) == ""


# --------------------------------------------------------------------------- #
def test_generate_report_sem_reporter_client_nao_tem_narrativa(tmp_path):
    st = _state_com_achados()
    out = generate_report(st, tmp_path)
    text = Path(out).read_text(encoding="utf-8")
    assert "Narrativa (gerada por IA" not in text
    # a lista determinista de achados continua presente de qualquer forma
    assert "SQLi" in text


def test_generate_report_com_reporter_client_inclui_narrativa(tmp_path):
    st = _state_com_achados()
    client = _FakeClient("Resumo executivo gerado pelo reporter.")
    out = generate_report(st, tmp_path, reporter_client=client)
    text = Path(out).read_text(encoding="utf-8")
    assert "Narrativa (gerada por IA" in text
    assert "Resumo executivo gerado pelo reporter." in text
    assert "SQLi" in text  # bullets deterministas continuam la


def test_generate_report_reporter_client_com_falha_nao_quebra_relatorio(tmp_path):
    st = _state_com_achados()
    out = generate_report(st, tmp_path, reporter_client=_BoomClient())
    text = Path(out).read_text(encoding="utf-8")
    assert "Narrativa (gerada por IA" not in text
    assert "SQLi" in text


def test_generate_report_sem_achados_nao_chama_o_reporter(tmp_path):
    st = RunState(run_id="run-vazio", created="2026-11-26T10:00:00",
                 targets=["https://alvo.local"], scope=["alvo.local"],
                 provider="mock", model="mock", mode="auto")
    client = _FakeClient()
    generate_report(st, tmp_path, reporter_client=client)
    assert client.calls == []
