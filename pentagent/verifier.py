"""
pentagent.verifier - Papel VERIFICADOR: valida achados com evidencia pareada.

Fase 2 do ROADMAP. Um achado so deve ser marcado como 'confirmado' quando
existe evidencia de que a condicao observada e real e nao um artefato do
ambiente. A verificacao usa o principio de CONTROLE vs EXPLOIT:

  - controle (baseline): mesmo tipo de requisicao a um recurso benigno ou
    inexistente (espera-se resposta "normal"/404);
  - exploit: requisicao ao recurso suspeito.

Se as duas respostas forem materialmente diferentes (e o exploit respondeu com
sucesso), a vulnerabilidade esta CONFIRMADA. Se forem identicas, o achado
permanece 'candidato' (possivel falso positivo).

O verifier e um LLM que apenas PROPÕE o par de comandos; o orquestrador
deterministico executa ambos pelo Guard e decide o status comparando as saidas.
"""
from __future__ import annotations

from dataclasses import dataclass

from pentagent.supervisor import _extract_json_object, load_prompt_md

VERIFIER_SYSTEM = load_prompt_md("verifier", """\
Voce e o VERIFICADOR de um teste de intrusao controlado. Recebe UM achado
candidato (com a evidencia que o sustenta) e o ESCOPO PERMITIDO, e deve
propor um par de comandos para validar o achado pelo metodo CONTROLE x EXPLOIT:

  - baseline_command: comando NAO intrusivo ao mesmo tipo de recurso, mas a um
    alvo benigno ou inexistente (ex.: um caminho que nao existe). Serve de
    controle: define o que o servidor responde "normalmente".
  - exploit_command: comando NAO intrusivo ao recurso efetivamente suspeito.

REGRAS:
- Use SOMENTE ferramentas de leitura/scan SAFE (http_probe, dirfuzz) e alvos
  dentro do ESCOPO PERMITIDO.
- Nada destrutivo, de persistencia ou DoS.
- O contraste entre as duas saidas deve ser capaz de confirmar ou refutar o
  achado (ex.: 404 no controle vs 200 com dados no exploit).
- Um comando por linha, sintaticamente valido.

Responda SOMENTE com JSON valido:
{"baseline_command": "<comando de controle>",
 "exploit_command": "<comando do achado>",
 "rationale": "<por que o contraste prova/refuta>",
 "expected_difference": "<o que observar nas duas saidas>"}
""")


@dataclass
class VerificationPlan:
    baseline_command: str
    exploit_command: str
    rationale: str = ""
    expected_difference: str = ""

    def ok(self) -> bool:
        return bool(self.baseline_command.strip() and self.exploit_command.strip())


def parse_verification(text: str) -> VerificationPlan:
    data = _extract_json_object(text)
    if data is None:
        return VerificationPlan("", "", rationale="resposta ilegivel")
    return VerificationPlan(
        baseline_command=str(data.get("baseline_command", "")).strip(),
        exploit_command=str(data.get("exploit_command", "")).strip(),
        rationale=str(data.get("rationale", "")).strip(),
        expected_difference=str(data.get("expected_difference", "")).strip(),
    )


def evidence_differs(control: dict, exploit: dict) -> tuple:
    """Compara as saidas do controle e do exploit de forma deterministica.

    Retorna (diferente: bool, motivo: str). Um achado so e promovido a
    'confirmado' quando o exploit executou com sucesso E a saida difere do
    controle de forma observavel.
    """
    ctrl_status = control.get("status")
    exp_status = exploit.get("status")
    ctrl_out = (control.get("output") or "").strip()
    exp_out = (exploit.get("output") or "").strip()

    if exp_status != "ok":
        return False, f"exploit nao executou com sucesso (status={exp_status})"
    if ctrl_status != "ok":
        return True, ("controle falhou/nao respondeu (status="
                      f"{ctrl_status}) enquanto o exploit respondeu com sucesso")
    if ctrl_out == exp_out:
        return False, "controle e exploit produziram saida identica (sem contraste)"
    ratio = _similarity(ctrl_out, exp_out)
    if ratio >= 0.98:
        return False, f"saidas praticamente identicas (similaridade={ratio:.2f})"
    return True, f"saida do exploit difere do controle (similaridade={ratio:.2f})"


def _similarity(a: str, b: str) -> float:
    """Similaridade simples via SequenceMatcher (0..1)."""
    from difflib import SequenceMatcher
    if not a and not b:
        return 1.0
    return SequenceMatcher(None, a[:4000], b[:4000]).ratio()
