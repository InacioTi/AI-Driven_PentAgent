"""
pentagent.knowledge.failure_playbooks - biblioteca deterministica e offline de
RECUPERACAO quando uma ferramenta falha, e bloqueada ou nao retorna nenhum
sinal util (Fase 29).

Complementa `pentagent.knowledge.techniques` (que sugere VARIANTES DE PAYLOAD
por classe de vulnerabilidade): esta biblioteca cobre o eixo ORTOGONAL de
categorias de FALHA DE FERRAMENTA/RECON - "nenhum caminho encontrado",
"autenticacao bloqueada", "bloqueio ativo (WAF/rate-limit)" - que nao tem
nenhuma categoria de vulnerabilidade associada e por isso nunca recebia
sugestao concreta do retry estruturado (Fase 25).

Achado da auditoria de arquitetura (2026-11-27): "quando uma ferramenta
falha, o agente nem sempre consegue selecionar uma alternativa adequada" -
e o caso mais comum NEM SEQUER aciona o retry estruturado hoje, porque uma
ferramenta de recon que roda com sucesso mas NAO ACHA NADA tem status "ok"
(nunca "falha"/"timeout"/"bloqueado") - ver `is_zero_result_signal` e o
gatilho extra em `Orchestrator._apply_retry_note`.

Mesma filosofia de `techniques.py`/`mitre.py`: casamento de texto 100%
deterministico, sem LLM, sem rede externa. As sugestoes citam ferramentas
REAIS do catalogo (`pentagent.tools.spec`/`pentagent.tools.base`), nunca
nomes inventados.
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

# Assinaturas textuais EXATAS de "ferramenta rodou com sucesso mas nao achou
# nada util" - confirmadas por leitura direta do codigo das ferramentas
# (pentagent/tools/http.py, fuzz.py), nao suposicao de comportamento.
_ZERO_RESULT_SIGNATURES: Tuple[str, ...] = (
    "nenhum caminho encontrado",     # dirfuzz (pentagent/tools/http.py)
    "nenhum indicio encontrado",     # inject_fuzz (pentagent/tools/fuzz.py)
    "nenhum formulario encontrado",  # form_probe (pentagent/tools/http.py)
)

# Ferramentas de RECON/enumeracao cujo "zero resultado" e um sinal valido de
# "preciso tentar outra abordagem" - fora desta lista, saida vazia pode ser
# normal (ex.: uma ferramenta de inspecao binaria) e nao deve disparar nada.
RECON_TOOLS: Tuple[str, ...] = (
    "dirfuzz", "dir_fuzz", "dirsearch_run", "feroxbuster_run", "inject_fuzz",
    "form_probe", "bbot_run",
)

# Ferramentas de autenticacao - um "falha"/"bloqueado" aqui e uma categoria
# propria (credencial/fluxo), nunca uma variante de payload de vulnerabilidade.
AUTH_TOOLS: Tuple[str, ...] = ("auth_login", "browser_login")

# Sinais textuais de bloqueio ATIVO (WAF/rate-limit) nos codigos HTTP mais
# comuns - 403/429/503 aparecem literalmente no output das ferramentas HTTP
# nativas (ex.: "(HTTP 403 - protegido)" em dirfuzz).
_ACTIVE_BLOCK_RE = re.compile(r"\b(403|429|503)\b")

RECON_SEM_RESULTADO = "recon_sem_resultado"
AUTENTICACAO_BLOQUEADA = "autenticacao_bloqueada"
BLOQUEIO_ATIVO = "bloqueio_ativo"

# Uma entrada por categoria de FALHA; cada sugestao referencia ferramenta(s)
# REAL(is) do catalogo (NATIVE_TOOLS/TYPED_TOOLS), nunca inventada. Ordem
# reflete o que costuma ser mais barato/rapido de tentar primeiro.
PLAYBOOKS: Dict[str, List[str]] = {
    RECON_SEM_RESULTADO: [
        "trocar para dirsearch_run ou feroxbuster_run (wordlist maior/diferente "
        "da usada em dirfuzz)",
        "tentar nuclei_run (templates conhecidos de misconfiguracao/CVE, "
        "em vez de forca bruta de caminho)",
        "tentar bbot_run para reconhecimento mais amplo (subdominios/ativos "
        "correlatos) antes de insistir no mesmo alvo com a mesma ferramenta",
        "revisar manualmente a resposta de http_probe/header_probe do alvo - "
        "pode haver indicio (header, cookie, titulo) que uma lista de "
        "caminhos padrao nao cobre",
    ],
    AUTENTICACAO_BLOQUEADA: [
        "tentar browser_login (fluxo real de navegador - cobre JS/CSRF/"
        "redirecionamento que auth_login por HTTP direto pode nao reproduzir)",
        "tentar credencial padrao conhecida (admin:admin, admin:password, "
        "root:root - ver pentagent.knowledge.techniques categoria "
        "'default_credential') antes de assumir que o fluxo esta fechado",
        "usar browser para inspecionar visualmente a pagina de login "
        "(CAPTCHA, MFA, ou mensagem de erro especifica que explique o "
        "bloqueio)",
        "confirmar com header_probe se ha WAF/proxy de autenticacao na "
        "frente (ex.: cabecalho de um provedor conhecido) antes de repetir "
        "a mesma tentativa de login",
    ],
    BLOQUEIO_ATIVO: [
        "trocar de ferramenta de forca bruta (dirfuzz/inject_fuzz) por "
        "requisicoes UNICAS e espacadas via http_request - menos volume, "
        "menos chance de novo bloqueio",
        "tentar nuclei_run (templates pontuais, muito menos requisicoes que "
        "fuzzing de caminho/parametro)",
        "confirmar que --noise-profile esta ativo nesta execucao (THROTTLE "
        "ja faz recuo automatico em 429/503 - ver pentagent.safety.throttle) "
        "antes de insistir no mesmo volume de requisicoes",
        "mudar de alvo/objetivo temporariamente e voltar depois - um bloqueio "
        "de WAF costuma ter janela de tempo, martelar o mesmo endpoint so "
        "piora a chance de ser liberado",
    ],
}


def is_zero_result_signal(status: str, command: str, output_digest: str) -> bool:
    """True quando uma ferramenta de RECON rodou (``status`` nao precisa ser
    falha/timeout - o caso tipico e justamente ``status == "ok"``) mas o
    texto de saida bate com uma assinatura CONHECIDA de "nada encontrado".

    So considera ferramentas em ``RECON_TOOLS`` (primeiro token do comando) -
    saida vazia de qualquer outra ferramenta nao e, por si so, um sinal de
    falha de recon."""
    tool = (command or "").strip().split()[:1]
    if not tool or tool[0] not in RECON_TOOLS:
        return False
    blob = (output_digest or "").lower()
    return any(sig in blob for sig in _ZERO_RESULT_SIGNATURES)


def resolve_failure_category(status: str, command: str,
                             output_digest: str) -> Optional[str]:
    """Classifica a FALHA (nao a vulnerabilidade) do ultimo passo, por
    casamento deterministico de texto - mesma filosofia de
    ``pentagent.knowledge.techniques.resolve_category``. ``None`` quando
    nenhuma categoria de falha conhecida casa (o chamador cai de volta no
    retry generico, como ja fazia antes desta biblioteca existir)."""
    tool = (command or "").strip().split()[:1]
    tool = tool[0] if tool else ""
    blob = (output_digest or "").lower()

    if is_zero_result_signal(status, command, output_digest):
        return RECON_SEM_RESULTADO
    if tool in AUTH_TOOLS and status in ("falha", "timeout", "bloqueado"):
        return AUTENTICACAO_BLOQUEADA
    if status == "bloqueado" or _ACTIVE_BLOCK_RE.search(blob):
        return BLOQUEIO_ATIVO
    return None


def next_action(category: str, tried_text: str) -> Optional[str]:
    """Primeira acao da categoria que NAO aparece (substring, case-insensitive)
    no texto ja tentado - mesma semantica de
    ``pentagent.knowledge.techniques.next_variant``. ``None`` se a categoria e
    desconhecida ou todas as acoes conhecidas ja foram tentadas/sugeridas."""
    tried_blob = (tried_text or "").lower()
    for action in PLAYBOOKS.get(category, []):
        if action.lower() not in tried_blob:
            return action
    return None


def category_label(category: str) -> str:
    """Rotulo legivel para auditoria/log."""
    labels = {
        RECON_SEM_RESULTADO: "Recon sem resultado",
        AUTENTICACAO_BLOQUEADA: "Autenticacao bloqueada",
        BLOQUEIO_ATIVO: "Bloqueio ativo (WAF/rate-limit)",
    }
    return labels.get(category, category.replace("_", " ").title())
