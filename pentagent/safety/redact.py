"""
pentagent.safety.redact - Redacao de credenciais na trilha de auditoria.

Principio central do projeto: a IA NUNCA e a autoridade final e credenciais em
texto claro NUNCA devem persistir em disco. Antes de qualquer escrita em
``audit.jsonl`` ou ``transcript.log``, todo texto passa por ``redact`` /
``redact_obj``, que substitui os VALORES sensiveis por um placeholder estavel.

Cobre:
  - flags de CLI de autenticacao (``--user``/``--pass``/``--token``/``--secret``
    e variantes de API key, incluindo a forma ``--flag=valor``);
  - pares chave=valor e campos JSON (``"password": "..."``);
  - cabecalhos HTTP (``Authorization``, ``Cookie``, ``X-Api-Key``);
  - userinfo de URL (``http://usuario:senha@host``).

A redacao e DETERMINISTICA (nao depende de LLM) e conservadora: NOMES de flags e
chaves permanecem legiveis para a auditoria; apenas os VALORES somem. Isso
mantem a trilha util para revisao humana sem expor segredos.

Nota de escopo: a redacao se aplica a arquivos de log/auditoria. O estado em
memoria (``state.json``) preserva cookies/sessoes porque eles sao necessarios
para o REUSO de sessao pelas ferramentas HTTP (ver ``tools.session``); o
segredo das credenciais no banco de engajamento ja e guardado apenas como hash
SHA-256 (ver ``engagements.store``).
"""
from __future__ import annotations

import re
from typing import Any

# Placeholder unico e estavel (facilita asserts em testes e grep na auditoria).
REDACTED = "***REDACTED***"

# --------------------------------------------------------------------------- #
# Flags de linha de comando cujo VALOR e sensivel.
#
# Usamos apenas flags LONGAS. Deliberadamente NAO incluimos ``-p``/``-P``
# curtos: em sqlmap ``-p`` significa PARAMETRO a testar (nao segredo) e
# redigi-lo corromperia a auditoria do comando.
_SENSITIVE_FLAGS = (
    "user", "username", "usuario", "login",
    "pass", "password", "passwd", "pwd", "senha",
    "token", "auth", "authorization", "bearer",
    "secret", "api-key", "api_key", "apikey",
    "access-token", "access_token", "refresh-token", "refresh_token",
    "client-secret", "client_secret", "secret-key", "secret_key",
    "auth-token", "auth_token", "x-api-key",
)
_FLAG_ALT = "|".join(re.escape(f) for f in _SENSITIVE_FLAGS)

# --flag=VALOR | --flag VALOR | --flag "VALOR" | --flag 'VALOR'
_FLAG_RE = re.compile(
    r"(?i)(--(?:" + _FLAG_ALT + r")\b\s*(?:=|\s)\s*)"
    r"(\"[^\"]*\"|'[^']*'|\S+)"
)

# --------------------------------------------------------------------------- #
# Chaves de dicionario / atribuicao (JSON e ``chave=valor``).
_KEY_ALT = (
    "password", "passwd", "pwd", "pass", "secret", "token",
    "api_key", "apikey", "api-key", "access_token", "refresh_token",
    "client_secret", "client-secret", "authorization",
)
_KEY_ALT_RE = "|".join(re.escape(k) for k in _KEY_ALT)

# "password": "..."  |  'token': '...'
_JSON_KV_RE = re.compile(
    r"(?i)([\"'](?:" + _KEY_ALT_RE + r")[\"']\s*:\s*)"
    r"(\"[^\"]*\"|'[^']*'|[^,}\s]+)"
)
# password=...  |  token=...  (bounded para nao casar 'compass=')
_BARE_KV_RE = re.compile(
    r"(?i)\b(" + _KEY_ALT_RE + r")\s*=\s*"
    r"(\"[^\"]*\"|'[^']*'|[^\s;&'\"]+)"
)

# --------------------------------------------------------------------------- #
# Cabecalhos HTTP (Authorization/Cookie/X-Api-Key) e saidas que ecoam cookies.
# Cobre tambem a linha sintetica ``cookies: k=v`` emitida por ``auth_login``.
_HEADER_RE = re.compile(
    r"(?i)(\b(?:authorization|cookies?|set-cookie|x-api-key)\b\s*:\s*)"
    r"([^\n\r]+)"
)

# userinfo de URL: scheme://usuario:senha@host -> scheme://usuario:***@host
_URL_USERINFO_RE = re.compile(r"(?i)(https?://[^/\s:@]+):([^/\s@]+)@")


def redact(text: str) -> str:
    """Aplica todas as regras de redacao a um texto (idempotente).

    Idempotente: reaplicar nao altera o resultado (o placeholder nao casa as
    regras). Retorna o texto inalterado se ``text`` nao for string.
    """
    if not isinstance(text, str) or not text:
        return text
    out = _URL_USERINFO_RE.sub(lambda m: f"{m.group(1)}:{REDACTED}@", text)
    out = _HEADER_RE.sub(lambda m: f"{m.group(1)}{REDACTED}", out)
    out = _JSON_KV_RE.sub(
        lambda m: f"{m.group(1)}"
        + (m.group(2)[0] if m.group(2) and m.group(2)[0] in "\"'" else "")
        + REDACTED
        + (m.group(2)[-1] if m.group(2) and m.group(2)[-1] in "\"'" else ""),
        out,
    )
    out = _FLAG_RE.sub(lambda m: m.group(1) + REDACTED, out)
    out = _BARE_KV_RE.sub(
        lambda m: f"{m.group(1)}={REDACTED}",
        out,
    )
    return out


# Chaves de dicionario cujo VALOR e, por definicao, secreto. Aqui a redacao
# independe do conteudo (ex.: ``{"token": "y"}`` -> ``{"token": REDACTED}``),
# porque o nome do campo ja declara a sensibilidade.
_SENSITIVE_KEYS = frozenset(_KEY_ALT) | {
    "cookie", "cookies", "set-cookie", "x-api-key", "bearer",
    "senha", "pass", "api-key",
}


def redact_obj(obj: Any) -> Any:
    """Aplica ``redact`` recursivamente a dicts/listas/tuplas de strings.

    Estrutura de dados e preservada; apenas folhas de texto sao sanitizadas.
    Valores sob chaves sensiveis (``password``, ``token``, ``cookies``...) sao
    substituidos integralmente, mesmo que nao casem com os regex de ``redact``.
    Nao tenta redigir bytes (retorna como esta).
    """
    if isinstance(obj, str):
        return redact(obj)
    if isinstance(obj, dict):
        return {
            k: (REDACTED if str(k).lower() in _SENSITIVE_KEYS
                else redact_obj(v))
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [redact_obj(v) for v in obj]
    if isinstance(obj, tuple):
        return tuple(redact_obj(v) for v in obj)
    return obj


def contains_secret(text: str, secret: str) -> bool:
    """True se ``secret`` (nao vazio) aparece em claro em ``text``.

    Utilitario para os testes de regressao: garante que nenhuma credencial
    conhecida sobreviveu a redacao. Ignora segredos vazios/curtos para evitar
    falsos positivos comuns (ex.: string vazia).
    """
    if not isinstance(text, str) or not secret or len(secret) < 1:
        return False
    return secret in text
