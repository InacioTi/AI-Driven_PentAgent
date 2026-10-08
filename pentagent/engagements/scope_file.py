"""
pentagent.engagements.scope_file - Escopo estruturado do engajamento.

Um arquivo de escopo (YAML ou JSON) declara, de forma explicita e auditavel:

  - o tipo de pentest (pentest_type)
  - o MODO DE TESTE (box_mode: black | gray | white) - ver P2.5 abaixo
  - o nome do engajamento e a autorizacao (quem autorizou)
  - os ALVOS AUTORIZADOS (allowlist)
  - os ALVOS NAO AUTORIZADOS (denylist - tem precedencia sobre a allowlist)
  - a janela de execucao (opcional) e observacoes

O arquivo e a fonte de verdade do escopo: o CLI usa `authorized` como allowlist
e `out_of_scope` como denylist do Guard (ver pentagent.safety.scope.Scope).

Fase 14 / P2.5 - modo de teste EXPLICITO. Antes, "black/gray/white box" era
apenas uma inferencia implicita (a presenca de credenciais ou artefatos mudava o
que o operador esperava, sem nada declarado). Agora o escopo pode declarar
`box_mode`, que e:

  * normalizado (aceita `blackbox`, `black-box`, `caixa-preta`, etc.);
  * VALIDADO fail-closed: valor declarado e desconhecido levanta `ValueError`
    (nao ha "modo silencioso" - um escopo que declara algo que o agente nao
    entende nao pode ser aceito como se estivesse certo);
  * separado da heuristica legada (`infer_box_mode`), que continua existindo
    so como PISTA nao autoritativa, sempre marcada como `inferido` na auditoria.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Tuple

_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent

# chaves aceitas (pt/en) para tolerar arquivos escritos de formas diferentes
_K_AUTHORIZED = ("authorized", "authorized_targets", "in_scope", "targets",
                 "alvos", "alvos_autorizados", "autorizados")
_K_DENY = ("out_of_scope", "deny", "denylist", "excluded", "nao_autorizados",
           "alvos_nao_autorizados", "fora_do_escopo", "excluidos")
_K_TYPE = ("pentest_type", "type", "tipo")
_K_ENGAGEMENT = ("engagement", "name", "nome", "client", "cliente")
_K_AUTHZ = ("authorization", "authorized_by", "autorizacao", "autorizado_por")
_K_NOTES = ("notes", "observacoes", "obs", "notas")
_K_BOX = ("box_mode", "box", "modo_box", "modo_de_teste", "testing_mode",
          "test_mode", "tipo_de_caixa")
_K_WINDOW = ("window", "janela")
_K_WINDOW_START = ("start", "inicio", "de")
_K_WINDOW_END = ("end", "fim", "ate")

# --------------------------------------------------------------------------- #
# Fase 14 / P2.5: modo de teste (black/gray/white box) declarado explicitamente.
BOX_MODES = ("black", "gray", "white")
BOX_SOURCE_DECLARED = "declarado"
BOX_SOURCE_INFERRED = "inferido"
BOX_SOURCE_UNKNOWN = "nao_informado"

_BOX_ALIASES = {
    "black": "black", "blackbox": "black", "black-box": "black",
    "black_box": "black", "caixa-preta": "black", "caixa_preta": "black",
    "preta": "black", "externa": "black", "external": "black",
    "gray": "gray", "grey": "gray", "graybox": "gray", "greybox": "gray",
    "gray-box": "gray", "gray_box": "gray", "grey-box": "gray",
    "caixa-cinza": "gray", "caixa_cinza": "gray", "cinza": "gray",
    "white": "white", "whitebox": "white", "white-box": "white",
    "white_box": "white", "caixa-branca": "white", "caixa_branca": "white",
    "branca": "white", "interna": "white", "internal": "white",
}


def normalize_box_mode(value) -> str:
    """Normaliza e VALIDA o modo de teste declarado. Vazio = nao informado.

    Fail-closed: valor presente e desconhecido levanta `ValueError`. Um escopo
    que declara um modo que o agente nao entende nao pode ser aceito em
    silencio - seria pior que nao declarar nada.
    """
    if value is None:
        return ""
    text = " ".join(str(value).split()).lower()
    if not text:
        return ""
    # tolera espacos internos do arquivo do operador (ex.: "Gray Box")
    canon = _BOX_ALIASES.get(text) or _BOX_ALIASES.get(text.replace(" ", ""))
    if canon is None:
        raise ValueError(
            f"box_mode invalido: {value!r} (aceitos: {', '.join(BOX_MODES)} e "
            f"equivalentes blackbox/graybox/whitebox)")
    return canon


def infer_box_mode(credentials=0, artifacts=0) -> str:
    """Heuristica LEGADA (PISTA nao autoritativa) para o modo de teste.

    Existe apenas para dar um palpite quando o escopo NAO declara `box_mode`.
    Quem consome precisa marcar a origem como `inferido` e manter claro no
    relatorio que o modo nao foi declarado pelo operador.
    """
    if artifacts:
        return "white"
    if credentials:
        return "gray"
    return "black"


def resolve_box_mode(declared, credentials=0, artifacts=0) -> Tuple[str, str]:
    """Devolve (modo, fonte) com o declarado tendo PRECEDENCIA.

    Sem declaracao e sem nenhum sinal observado (nem credencial, nem artefato)
    o modo fica vazio com fonte `nao_informado`: afirmar "black box" a partir da
    mera ausencia de informacao seria exatamente a inferencia implicita que esta
    fase elimina.
    """
    mode = normalize_box_mode(declared)
    if mode:
        return mode, BOX_SOURCE_DECLARED
    if credentials or artifacts:
        return infer_box_mode(credentials, artifacts), BOX_SOURCE_INFERRED
    return "", BOX_SOURCE_UNKNOWN


def _as_list(value) -> List[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [s.strip() for s in value.split(",") if s.strip()]
    if isinstance(value, (list, tuple)):
        return [str(s).strip() for s in value if str(s).strip()]
    return [str(value)]


def _pick(data: dict, keys) -> Optional[object]:
    for k in keys:
        if k in data and data[k] not in (None, ""):
            return data[k]
    return None


@dataclass
class ScopeFile:
    """Escopo estruturado carregado de um arquivo."""

    pentest_type: str = ""
    engagement: str = ""
    authorization: str = ""
    authorized: List[str] = field(default_factory=list)
    out_of_scope: List[str] = field(default_factory=list)
    box_mode: str = ""               # black | gray | white (vazio = nao declarado)
    window_start: str = ""
    window_end: str = ""
    notes: str = ""
    source_path: str = ""

    def to_dict(self) -> dict:
        return {
            "pentest_type": self.pentest_type,
            "engagement": self.engagement,
            "authorization": self.authorization,
            "authorized": list(self.authorized),
            "out_of_scope": list(self.out_of_scope),
            "box_mode": self.box_mode,
            "window_start": self.window_start,
            "window_end": self.window_end,
            "notes": self.notes,
            "source_path": self.source_path,
        }

    def summary(self) -> str:
        return (f"engajamento={self.engagement or '(sem nome)'} | "
                f"tipo={self.pentest_type or '(nao informado)'} | "
                f"box={self.box_mode or '(nao declarado)'} | "
                f"autorizados={len(self.authorized)} | "
                f"nao autorizados={len(self.out_of_scope)}")


def load_scope_file(path) -> ScopeFile:
    """Le um arquivo de escopo YAML/JSON e devolve um ScopeFile validado."""
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"arquivo de escopo nao encontrado: {p}")
    raw = p.read_text(encoding="utf-8")
    suffix = p.suffix.lower()
    if suffix == ".json":
        data = json.loads(raw)
    elif suffix in (".yaml", ".yml"):
        try:
            import yaml  # type: ignore
        except ImportError as e:  # pragma: no cover - yaml e opcional
            raise ValueError(
                f"PyYAML nao instalado para ler {p}; use .json ou instale pyyaml"
            ) from e
        data = yaml.safe_load(raw)
    else:
        # tenta JSON e depois YAML
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            import yaml  # type: ignore
            data = yaml.safe_load(raw)

    if not isinstance(data, dict):
        raise ValueError(f"arquivo de escopo invalido (esperado objeto): {p}")

    window = _pick(data, _K_WINDOW)
    w_start = w_end = ""
    if isinstance(window, dict):
        w_start = str(_pick(window, _K_WINDOW_START) or "")
        w_end = str(_pick(window, _K_WINDOW_END) or "")

    return ScopeFile(
        pentest_type=str(_pick(data, _K_TYPE) or ""),
        engagement=str(_pick(data, _K_ENGAGEMENT) or ""),
        authorization=str(_pick(data, _K_AUTHZ) or ""),
        authorized=_as_list(_pick(data, _K_AUTHORIZED)),
        out_of_scope=_as_list(_pick(data, _K_DENY)),
        box_mode=normalize_box_mode(_pick(data, _K_BOX)),
        window_start=w_start,
        window_end=w_end,
        notes=str(_pick(data, _K_NOTES) or ""),
        source_path=str(p),
    )
