"""
pentagent.engagements.scope_file - Escopo estruturado do engajamento.

Um arquivo de escopo (YAML ou JSON) declara, de forma explicita e auditavel:

  - o tipo de pentest (pentest_type)
  - o nome do engajamento e a autorizacao (quem autorizou)
  - os ALVOS AUTORIZADOS (allowlist)
  - os ALVOS NAO AUTORIZADOS (denylist - tem precedencia sobre a allowlist)
  - a janela de execucao (opcional) e observacoes

O arquivo e a fonte de verdade do escopo: o CLI usa `authorized` como allowlist
e `out_of_scope` como denylist do Guard (ver pentagent.safety.scope.Scope).
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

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
_K_WINDOW = ("window", "janela")
_K_WINDOW_START = ("start", "inicio", "de")
_K_WINDOW_END = ("end", "fim", "ate")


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
            "window_start": self.window_start,
            "window_end": self.window_end,
            "notes": self.notes,
            "source_path": self.source_path,
        }

    def summary(self) -> str:
        return (f"engajamento={self.engagement or '(sem nome)'} | "
                f"tipo={self.pentest_type or '(nao informado)'} | "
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
        window_start=w_start,
        window_end=w_end,
        notes=str(_pick(data, _K_NOTES) or ""),
        source_path=str(p),
    )
