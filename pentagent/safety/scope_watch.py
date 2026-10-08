"""
pentagent.safety.scope_watch - Deteccao de mudanca de escopo EM TEMPO DE EXECUCAO.

O `scope.yaml`/`scope.json` e a fonte de verdade do escopo autorizado. Se o
operador humano editar esse arquivo enquanto um run esta em andamento, a
alteracao NAO pode ser absorvida silenciosamente: ela precisa virar um evento
de auditoria explicito com (a) timestamp, (b) diff antes/depois campo a campo e
(c) atribuicao de autoria.

Principio central preservado: a IA NUNCA e a autoridade final. Este modulo le
APENAS o arquivo escrito pelo operador; nenhuma saida de LLM e fonte de escopo.
A aplicacao da mudanca continua deterministica (`pentagent.safety.scope.Scope`),
com a denylist mantendo precedencia.

Decisoes de seguranca (fail-closed):

  * arquivo ausente ou ilegivel  -> o evento e registrado e o escopo ANTERIOR e
    mantido (uma falha de leitura jamais amplia o escopo);
  * arquivo invalido (YAML quebrado) -> idem, com `parse_error` no evento;
  * ampliacao (`direction` = widen/mixed) em run com HITL ativo -> exige portao
    humano antes de ser aplicada (ver orchestrator._poll_scope_changes).

Limitacao assumida e documentada: a atribuicao de autoria e FRACA - o melhor
que um processo local consegue afirmar e o usuario de SO que detem o processo
(`actor`/`actor_source`). Quem puder escrever no arquivo pode edita-lo; o valor
registrado serve para correlacao forense, nao como prova de identidade.
"""
from __future__ import annotations

import datetime
import getpass
import hashlib
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from pentagent.engagements.scope_file import ScopeFile, load_scope_file

# Campos de metadados: mudam o contexto do engajamento, nao o alvo autorizado.
# Fase 14 / P2.5: `box_mode` entra aqui de proposito - trocar o modo declarado
# (ex.: gray -> white) muda o CONTEXTO informado pelo operador, mas nao amplia
# nem reduz a allowlist/denylist executavel. A mudanca continua registrada campo
# a campo no evento, em vez de passada em silencio.
_META_FIELDS = ("pentest_type", "engagement", "authorization",
                "window_start", "window_end", "notes", "box_mode")

DIRECTIONS = ("widen", "narrow", "mixed", "metadata", "removed", "invalid")


def current_actor() -> Tuple[str, str]:
    """Melhor esforco para identificar o usuario de SO dono do processo.

    Retorna (usuario, fonte). A fonte e registrada para deixar explicito o
    quao fraca e a atribuicao.
    """
    try:
        user = getpass.getuser()
    except Exception:  # pragma: no cover - ambientes sem passwd/registry
        user = ""
    if user:
        return user, "getpass"
    for var in ("USER", "USERNAME", "LOGNAME"):
        val = (os.getenv(var) or "").strip()
        if val:
            return val, f"env:{var}"
    return "desconhecido", "indisponivel"


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _mtime_iso(path: Path) -> str:
    try:
        ts = path.stat().st_mtime
    except OSError:
        return ""
    return datetime.datetime.fromtimestamp(ts).isoformat(timespec="seconds")


def _diff_list(before: List[str], after: List[str]) -> Tuple[List[str], List[str]]:
    """Diferenca de duas listas preservando ordem (added, removed)."""
    b, a = set(before), set(after)
    added = [x for x in after if x not in b]
    removed = [x for x in before if x not in a]
    return added, removed


def _read_raw(path: Path) -> Optional[str]:
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        return None


def _try_parse(path: Path) -> Tuple[Optional[ScopeFile], str]:
    try:
        return load_scope_file(path), ""
    except FileNotFoundError:
        return None, "arquivo de escopo removido"
    except Exception as e:  # ValueError (YAML invalido), ImportError, etc.
        return None, f"{type(e).__name__}: {e}"


@dataclass
class ScopeChange:
    """Mudanca observada no arquivo de escopo durante um run ativo."""

    path: str
    sha_before: str = ""
    sha_after: str = ""
    mtime_before: str = ""
    mtime_after: str = ""
    before: Optional[dict] = None
    after: Optional[dict] = None
    added_authorized: List[str] = field(default_factory=list)
    removed_authorized: List[str] = field(default_factory=list)
    added_out_of_scope: List[str] = field(default_factory=list)
    removed_out_of_scope: List[str] = field(default_factory=list)
    metadata_changes: Dict[str, dict] = field(default_factory=dict)
    direction: str = "metadata"
    parse_error: str = ""
    deleted: bool = False
    actor: str = ""
    actor_source: str = ""
    detected_ts: str = ""

    def summary(self) -> str:
        """Descricao curta e legivel do diff (para log/console)."""
        if self.deleted:
            return f"arquivo de escopo removido: {self.path}"
        if self.parse_error:
            return f"arquivo de escopo ilegivel ({self.parse_error}): {self.path}"
        partes = []
        if self.added_authorized:
            partes.append("+autorizados=" + ",".join(self.added_authorized))
        if self.removed_authorized:
            partes.append("-autorizados=" + ",".join(self.removed_authorized))
        if self.added_out_of_scope:
            partes.append("+negados=" + ",".join(self.added_out_of_scope))
        if self.removed_out_of_scope:
            partes.append("-negados=" + ",".join(self.removed_out_of_scope))
        for k, v in sorted(self.metadata_changes.items()):
            partes.append(f"{k}: '{v.get('before', '')}' -> '{v.get('after', '')}'")
        if not partes:
            partes.append("conteudo alterado sem mudanca de campos mapeados")
        return f"{self.direction}: " + " | ".join(partes)

    def as_event(self) -> dict:
        """Payload do evento de auditoria (sem o timestamp - o AuditLog poe)."""
        return {
            "scope_file": self.path,
            "direction": self.direction,
            "actor": self.actor,
            "actor_source": self.actor_source,
            "sha256_before": self.sha_before,
            "sha256_after": self.sha_after,
            "mtime_before": self.mtime_before,
            "mtime_after": self.mtime_after,
            "added_authorized": list(self.added_authorized),
            "removed_authorized": list(self.removed_authorized),
            "added_out_of_scope": list(self.added_out_of_scope),
            "removed_out_of_scope": list(self.removed_out_of_scope),
            "metadata_changes": dict(self.metadata_changes),
            "parse_error": self.parse_error,
            "deleted": self.deleted,
            "diff": self.summary(),
            "before": self.before,
            "after": self.after,
        }


def classify(sf_before: Optional[ScopeFile], sf_after: Optional[ScopeFile],
             parse_error: str = "", deleted: bool = False) -> str:
    """Classifica deterministicamente a direcao da mudanca de escopo.

      * widen   - amplia o que pode ser testado (novo alvo autorizado ou
                  denylist reduzida);
      * narrow  - reduz o que pode ser testado;
      * mixed   - amplia e reduz na mesma edicao;
      * metadata- so metadados (tipo/engajamento/autorizacao/janela);
      * removed - arquivo removido;
      * invalid - arquivo ilegivel.
    """
    if deleted:
        return "removed"
    if parse_error or sf_after is None:
        return "invalid"
    if sf_before is None:
        return "metadata"
    expandiu = (
        set(sf_after.authorized) - set(sf_before.authorized)
        or set(sf_before.out_of_scope) - set(sf_after.out_of_scope)
    )
    reduziu = (
        set(sf_before.authorized) - set(sf_after.authorized)
        or set(sf_after.out_of_scope) - set(sf_before.out_of_scope)
    )
    if expandiu and reduziu:
        return "mixed"
    if expandiu:
        return "widen"
    if reduziu:
        return "narrow"
    return "metadata"


class ScopeWatcher:
    """Observa um arquivo de escopo e reporta mudancas entre polls.

    Uso:
        w = ScopeWatcher("scope.yaml")
        ...                       # run ativo
        change = w.poll()         # None enquanto nada mudou
        if change: ...            # aplicar/registrar
    """

    def __init__(self, path, actor: str = "", actor_source: str = ""):
        self.path = Path(path)
        if actor:
            self.actor, self.actor_source = actor, actor_source or "explicito"
        else:
            self.actor, self.actor_source = current_actor()
        self._raw: Optional[str] = None
        self._snapshot: Optional[ScopeFile] = None
        self._parse_error: str = ""
        self._missing: bool = False
        self._mtime: str = ""
        self.baseline()

    # ------------------------------------------------------------------ #
    def baseline(self) -> None:
        """Fixa o estado inicial (hash + snapshot + erro de parsing)."""
        raw = _read_raw(self.path)
        self._missing = raw is None
        self._raw = raw
        self._mtime = _mtime_iso(self.path)
        self._snapshot, self._parse_error = (
            (None, "arquivo de escopo removido") if raw is None
            else _try_parse(self.path)
        )

    @property
    def snapshot(self) -> Optional[ScopeFile]:
        return self._snapshot

    @property
    def sha256(self) -> str:
        return _sha256(self._raw) if self._raw is not None else ""

    @property
    def parse_error(self) -> str:
        """Erro de parsing observado no ultimo baseline (vazio se OK)."""
        return self._parse_error

    # ------------------------------------------------------------------ #
    def poll(self) -> Optional[ScopeChange]:
        """Retorna a mudanca observada desde o ultimo poll (None se igual)."""
        raw_new = _read_raw(self.path)
        if raw_new is None:
            if self._missing:
                return None
            change = ScopeChange(
                path=str(self.path),
                sha_before=self.sha256,
                sha_after="",
                mtime_before=self._mtime,
                before=self._snapshot.to_dict() if self._snapshot else None,
                after=None,
                removed_authorized=list(self._snapshot.authorized)
                if self._snapshot else [],
                removed_out_of_scope=list(self._snapshot.out_of_scope)
                if self._snapshot else [],
                direction="removed",
                deleted=True,
                actor=self.actor,
                actor_source=self.actor_source,
                detected_ts=datetime.datetime.now().isoformat(timespec="milliseconds"),
            )
            self._missing = True
            self._raw = None
            return change

        sha_new = _sha256(raw_new)
        if raw_new == self._raw:
            return None

        sf_new, err = _try_parse(self.path)
        before = self._snapshot
        change = ScopeChange(
            path=str(self.path),
            sha_before=self.sha256,
            sha_after=sha_new,
            mtime_before=self._mtime,
            mtime_after=_mtime_iso(self.path),
            before=before.to_dict() if before else None,
            after=sf_new.to_dict() if sf_new else None,
            parse_error=err,
            direction=classify(before, sf_new, parse_error=err),
            actor=self.actor,
            actor_source=self.actor_source,
            detected_ts=datetime.datetime.now().isoformat(timespec="milliseconds"),
        )
        if before is not None and sf_new is not None:
            change.added_authorized, change.removed_authorized = _diff_list(
                before.authorized, sf_new.authorized)
            change.added_out_of_scope, change.removed_out_of_scope = _diff_list(
                before.out_of_scope, sf_new.out_of_scope)
            for f in _META_FIELDS:
                b, a = getattr(before, f), getattr(sf_new, f)
                if b != a:
                    change.metadata_changes[f] = {"before": b, "after": a}

        # avanca o baseline (a proxima mudanca sera comparada com ESTA versao)
        self._raw = raw_new
        self._snapshot = sf_new
        self._parse_error = err
        self._missing = False
        self._mtime = change.mtime_after
        return change
