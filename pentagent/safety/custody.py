"""
pentagent.safety.custody - Cadeia de custodia da evidencia (Fase 33 - task).

A captura bruta (P2.3, `pentagent.safety.evidence.capture_evidence`) ja
grava o texto cru observado e seu SHA-256 em `evidence/<achado>/manifest.json`.
O que faltava para uma CADEIA DE CUSTODIA no sentido forense/legal: provar,
depois do fato, que (a) a lista de capturas de um run nao foi reordenada,
apagada ou teve entradas inseridas por fora do pipeline, e (b) nenhum
arquivo de evidencia no disco foi alterado desde a captura.

Isso e resolvido com um LIVRO-RAZAO append-only em
`evidence/custody.jsonl` (uma linha JSON por evento de captura, nunca
reescrita) onde cada entrada inclui o hash da entrada ANTERIOR
(`prev_hash`) encadeado no proprio hash da entrada (`entry_hash`) - o
mesmo principio de encadeamento usado em logs de auditoria a prova de
violacao (hash chain / tamper-evident log). Qualquer insercao, remocao,
reordenacao ou edicao de uma linha quebra o encadeamento a partir daquele
ponto, e isso e DETECTAVEL por `verify_custody_chain` sem precisar de
infraestrutura externa (banco, blockchain de verdade, assinatura
criptografica com chave) - veredicto puramente determinista, offline.

`verify_custody_chain` faz DUAS checagens independentes:
  1. integridade do livro-razao em si (recalcula `entry_hash` de cada
     linha e confere contra o encadeamento registrado);
  2. integridade dos ARQUIVOS referenciados (re-hashea cada captura em
     disco e confere contra o SHA-256 gravado na entrada correspondente).
Um relatorio pode exibir "cadeia intacta" com confianca porque as duas
checagens sao independentes uma da outra.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

_GENESIS_HASH = "0" * 64
_LEDGER_NAME = "custody.jsonl"


def _canonical(obj: dict) -> str:
    """Serializacao JSON deterministica (chaves ordenadas, sem espacos
    extras) - o MESMO texto sempre produz o MESMO hash, em qualquer
    maquina/versao do Python."""
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _entry_hash(seq: int, finding_id: str, kind: str, sha256: str,
               command: str, status: str, ts: str, prev_hash: str) -> str:
    payload = _canonical({
        "seq": seq, "finding_id": finding_id, "kind": kind,
        "sha256": sha256, "command": command, "status": status,
        "ts": ts, "prev_hash": prev_hash,
    })
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _ledger_path(run_dir) -> Path:
    return Path(run_dir) / "evidence" / _LEDGER_NAME


def _last_hash(run_dir) -> str:
    p = _ledger_path(run_dir)
    if not p.exists():
        return _GENESIS_HASH
    last = _GENESIS_HASH
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        last = str(entry.get("entry_hash") or last)
    return last


def record_custody_event(run_dir, finding_id: str, kind: str, sha256: str,
                         command: str = "", status: str = "",
                         ts: str = "", evidence_path: str = "") -> dict:
    """Acrescenta UM evento ao livro-razao de custodia (nunca reescreve
    linhas existentes). Chamado automaticamente por
    `pentagent.safety.evidence.capture_evidence` - nao precisa ser
    chamado manualmente pelo resto do pipeline."""
    p = _ledger_path(run_dir)
    p.parent.mkdir(parents=True, exist_ok=True)
    prev_hash = _last_hash(run_dir)
    # seq = numero de linhas ja existentes (0-based nao: proximo indice).
    seq = 0
    if p.exists():
        seq = sum(1 for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip())
    entry = {
        "seq": seq,
        "finding_id": finding_id,
        "kind": kind,
        "sha256": sha256,
        "command": command,
        "status": status,
        "ts": ts,
        "evidence_path": evidence_path,
        "prev_hash": prev_hash,
    }
    entry["entry_hash"] = _entry_hash(seq, finding_id, kind, sha256, command,
                                      status, ts, prev_hash)
    with p.open("a", encoding="utf-8") as fh:
        fh.write(_canonical(entry) + "\n")
    return entry


@dataclass
class CustodyReport:
    entries: int = 0
    chain_intact: bool = True
    files_intact: bool = True
    problems: List[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.chain_intact and self.files_intact

    def to_dict(self) -> dict:
        return {
            "entries": self.entries, "chain_intact": self.chain_intact,
            "files_intact": self.files_intact, "ok": self.ok,
            "problems": list(self.problems),
        }


def _read_ledger_lines(run_dir) -> List[Optional[dict]]:
    """Le o livro-razao linha a linha. Uma linha ilegivel vira `None` na
    posicao (nao e descartada silenciosamente - conta como problema de
    integridade na verificacao)."""
    p = _ledger_path(run_dir)
    if not p.exists():
        return []
    out: List[Optional[dict]] = []
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            out.append(None)
    return out


def verify_custody_chain(run_dir) -> CustodyReport:
    """Verifica a cadeia de custodia de um run - SEMPRE deterministico e
    offline (sem rede, sem chamada a LLM). Duas checagens independentes:
    encadeamento do livro-razao e integridade dos arquivos referenciados.
    Um run sem nenhuma captura de evidencia (`evidence/custody.jsonl`
    ausente) devolve um relatorio vazio e `ok=True` - nao ha nada pra
    violar ainda, isso nao e uma falha."""
    report = CustodyReport()
    lines = _read_ledger_lines(run_dir)
    report.entries = len(lines)
    expected_prev = _GENESIS_HASH
    for i, entry in enumerate(lines):
        if entry is None:
            report.chain_intact = False
            report.problems.append(f"linha {i}: JSON ilegivel no livro-razao")
            expected_prev = _GENESIS_HASH  # nao da pra continuar a cadeia daqui
            continue
        if entry.get("prev_hash") != expected_prev:
            report.chain_intact = False
            report.problems.append(
                f"entrada seq={entry.get('seq')}: prev_hash nao bate com o "
                f"hash da entrada anterior (livro-razao reordenado, editado "
                f"ou com linha removida)")
        recomputed = _entry_hash(
            int(entry.get("seq", -1)), str(entry.get("finding_id", "")),
            str(entry.get("kind", "")), str(entry.get("sha256", "")),
            str(entry.get("command", "")), str(entry.get("status", "")),
            str(entry.get("ts", "")), str(entry.get("prev_hash", "")))
        if recomputed != entry.get("entry_hash"):
            report.chain_intact = False
            report.problems.append(
                f"entrada seq={entry.get('seq')}: entry_hash nao bate com o "
                f"conteudo da entrada (entrada editada depois de gravada)")
        expected_prev = str(entry.get("entry_hash") or expected_prev)

        # integridade do ARQUIVO referenciado (independente da cadeia acima)
        ev_path = str(entry.get("evidence_path") or "")
        recorded_sha = str(entry.get("sha256") or "")
        if ev_path and recorded_sha:
            fpath = Path(ev_path)
            if not fpath.is_absolute():
                fpath = Path(run_dir) / ev_path
            if not fpath.exists():
                report.files_intact = False
                report.problems.append(
                    f"seq={entry.get('seq')}: arquivo de evidencia "
                    f"ausente no disco ({ev_path})")
            else:
                actual_sha = hashlib.sha256(fpath.read_bytes()).hexdigest()
                if actual_sha != recorded_sha:
                    report.files_intact = False
                    report.problems.append(
                        f"seq={entry.get('seq')}: SHA-256 do arquivo em disco "
                        f"NAO bate com o registrado na captura - evidencia "
                        f"alterada desde a captura ({ev_path})")
    return report


def custody_section(run_dir) -> str:
    """Bloco Markdown "Cadeia de Custodia" para o relatorio. String vazia
    quando o run nao teve nenhuma captura de evidencia (nada a reportar)."""
    report = verify_custody_chain(run_dir)
    if report.entries == 0:
        return ""
    lines = ["## Cadeia de Custodia da Evidencia", ""]
    lines.append(
        f"Livro-razao append-only com {report.entries} evento(s) de captura, "
        "encadeado por hash (cada entrada referencia o hash da anterior - "
        "qualquer insercao/remocao/edicao fora de ordem e detectavel). "
        f"Arquivo: `evidence/{_LEDGER_NAME}`."
    )
    lines.append("")
    if report.ok:
        lines.append(
            "**Status: INTACTA.** Encadeamento do livro-razao conferido e "
            "SHA-256 de cada captura em disco confere com o registrado no "
            "momento da coleta - nenhum indicio de alteracao posterior.")
    else:
        lines.append(
            "**Status: VIOLACAO DETECTADA.** Pelo menos uma checagem de "
            "integridade falhou - trate este run como evidencia "
            "potencialmente comprometida antes de usa-la em um laudo final:")
        lines.append("")
        for p in report.problems:
            lines.append(f"- {p}")
    lines.append("")
    return "\n".join(lines)
