"""
pentagent.safety.evidence - Caminho de evidencia INDEPENDENTE do Verifier (P2.3).

Problema tratado: a confirmacao de achados usava apenas o contraste entre as
saidas do controle e do exploit, ambas produzidas pelo MESMO encanamento de
execucao/parse. Se houver um defeito sistematico (ex.: parser estruturado que
normaliza ou trunca a saida de certo modo, ou um bug que produz "saida
diferente" artificialmente), a reexecucao do mesmo codigo pode "confirmar" o
achado. Este modulo cria uma SEGUNDA FONTE DE EVIDENCIA, fora de qualquer
parsing estruturado:

  1. CAPTURA BRUTA (`capture_evidence`): o texto cru do controle e do exploit e
     gravado em `runs/<run_id>/evidence/<achado>/{control,exploit}.txt`, com
     SHA-256 no `manifest.json`. Bytes, nao campos parseados.

  2. DIFF ESTRUTURAL PROPRIO (`diff_raw`): comparacao linha a linha
     (difflib.SequenceMatcher sobre LINHAS), contagem de linhas
     adicionadas/removidas e diff unificado - sem reusar o parser do Synth nem
     `parse_output` das ferramentas.

  3. ANCORAGEM TEXTUAL (`support_in_raw`): a evidencia alegada pelo Synth (texto
     vindo do JSON dele) precisa aparecer LITERALMENTE na captura bruta do
     exploit. Confirma-se apenas o que esta ancorado no que foi realmente
     observado - um texto inventado pelo modelo, ou "vazado" de outro passo, nao
     sustenta promocao.

Regra de promocao (fail-closed): `confirmado` exige os DOIS sinais -
contraste bruto material E ancoragem textual. A ancoragem SO PODE BLOQUEAR,
nunca confirmar: alvo/LLM nao conseguem forcar promocao escrevendo texto na
saida (a evidencia alegada e tratada como dado nao confiavel - P1.4).

Limitacao assumida: a ancoragem e textual (tokens), nao semantica. Ela detecta
evidencia sem lastro no observado; nao julga se o contraste prova a
vulnerabilidade. O julgamento humano continua sendo a autoridade final.
"""
from __future__ import annotations

import datetime
import difflib
import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

from pentagent.safety import custody as _custody

# Ancoragem textual -------------------------------------------------------- #
# Tokens curtos/ruidosos (linhas de log, http, tamanhos) nao provam nada.
_MIN_TOKEN = 4
# Para evidencias longas exigimos cobertura minima da alegação.
_SUPPORT_RATIO = 0.5
_SUPPORT_MIN_MATCHES = 2
# Evidencia curta (poucos tokens) e julgada por presenca literal: basta 1 token.
_MAX_SUPPORT_SAMPLES = 8

_STOPWORDS = {
    "http", "https", "html", "true", "false", "null", "none", "json", "text",
    "content", "status", "code", "error", "server", "response", "request",
    "data", "with", "that", "this", "from", "para", "como", "com", "sem",
    "nao", "the", "and", "for", "was", "sao",
}

_TOKEN_RE = re.compile(r"[A-Za-z0-9_./:=?&%+-]{4,}")
_SLUG_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _slug(value: str, limit: int = 64) -> str:
    """Nome de arquivo seguro derivado do id do achado."""
    out = _SLUG_RE.sub("_", (value or "").strip())[:limit]
    return out or "achado"


# --------------------------------------------------------------------------- #
# 1) Captura bruta
@dataclass
class Capture:
    kind: str = ""
    path: str = ""
    sha256: str = ""
    chars: int = 0
    lines: int = 0
    command: str = ""
    status: str = ""
    ts: str = ""

    def to_dict(self) -> dict:
        return self.__dict__.copy()


def capture_evidence(run_dir, finding_id: str, kind: str, command: str,
                     output: str, status: str = "") -> Capture:
    """Grava o texto CRU do controle/exploit em disco e devolve o manifesto.

    Nada aqui passa por parser estruturado: o que o processo escreveu em stdout
    e o que fica registrado (redacao de segredos nao e aplicada porque este
    arquivo e a evidencia tecnica reproduzivel; o audit.jsonl segue redigido).
    """
    text = output or ""
    base = Path(run_dir) / "evidence" / _slug(finding_id)
    base.mkdir(parents=True, exist_ok=True)
    path = base / f"{_slug(kind, 24)}.txt"
    # Escrita em BYTES: a evidencia precisa ser o texto exato observado, sem a
    # traducao de fim de linha do Windows (\n -> \r\n), que quebraria a
    # conferencia do SHA-256 gravado no manifesto.
    path.write_bytes(text.encode("utf-8"))
    cap = Capture(
        kind=kind,
        path=str(path),
        sha256=hashlib.sha256(text.encode("utf-8")).hexdigest(),
        chars=len(text),
        lines=len(text.splitlines()),
        command=command,
        status=status,
        ts=datetime.datetime.now().isoformat(timespec="milliseconds"),
    )
    manifest_path = base / "manifest.json"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if not isinstance(manifest, dict):
            manifest = {}
    except (OSError, json.JSONDecodeError):
        manifest = {}
    manifest["finding_id"] = finding_id
    manifest[kind] = cap.to_dict()
    manifest_path.write_bytes(
        json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8"))

    # Fase 33 (task): registra o evento no livro-razao de custodia
    # append-only (hash-chain) - automatico, nenhum chamador de
    # `capture_evidence` precisa saber que isso existe. Best-effort: um
    # problema ao gravar o livro-razao nunca derruba a captura em si
    # (a evidencia principal ja foi gravada acima).
    try:
        _custody.record_custody_event(
            run_dir, finding_id, kind, cap.sha256, command=command,
            status=status, ts=cap.ts, evidence_path=cap.path)
    except OSError:
        pass
    return cap


# --------------------------------------------------------------------------- #
# 2) Diff bruto (independente do parser do Synth)
@dataclass
class RawDiff:
    different: bool = False
    identical: bool = False
    similarity: float = 1.0
    added_lines: int = 0
    removed_lines: int = 0
    unified: str = ""
    reason: str = ""

    def to_dict(self) -> dict:
        return self.__dict__.copy()


def diff_raw(control_text: str, exploit_text: str,
             max_unified_lines: int = 200) -> RawDiff:
    """Compara as duas capturas cruas linha a linha (sem parse estruturado)."""
    ctrl = control_text or ""
    exp = exploit_text or ""
    # Igualdade comparada com espacos de borda normalizados (mesma semantica do
    # verificador historico): variacao puramente de espaco nao e contraste.
    identical = ctrl.strip() == exp.strip()
    ratio = difflib.SequenceMatcher(None, ctrl.strip()[:4000],
                                    exp.strip()[:4000]).ratio()
    sm = difflib.SequenceMatcher(None, ctrl.splitlines(), exp.splitlines())
    added = removed = 0
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag in ("replace", "insert"):
            added += j2 - j1
        if tag in ("replace", "delete"):
            removed += i2 - i1
    unified = "\n".join(list(difflib.unified_diff(
        ctrl.splitlines(), exp.splitlines(),
        fromfile="controle", tofile="exploit", lineterm=""))[:max_unified_lines])
    if identical:
        return RawDiff(False, True, 1.0, 0, 0, "",
                       "controle e exploit produziram captura bruta identica")
    if ratio >= 0.98:
        return RawDiff(False, False, ratio, added, removed, unified,
                       f"capturas praticamente identicas (similaridade={ratio:.2f})")
    return RawDiff(True, False, ratio, added, removed, unified,
                   f"capturas cruas diferem (similaridade={ratio:.2f}, "
                   f"+{added}/-{removed} linha(s))")


# --------------------------------------------------------------------------- #
# 3) Ancoragem textual da evidencia alegada pelo Synth
@dataclass
class Support:
    supported: bool = False
    total: int = 0
    matched: int = 0
    ratio: float = 0.0
    samples: List[str] = field(default_factory=list)
    reason: str = ""

    def to_dict(self) -> dict:
        return self.__dict__.copy()


def _distinctive_tokens(text: str) -> List[str]:
    seen, out = set(), []
    for raw in _TOKEN_RE.findall(text or ""):
        tok = raw.lower().strip("._-")
        if len(tok) < _MIN_TOKEN or tok.isdigit() or tok in _STOPWORDS:
            continue
        if tok not in seen:
            seen.add(tok)
            out.append(tok)
    return out


def support_in_raw(claim: str, raw_text: str) -> Support:
    """Verifica se a evidencia alegada aparece LITERALMENTE na captura bruta.

    Fail-closed: sem tokens distintos na alegacao (texto vazio, generico ou
    apenas numeros) nada sustenta a promocao -> `supported=False`.
    """
    tokens = _distinctive_tokens(claim)
    if not tokens:
        return Support(False, 0, 0, 0.0, [],
                       "evidencia alegada sem conteudo verificavel "
                       "(vazia, generica ou apenas numeros)")
    low = (raw_text or "").lower()
    matched = [t for t in tokens if t in low]
    ratio = len(matched) / len(tokens)
    if len(tokens) <= _SUPPORT_MIN_MATCHES:
        supported = bool(matched)
    else:
        supported = (len(matched) >= _SUPPORT_MIN_MATCHES
                     and ratio >= _SUPPORT_RATIO)
    reason = (f"{len(matched)}/{len(tokens)} token(s) da evidencia alegada "
              f"encontrados na captura bruta (cobertura={ratio:.2f})")
    if not supported:
        reason = "evidencia do Synth NAO ancorada no observado: " + reason
    return Support(supported, len(tokens), len(matched), ratio,
                   matched[:_MAX_SUPPORT_SAMPLES], reason)


# --------------------------------------------------------------------------- #
# 4) Confirmacao combinada (a decisao do Verifier)
@dataclass
class Confirmation:
    confirmed: bool = False
    verdict: str = "nao_confirmado"       # confirmado | nao_confirmado
    reason: str = ""
    diff: Optional[RawDiff] = None
    support: Optional[Support] = None
    control: Optional[Capture] = None
    exploit: Optional[Capture] = None

    def to_dict(self) -> dict:
        return {
            "confirmed": self.confirmed,
            "verdict": self.verdict,
            "reason": self.reason,
            "diff": (self.diff or RawDiff()).to_dict(),
            "support": (self.support or Support()).to_dict(),
            "control": (self.control or Capture()).to_dict(),
            "exploit": (self.exploit or Capture()).to_dict(),
        }


def confirm_finding(run_dir, finding_id: str, claim_evidence: str,
                    control: dict, exploit: dict) -> Confirmation:
    """Confirma (ou nao) um achado com DOIS sinais independentes.

    `control`/`exploit` sao os resultados crus da execucao guardada
    (`{"status", "output", "ran"}`), como devolvidos por
    `Orchestrator._guarded_execute`. A decisao nao usa o parser do Synth nem os
    parsers de ferramenta.
    """
    ctrl_status = control.get("status")
    exp_status = exploit.get("status")
    ctrl_cap = capture_evidence(run_dir, finding_id, "control",
                                control.get("command", ""),
                                control.get("output") or "", ctrl_status or "")
    exp_cap = capture_evidence(run_dir, finding_id, "exploit",
                               exploit.get("command", ""),
                               exploit.get("output") or "", exp_status or "")
    conf = Confirmation(control=ctrl_cap, exploit=exp_cap)

    if exp_status != "ok":
        conf.reason = f"exploit nao executou com sucesso (status={exp_status})"
        return conf
    if ctrl_status != "ok":
        # controle falhou e exploit respondeu: contraste existe, mas fica
        # registrado que o controle nao respondeu (auditavel no manifesto).
        diff = RawDiff(True, False, 0.0, 0, 0, "",
                       "controle falhou/nao respondeu enquanto o exploit "
                       "respondeu com sucesso")
    else:
        diff = diff_raw(Path(ctrl_cap.path).read_text(encoding="utf-8"),
                        Path(exp_cap.path).read_text(encoding="utf-8"))
    conf.diff = diff
    support = support_in_raw(
        claim_evidence, Path(exp_cap.path).read_text(encoding="utf-8"))
    conf.support = support

    if not diff.different:
        conf.reason = "sem contraste bruto material: " + diff.reason
        return conf
    if not support.supported:
        conf.reason = ("contraste existe, mas " + support.reason +
                       " -> mantido como candidato")
        return conf
    conf.confirmed = True
    conf.verdict = "confirmado"
    conf.reason = ("CONFIRMADO por dois sinais independentes: "
                   f"{diff.reason}; {support.reason}; "
                   f"sha256 controle={ctrl_cap.sha256[:16]} "
                   f"exploit={exp_cap.sha256[:16]}")
    return conf


# --------------------------------------------------------------------------- #
# 5) Anexo reproduzivel por achado (P3.2)
#
# O objetivo da P3.2 e que CADA achado carregue a evidencia bruta de forma que um
# terceiro consiga REEXECUTAR e CONFERIR sem depender do texto do relatorio: o
# comando exato que foi rodado, o caminho do arquivo em disco e o SHA-256 do
# conteudo observado. Um indice (`INDEX.md`) agrega tudo para anexar ao laudo.

def _relpath(path: str, run_dir) -> str:
    """Caminho relativo ao diretorio do run (portavel no laudo); fallback: path."""
    try:
        # as_posix() garante separador '/' no laudo (portavel; no Windows,
        # relpath nativo usaria '\\' e vazaria o formato da maquina).
        return Path(path).resolve().relative_to(Path(run_dir).resolve()).as_posix()
    except (ValueError, OSError):
        return (path or "").replace("\\", "/")


def reproduce_command(run_dir, finding_id: str, kind: str = "exploit") -> str:
    """Comando shell que REEXECUTA o passo e confere o SHA-256 da captura.

    Le o manifesto gravado por `capture_evidence`. Fail-closed: se nao houver
    comando registrado, devolve uma string explicando que nao ha reproducao.
    """
    manifest = _read_manifest(run_dir, finding_id)
    entry = manifest.get(kind) or {}
    cmd = (entry.get("command") or "").strip()
    sha = entry.get("sha256") or ""
    if not cmd:
        return ""
    # A conferencia usa o sha256 cru (sem shell=True no nosso lado: e texto para
    # o operador rodar, nao algo que o agente executa).
    return (f"{cmd} | tee /tmp/{_slug(finding_id)}-{kind}.txt && "
            f"sha256sum /tmp/{_slug(finding_id)}-{kind}.txt  "
            f"# deve conter: {sha}")


def _read_manifest(run_dir, finding_id: str) -> dict:
    p = Path(run_dir) / "evidence" / _slug(finding_id) / "manifest.json"
    if not p.exists():
        return {}
    try:
        return dict(json.loads(p.read_text(encoding="utf-8")) or {})
    except (OSError, json.JSONDecodeError):
        return {}


def evidence_section(finding, run_dir) -> str:
    """Bloco Markdown de evidencia reproduzivel para UM achado.

    Devolve string vazia quando o achado nunca passou pelo caminho independente
    (nada a anexar) - nunca inventa caminho/SHA.
    """
    raw_path = str(getattr(finding, "evidence_raw_path", "") or "")
    if not raw_path:
        return ""
    fid = str(getattr(finding, "id", "") or "achado")
    lines = ["**Evidencia bruta reproduzivel (P2.3/P3.2):**", ""]
    rel = _relpath(raw_path, run_dir)
    sha = str(getattr(finding, "evidence_sha256", "") or "")
    lines.append(f"- Captura bruta (exploit): `{rel}`")
    if sha:
        lines.append(f"- SHA-256 do observado: `{sha}`")
    ctl = str(getattr(finding, "evidence_control_path", "") or "")
    if ctl:
        lines.append(f"- Captura bruta (controle): `{_relpath(ctl, run_dir)}`")
    support = str(getattr(finding, "evidence_support", "") or "")
    if support:
        lines.append(f"- Ancoragem textual: {support}")
    repro = reproduce_command(run_dir, fid, "exploit")
    if repro:
        lines.append("")
        lines.append("Reproducao (reexecuta o passo e confere o hash esperado):")
        lines.append("")
        lines.append("```bash")
        lines.append(repro)
        lines.append("```")
    lines.append("")
    return "\n".join(lines)


def write_index(run_dir, findings) -> Optional[str]:
    """Escreve `evidence/INDEX.md` agregando as capturas de TODOS os achados.

    Retorna o caminho do indice ou None quando nao ha nenhuma captura (nao cria
    arquivo vazio). Determinismo: ordena por id do achado.
    """
    rows = []
    for f in sorted(findings or [], key=lambda x: str(getattr(x, "id", ""))):
        raw_path = str(getattr(f, "evidence_raw_path", "") or "")
        if not raw_path:
            continue
        rows.append(f)
    if not rows:
        return None
    base = Path(run_dir) / "evidence"
    base.mkdir(parents=True, exist_ok=True)
    lines = ["# Indice de Evidencia Bruta (P3.2)", "",
             "Cada achado abaixo tem a captura crua (controle x exploit) gravada em "
             "disco, com SHA-256 no manifesto `evidence/<achado>/manifest.json`. "
             "Os comandos de reproducao reexecutam o passo e conferem o hash.", ""]
    lines.append("| Achado | Severidade | Captura (exploit) | SHA-256 | Reproduzivel |")
    lines.append("|--------|-----------|-------------------|---------|--------------|")
    for f in rows:
        fid = str(getattr(f, "id", ""))
        sha = str(getattr(f, "evidence_sha256", "") or "")
        rel = _relpath(str(getattr(f, "evidence_raw_path", "")), run_dir)
        repro = "sim" if reproduce_command(run_dir, fid, "exploit") else "nao"
        lines.append(f"| {fid} {getattr(f, 'title', '')} | "
                     f"{getattr(f, 'severity', '')} | `{rel}` | `{sha[:16]}` | "
                     f"{repro} |")
    lines.append("")
    for f in rows:
        sec = evidence_section(f, run_dir)
        if not sec:
            continue
        lines.append(f"## {getattr(f, 'id', '')} - {getattr(f, 'title', '')}")
        lines.append("")
        lines.append(sec)
    out = base / "INDEX.md"
    out.write_text("\n".join(lines), encoding="utf-8")
    return str(out)
