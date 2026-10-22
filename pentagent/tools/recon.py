"""
pentagent.tools.recon - Reconhecimento multi-fonte via bbot (Fase 19).

Ferramenta nativa "bbot_run":

    bbot_run <target> [--flags F1,F2,...] [--modules M1,M2,...]

Integra o bbot (https://github.com/blacklanternsecurity/bbot) - framework de
OSINT/recon com dezenas de modulos (DNS passivo, certificados, subdomain
enum, e integracoes com servicos de terceiros como Shodan, IntelX, Censys,
SecurityTrails etc.). Requer o binario `bbot` no PATH (ex.: `pipx install
bbot`); se nao encontrado, retorna erro claro em vez de travar o run.

SEGREDOS DE TERCEIRO (API keys de Shodan/IntelX/etc.): o PentAgent NUNCA le,
grava, constroi ou loga essas chaves. A configuracao e feita DIRETAMENTE no
bbot, seguindo a convencao dele (``~/.bbot/secrets.yml`` ou variaveis de
ambiente ``BBOT_MODULES_<NOME>_API_KEY``) - nosso wrapper so seleciona
MODULOS/FLAGS por nome; o bbot resolve suas proprias credenciais em tempo de
execucao, fora do nosso comando canonico e fora do audit log.

CAUTION por padrao (ver pentagent/safety/guard.py - padrao `bbot_run`): o
conjunto de modulos pode variar de 100% passivo (consultas a bases de
terceiros, sem tocar no alvo) a bastante ativo (requisicoes diretas,
brute-force de subdominio, port scan via modulos de scanner). Em vez de
tentar classificar risco por combinacao de modulos, o Guard trata TODA
invocacao como CAUTION - decisao conservadora e consistente com outras
ferramentas de escopo de risco variavel (ex.: nmap perfil "syn").

DESCOBERTA DE NOVOS ATIVOS (fora do escopo autorizado): o bbot frequen-
temente encontra subdominios/hosts que NAO estavam na allowlist original.
Esta ferramenta nunca expande o escopo por conta propria - ela so
REPORTA os achados em texto, claramente rotulados como "para revisao
humana". Qualquer tentativa SUBSEQUENTE de testar esses ativos novos passa
pelo MESMO Guard/Scope de sempre e e BLOQUEADA automaticamente enquanto o
operador nao os adicionar explicitamente a ``--scope`` - a IA nunca decide
o alvo, aqui como em qualquer outra ferramenta.

Limitacao conhecida: o output e lido do diretorio de saida do bbot
(``output.ndjson``, formato padrao dele) apos a execucao terminar - nao ha
streaming de eventos em tempo real nesta integracao inicial.
"""
from __future__ import annotations

import json
import re
import shlex
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List


def _parse_flags(toks: List[str]) -> Dict[str, str]:
    opts: Dict[str, str] = {}
    i = 0
    while i < len(toks):
        t = toks[i]
        if t.startswith("--"):
            key = t[2:].replace("-", "_").lower()
            if i + 1 < len(toks):
                opts[key] = toks[i + 1]
                i += 2
                continue
        i += 1
    return opts


def _first(opts: Dict[str, str], *names: str) -> str:
    for n in names:
        if opts.get(n):
            return opts[n]
    return ""


def _split_csv(value: str) -> List[str]:
    return [v.strip() for v in (value or "").split(",") if v.strip()]


def _read_bbot_events(out_dir: Path) -> List[Dict[str, Any]]:
    """Le todo output.ndjson sob out_dir (formato padrao de evento do bbot).

    Tolerante a linhas malformadas/arquivo ausente - um erro de parse nao
    derruba o run, so e ignorado (evento perdido, nao crash).
    """
    events: List[Dict[str, Any]] = []
    try:
        candidates = list(out_dir.rglob("output.ndjson"))
    except OSError:
        candidates = []
    for f in candidates:
        try:
            with open(f, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        ev = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(ev, dict):
                        events.append(ev)
        except OSError:
            continue
    return events


def _event_value(ev: Dict[str, Any]) -> str:
    data = ev.get("data")
    if isinstance(data, dict):
        for key in ("host", "url", "hostname", "ip", "email_address"):
            if data.get(key):
                return str(data[key])
        return json.dumps(data, ensure_ascii=False, sort_keys=True)
    if data is not None:
        return str(data)
    return ""


def _format_bbot_report(target: str, events: List[Dict[str, Any]],
                        exit_code: int, extra_note: str = "") -> str:
    by_type: Dict[str, List[str]] = {}
    for ev in events:
        etype = str(ev.get("type") or "DESCONHECIDO")
        val = _event_value(ev)
        if not val:
            continue
        bucket = by_type.setdefault(etype, [])
        if val not in bucket:
            bucket.append(val)

    lines = [f"bbot_run: target={target} eventos_brutos={len(events)}"]
    if exit_code != 0:
        lines.append(f"  aviso: bbot saiu com codigo {exit_code}")
    if extra_note:
        lines.append(f"  aviso: {extra_note}")
    if not events:
        lines.append("  nenhum evento capturado (verifique instalacao/"
                     "configuracao do bbot e se output.ndjson foi gerado)")
    for etype in sorted(by_type):
        vals = by_type[etype]
        shown = vals[:50]
        suffix = " ... (truncado)" if len(vals) > 50 else ""
        lines.append(f"  [{etype}] {len(vals)} achado(s): "
                     f"{', '.join(shown)}{suffix}")
    lines.append(
        "  nota: ativos descobertos aqui NAO entram automaticamente no "
        "escopo - sao SUGESTAO para revisao humana. Qualquer comando "
        "subsequente contra eles e bloqueado pelo Guard enquanto nao forem "
        "adicionados manualmente a allowlist (--scope).")
    return "\n".join(lines)


def bbot_run_cli(args: str, timeout: float = 300.0) -> str:
    """Executa bbot contra <target> e retorna um relatorio textual citavel."""
    toks = shlex.split((args or "").strip())
    if not toks:
        return "[erro] uso: bbot_run <target> [--flags F1,F2] [--modules M1,M2]"
    target = toks[0].strip().strip('"').strip("'")
    if not target:
        return "[erro] target vazio"
    opts = _parse_flags(toks[1:])
    flags = _split_csv(_first(opts, "flags"))
    modules = _split_csv(_first(opts, "modules"))

    bbot_path = shutil.which("bbot")
    if not bbot_path:
        return ("[erro] binario 'bbot' nao encontrado no PATH - instale com "
                "'pipx install bbot' (https://github.com/blacklanternsecurity/"
                "bbot). Configure API keys de modulos (ex.: shodan, intelx) "
                "na config do PROPRIO bbot (~/.bbot/secrets.yml ou "
                "BBOT_MODULES_<NOME>_API_KEY) - o PentAgent nunca le/grava/"
                "loga essas chaves.")

    with tempfile.TemporaryDirectory(prefix="pentagent_bbot_") as tmp_out:
        argv = [bbot_path, "-t", target, "-o", tmp_out, "-y", "-s"]
        if flags:
            argv += ["-f", *flags]
        if modules:
            argv += ["-m", *modules]
        try:
            proc = subprocess.run(argv, capture_output=True, text=True,
                                  timeout=timeout)
        except subprocess.TimeoutExpired:
            return f"[erro] bbot_run: timeout apos {timeout}s"
        except OSError as e:
            return f"[erro nativo] bbot_run: {type(e).__name__}: {e}"

        events = _read_bbot_events(Path(tmp_out))
        extra_note = ""
        if proc.returncode != 0 and proc.stderr:
            extra_note = proc.stderr.strip().splitlines()[-1][:300]
        return _format_bbot_report(target, events, proc.returncode, extra_note)


def parse_bbot_run(text: str) -> Dict[str, object]:
    """Parser estruturado de bbot_run para memoria/grafo."""
    out: Dict[str, object] = {"target": "", "raw_event_count": 0,
                               "by_type": {}, "exit_code_warning": False}
    m = re.search(r"bbot_run:\s*target=(\S+)\s+eventos_brutos=(\d+)", text or "")
    if m:
        out["target"] = m.group(1)
        out["raw_event_count"] = int(m.group(2))
    if re.search(r"^\s*aviso: bbot saiu com codigo", text or "", re.M):
        out["exit_code_warning"] = True
    by_type: Dict[str, List[str]] = {}
    for m in re.finditer(r"^\s*\[(\S+)\]\s+\d+\s+achado\(s\):\s*(.+)$",
                         text or "", re.M):
        etype = m.group(1)
        vals_str = re.sub(r"\s*\.\.\.\s*\(truncado\)\s*$", "", m.group(2))
        by_type[etype] = [v.strip() for v in vals_str.split(",") if v.strip()]
    out["by_type"] = by_type
    return out
