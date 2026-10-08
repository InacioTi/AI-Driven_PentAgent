"""
pentagent.knowledge.rag - RAG de exploracao OFFLINE (Fase 5).

Indice de recuperacao lexical (BM25, puro Python - sem GPU, sem internet, sem
dependencias externas) sobre um corpus local de writeups/PoCs/CVE. Serve duas
finalidades:

  - alimentar o executor com conhecimento relevante (tool ``search_exploit``);
  - sustentar o mapeamento MITRE (cada documento aponta sua tecnica ATT&CK).

Fontes de corpus (todas opcionais e offline por padrao):
  1. corpus embutido: ``pentagent/knowledge/data/exploits.jsonl``;
  2. ``PENTAGENT_RAG_PATH``: arquivo(s)/diretorio(s) .jsonl ou .txt extras,
     separados por ``:`` (POSIX) ou ``;`` (Windows).

Formato de cada documento (JSONL, um objeto por linha):
  {"id","title","text","source","cve","tags":[...],
   "technique":{"id","name","tactic"}}

A recuperacao e deterministica e citavel: todo resultado carrega ``source``.
"""
from __future__ import annotations

import json
import math
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

_DATA_DIR = Path(__file__).resolve().parent / "data"
_DEFAULT_CORPUS = _DATA_DIR / "exploits.jsonl"

_TOKEN_RE = re.compile(r"[a-z0-9_]{2,}")
# palavras muito comuns em descricoes de seguranca (nao ajudam o ranqueamento)
_STOPWORDS = {
    "the", "and", "for", "with", "that", "this", "from", "are", "was", "not",
    "uma", "para", "com", "que", "dos", "das", "por", "no", "na", "de", "do",
    "da", "em", "os", "as", "ao", "se", "the", "or", "of", "to", "is", "it",
}


def tokenize(text: str) -> List[str]:
    return [t for t in _TOKEN_RE.findall((text or "").lower())
            if t not in _STOPWORDS]


@dataclass
class _Doc:
    id: str
    title: str
    text: str
    source: str = ""
    cve: str = ""
    tags: List[str] = field(default_factory=list)
    technique: dict = field(default_factory=dict)


class BM25Index:
    """Indice BM25 minimo e offline: construcao em memoria, busca deterministica."""

    def __init__(self, docs: List[_Doc], k1: float = 1.5, b: float = 0.75):
        self.docs = docs
        self.k1 = k1
        self.b = b
        self.doc_tokens: List[List[str]] = []
        self.doc_len: List[int] = []
        self.df: Dict[str, int] = {}
        self.idf: Dict[str, float] = {}
        self.avgdl: float = 0.0
        self._build()

    def _build(self) -> None:
        for d in self.docs:
            blob = f"{d.title} {d.text} {' '.join(d.tags)}"
            toks = tokenize(blob)
            self.doc_tokens.append(toks)
            self.doc_len.append(len(toks))
            for term in set(toks):
                self.df[term] = self.df.get(term, 0) + 1
        n = len(self.docs) or 1
        self.avgdl = (sum(self.doc_len) / n) if self.doc_len else 0.0
        for term, df in self.df.items():
            self.idf[term] = math.log(1 + (n - df + 0.5) / (df + 0.5))

    def score(self, query: str, doc_idx: int) -> float:
        toks = self.doc_tokens[doc_idx]
        if not toks:
            return 0.0
        dl = self.doc_len[doc_idx]
        tf: Dict[str, int] = {}
        for t in toks:
            tf[t] = tf.get(t, 0) + 1
        s = 0.0
        for q in set(tokenize(query)):
            if q not in tf:
                continue
            idf = self.idf.get(q, 0.0)
            num = tf[q] * (self.k1 + 1)
            den = tf[q] + self.k1 * (1 - self.b + self.b * dl / (self.avgdl or 1))
            s += idf * num / den
        return s

    def search(self, query: str, k: int = 5) -> List[dict]:
        scored = [(self.score(query, i), i) for i in range(len(self.docs))]
        scored = [(s, i) for s, i in scored if s > 0]
        scored.sort(key=lambda x: (-x[0], self.docs[x[1]].id))
        out = []
        for s, i in scored[:max(0, k)]:
            d = self.docs[i]
            out.append({
                "id": d.id, "title": d.title, "source": d.source, "cve": d.cve,
                "tags": d.tags, "technique": d.technique, "score": round(s, 3),
                "snippet": _snippet(d.text),
            })
        return out


def _snippet(text: str, limit: int = 240) -> str:
    text = " ".join((text or "").split())
    return text if len(text) <= limit else text[:limit] + "..."


# --------------------------------------------------------------------------- #
# Carregamento de corpus (offline)
def _load_jsonl(path: Path) -> List[_Doc]:
    docs: List[_Doc] = []
    if not path.exists():
        return docs
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if not isinstance(obj, dict):
            continue
        docs.append(_Doc(
            id=str(obj.get("id") or obj.get("title") or "doc"),
            title=str(obj.get("title", "")),
            text=str(obj.get("text", "")),
            source=str(obj.get("source", "")),
            cve=str(obj.get("cve", "")),
            tags=list(obj.get("tags", []) or []),
            technique=dict(obj.get("technique", {}) or {}),
        ))
    return docs


def _extra_paths() -> List[Path]:
    raw = os.environ.get("PENTAGENT_RAG_PATH", "")
    parts = [p for p in re.split(r"[;:]", raw) if p.strip()]
    return [Path(p) for p in parts]


def load_docs(paths: Optional[List[Path]] = None) -> List[_Doc]:
    """Carrega o corpus embutido + arquivos extras, deduplicando por id."""
    all_paths: List[Path] = [_DEFAULT_CORPUS]
    for p in (paths or _extra_paths()):
        if p.is_dir():
            all_paths.extend(sorted(p.glob("*.jsonl")))
        else:
            all_paths.append(p)
    seen: Dict[str, _Doc] = {}
    for p in all_paths:
        try:
            for d in _load_jsonl(Path(p)):
                seen.setdefault(d.id, d)
        except OSError:
            continue
    return list(seen.values())


_INDEX: Optional[BM25Index] = None


def get_index(force: bool = False) -> BM25Index:
    global _INDEX
    if _INDEX is None or force:
        _INDEX = BM25Index(load_docs())
    return _INDEX


# --------------------------------------------------------------------------- #
# API de retrieval
def search(query: str, k: int = 5) -> List[dict]:
    """Busca k documentos relevantes para ``query`` (BM25). Cada item cita fonte."""
    return get_index().search(query, k=k)


def cite(results: List[dict]) -> str:
    """Formata os resultados como texto compacto, sempre com a fonte citada."""
    if not results:
        return "(nenhum resultado no indice local de exploracao)"
    lines = []
    for r in results:
        tech = r.get("technique") or {}
        tech_s = f"{tech.get('id')} {tech.get('name')}" if tech.get("id") else "-"
        cve = f" | CVE {r['cve']}" if r.get("cve") else ""
        lines.append(
            f"- [{r['id']}] {r['title']} (score={r['score']}){cve}\n"
            f"    MITRE: {tech_s}\n"
            f"    fonte: {r.get('source') or 'local'}\n"
            f"    {r.get('snippet', '')}"
        )
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Ferramenta nativa (dispatch): 'search_exploit "<query>" [--k N]'
def search_exploit_cli(args: str) -> str:
    """Interpreta os args do comando nativo e retorna texto citavel."""
    raw = (args or "").strip()
    k = 5
    m = re.search(r"--k\s+(\d+)", raw)
    if m:
        k = max(1, min(20, int(m.group(1))))
        raw = raw[:m.start()] + raw[m.end():]
    query = raw.strip().strip('"').strip("'").strip()
    if not query:
        return "[erro] uso: search_exploit \"<consulta>\" [--k N]"
    results = search(query, k=k)
    k_items = ", ".join(f"{r['id']}({r['technique'].get('id', '-')})"
                        for r in results) or "0"
    return (f"search_exploit: consulta='{query}' -> {len(results)} resultado(s)\n"
            f"ids: {k_items}\n{cite(results)}")


def parse_results(text: str) -> dict:
    """Extrai os ids/fontes citados (parser estruturado para a memoria)."""
    ids = re.findall(r"^- \[([A-Z0-9_\-]+)\]", text or "", re.M)
    return {"results": ids, "count": len(ids)}
