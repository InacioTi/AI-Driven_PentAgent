"""
pentagent.engagements.store - Banco de dados persistente por engajamento (SQLite).

Inspirado no "Findings DB" do projeto pentest-ai-agents (0xSteph): mantem a
continuidade entre sessoes/runs persistindo achados, hosts, servicos e
credenciais de um engajamento em um unico banco SQLite local.

Principios deterministas (alinhados ao restante do projeto):

  - SQL SEMPRE parametrizado (nunca interpolacao de string);
  - credenciais NUNCA em texto claro: guardamos apenas o hash SHA-256;
  - deduplicacao por chave natural (alvo+titulo+categoria+parametro) com
    contador de ocorrencias;
  - exportacao JSON e relatorio de ``handoff.md`` para continuidade de sessao.

O banco fica em ``<projeto>/engagements/engagements.db`` por padrao (pode ser
sobrescrito por parametro ou por ``PENTAGENT_ENGAGEMENTS_DB``). O store nunca
levanta excecao durante o sync: falhas viram no-op para nao quebrar o run
(memoria e best-effort, como o grafo do alvo).
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import sqlite3
from pathlib import Path
from typing import Dict, List, Optional

from pentagent.knowledge import mitre

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_DB_PATH = PROJECT_ROOT / "engagements" / "engagements.db"
DEFAULT_ENGAGEMENT = "default"

SCHEMA = """
CREATE TABLE IF NOT EXISTS engagements (
    name        TEXT PRIMARY KEY,
    pentest_type TEXT,
    standard    TEXT,
    scope       TEXT,          -- JSON (allowlist)
    scope_deny  TEXT,          -- JSON (denylist)
    created     TEXT,
    updated     TEXT,
    notes       TEXT
);

CREATE TABLE IF NOT EXISTS hosts (
    engagement  TEXT NOT NULL,
    host        TEXT NOT NULL,
    ports       TEXT,          -- JSON (lista de portas/servicos)
    sources     TEXT,          -- JSON (ferramentas que observaram o host)
    first_seen  TEXT,
    last_seen   TEXT,
    PRIMARY KEY (engagement, host)
);

CREATE TABLE IF NOT EXISTS services (
    engagement  TEXT NOT NULL,
    host        TEXT NOT NULL,
    port        INTEGER NOT NULL,
    proto       TEXT NOT NULL DEFAULT '',
    state       TEXT,
    service     TEXT,
    version     TEXT,
    first_seen  TEXT,
    last_seen   TEXT,
    PRIMARY KEY (engagement, host, port, proto)
);

CREATE TABLE IF NOT EXISTS findings (
    engagement   TEXT NOT NULL,
    key          TEXT NOT NULL,   -- chave natural de deduplicacao
    fid          TEXT,            -- ultimo id logico (F-01..)
    title        TEXT,
    severity     TEXT,
    target       TEXT,
    phase        TEXT,
    category     TEXT,
    parameter    TEXT,
    technique_id TEXT,
    technique    TEXT,
    tactic       TEXT,
    status       TEXT,
    description  TEXT,
    evidence     TEXT,
    remediation  TEXT,
    occurrences  INTEGER NOT NULL DEFAULT 1,
    first_seen   TEXT,
    last_seen    TEXT,
    PRIMARY KEY (engagement, key)
);

CREATE TABLE IF NOT EXISTS credentials (
    engagement  TEXT NOT NULL,
    username    TEXT NOT NULL,
    secret_hash TEXT,            -- SHA-256 (NUNCA texto claro)
    target      TEXT NOT NULL,
    source      TEXT,
    first_seen  TEXT,
    last_seen   TEXT,
    PRIMARY KEY (engagement, username, target)
);

CREATE TABLE IF NOT EXISTS runs (
    run_id      TEXT PRIMARY KEY,
    engagement  TEXT,
    created     TEXT,
    finished    TEXT,
    pentest_type TEXT,
    standard    TEXT,
    mode        TEXT,
    max_steps   INTEGER,
    steps_done  INTEGER,
    findings    INTEGER,
    stop_reason TEXT,
    run_dir     TEXT
);
"""


def _now() -> str:
    return datetime.datetime.now().isoformat(timespec="seconds")


def _norm(text: str) -> str:
    return re.sub(r"\W+", "", (text or "").lower())


def sha256_secret(secret: str) -> str:
    """Hash SHA-256 de um segredo (senha/token). Nunca guardamos o texto claro."""
    return hashlib.sha256((secret or "").encode("utf-8")).hexdigest()


def finding_key(target: str, title: str, category: str = "",
                parameter: str = "") -> str:
    """Chave natural de deduplicacao de um achado.

    Usa (categoria|titulo normalizado, alvo, parametro) para casar com a
    deduplicacao de ``RunState.merge_findings`` (Fase 4).
    """
    base = _norm(category) or _norm(title)
    return "|".join([base, _norm(target), _norm(parameter)])


class EngagementStore:
    """Persistencia SQLite por engajamento (hosts, servicos, achados, creds)."""

    def __init__(self, db_path: Optional[Path] = None):
        env = os.environ.get("PENTAGENT_ENGAGEMENTS_DB")
        self.db_path = Path(db_path or env or DEFAULT_DB_PATH)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path))
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(SCHEMA)
        self._conn.commit()

    # ------------------------------------------------------------------ #
    def close(self) -> None:
        try:
            self._conn.close()
        except sqlite3.Error:
            pass

    def __enter__(self) -> "EngagementStore":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # ------------------------------------------------------------------ #
    # Engajamentos
    def upsert_engagement(self, name: str, pentest_type: str = "",
                          standard: str = "", scope: Optional[List[str]] = None,
                          scope_deny: Optional[List[str]] = None,
                          notes: str = "") -> None:
        name = (name or "").strip() or DEFAULT_ENGAGEMENT
        now = _now()
        cur = self._conn.execute(
            "SELECT name FROM engagements WHERE name = ?", (name,))
        if cur.fetchone() is None:
            self._conn.execute(
                "INSERT INTO engagements "
                "(name, pentest_type, standard, scope, scope_deny, created, "
                " updated, notes) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (name, pentest_type, standard,
                 json.dumps(scope or []), json.dumps(scope_deny or []),
                 now, now, notes))
        else:
            # atualiza apenas campos nao-vazios (nao apaga dado existente)
            self._conn.execute(
                "UPDATE engagements SET "
                "pentest_type = COALESCE(NULLIF(?, ''), pentest_type), "
                "standard    = COALESCE(NULLIF(?, ''), standard), "
                "scope       = CASE WHEN ? != '[]' THEN ? ELSE scope END, "
                "scope_deny  = CASE WHEN ? != '[]' THEN ? ELSE scope_deny END, "
                "notes       = COALESCE(NULLIF(?, ''), notes), "
                "updated     = ? WHERE name = ?",
                (pentest_type, standard,
                 json.dumps(scope or []), json.dumps(scope or []),
                 json.dumps(scope_deny or []), json.dumps(scope_deny or []),
                 notes, now, name))
        self._conn.commit()

    def get_engagement(self, name: str) -> Optional[dict]:
        cur = self._conn.execute(
            "SELECT * FROM engagements WHERE name = ?",
            ((name or "").strip() or DEFAULT_ENGAGEMENT,))
        row = cur.fetchone()
        return self._row_engagement(row) if row else None

    def list_engagements(self) -> List[dict]:
        cur = self._conn.execute(
            "SELECT * FROM engagements ORDER BY updated DESC")
        return [self._row_engagement(r) for r in cur.fetchall()]

    @staticmethod
    def _row_engagement(row: sqlite3.Row) -> dict:
        return {
            "name": row["name"],
            "pentest_type": row["pentest_type"] or "",
            "standard": row["standard"] or "",
            "scope": json.loads(row["scope"] or "[]"),
            "scope_deny": json.loads(row["scope_deny"] or "[]"),
            "created": row["created"] or "",
            "updated": row["updated"] or "",
            "notes": row["notes"] or "",
        }

    # ------------------------------------------------------------------ #
    # Runs
    def record_run(self, run_id: str, engagement: str, state) -> None:
        eng = (engagement or DEFAULT_ENGAGEMENT).strip() or DEFAULT_ENGAGEMENT
        self._conn.execute(
            "INSERT OR REPLACE INTO runs "
            "(run_id, engagement, created, finished, pentest_type, standard, "
            " mode, max_steps, steps_done, findings, stop_reason, run_dir) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (run_id, eng, getattr(state, "created", ""), _now(),
             getattr(state, "pentest_type", ""), getattr(state, "standard", ""),
             getattr(state, "mode", ""), int(getattr(state, "max_steps", 0) or 0),
             int(getattr(state, "steps_done", 0) or 0),
             len(getattr(state, "findings", []) or []),
             getattr(state, "stop_reason", ""), ""))
        self._conn.commit()

    def list_runs(self, engagement: str) -> List[dict]:
        cur = self._conn.execute(
            "SELECT * FROM runs WHERE engagement = ? ORDER BY finished DESC",
            ((engagement or DEFAULT_ENGAGEMENT).strip() or DEFAULT_ENGAGEMENT,))
        return [dict(r) for r in cur.fetchall()]

    # ------------------------------------------------------------------ #
    # Sync a partir do RunState (fim de run / auto-sync)
    def sync_state(self, state, engagement: Optional[str] = None) -> dict:
        """Persiste findings/hosts/servicos/credenciais de um RunState.

        Deduplica por chave natural e incrementa ``occurrences`` quando o mesmo
        achado reaparece em runs/sessoes diferentes. Retorna contagens.
        """
        eng = (engagement or getattr(state, "engagement", "") or
               getattr(state, "run_id", "") or DEFAULT_ENGAGEMENT).strip()
        self.upsert_engagement(
            eng, pentest_type=getattr(state, "pentest_type", ""),
            standard=getattr(state, "standard", ""),
            scope=getattr(state, "scope", []),
            scope_deny=getattr(state, "scope_deny", []))
        counts = {"findings_new": 0, "findings_seen": 0, "hosts": 0,
                  "services": 0, "credentials": 0}
        try:
            counts["findings_new"], counts["findings_seen"] = \
                self._sync_findings(eng, getattr(state, "findings", []) or [])
            h, s = self._sync_graph(eng, getattr(state, "graph", None))
            counts["hosts"], counts["services"] = h, s
            counts["credentials"] = self._sync_credentials(
                eng, getattr(state, "graph", None))
            self.record_run(getattr(state, "run_id", ""), eng, state)
            self._conn.execute(
                "UPDATE engagements SET updated = ? WHERE name = ?",
                (_now(), eng))
            self._conn.commit()
        except sqlite3.Error:
            # persistencia e best-effort: nunca quebra o run
            self._conn.rollback()
        return counts

    def _sync_findings(self, eng: str, findings: List) -> tuple:
        new = seen = 0
        now = _now()
        for f in findings:
            key = finding_key(
                getattr(f, "target", ""), getattr(f, "title", ""),
                getattr(f, "category", ""), getattr(f, "parameter", ""))
            m = mitre.map_finding(f)
            cur = self._conn.execute(
                "SELECT occurrences, first_seen FROM findings "
                "WHERE engagement = ? AND key = ?", (eng, key))
            row = cur.fetchone()
            if row is None:
                self._conn.execute(
                    "INSERT INTO findings "
                    "(engagement, key, fid, title, severity, target, phase, "
                    " category, parameter, technique_id, technique, tactic, "
                    " status, description, evidence, remediation, occurrences, "
                    " first_seen, last_seen) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, "
                    " 1, ?, ?)",
                    (eng, key, getattr(f, "id", ""), getattr(f, "title", ""),
                     getattr(f, "severity", ""), getattr(f, "target", ""),
                     getattr(f, "phase", ""), getattr(f, "category", ""),
                     getattr(f, "parameter", ""), m["technique_id"],
                     m["technique"], m["tactic"], getattr(f, "status", ""),
                     getattr(f, "description", ""), getattr(f, "evidence", ""),
                     getattr(f, "remediation", ""), now, now))
                new += 1
            else:
                self._conn.execute(
                    "UPDATE findings SET fid = ?, severity = ?, status = ?, "
                    "technique_id = ?, technique = ?, tactic = ?, "
                    "description = ?, evidence = ?, remediation = ?, "
                    "occurrences = occurrences + 1, last_seen = ? "
                    "WHERE engagement = ? AND key = ?",
                    (getattr(f, "id", ""), getattr(f, "severity", ""),
                     getattr(f, "status", ""), m["technique_id"],
                     m["technique"], m["tactic"], getattr(f, "description", ""),
                     getattr(f, "evidence", ""), getattr(f, "remediation", ""),
                     now, eng, key))
                seen += 1
        return new, seen

    def _sync_graph(self, eng: str, graph) -> tuple:
        if graph is None:
            return 0, 0
        now = _now()
        hosts = services = 0
        for host, node in (getattr(graph, "assets", {}) or {}).items():
            ports = node.get("ports", []) or []
            sources = node.get("sources", []) or []
            cur = self._conn.execute(
                "SELECT host FROM hosts WHERE engagement = ? AND host = ?",
                (eng, host))
            if cur.fetchone() is None:
                self._conn.execute(
                    "INSERT INTO hosts (engagement, host, ports, sources, "
                    "first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?)",
                    (eng, host, json.dumps(ports), json.dumps(sources), now, now))
                hosts += 1
            else:
                self._conn.execute(
                    "UPDATE hosts SET ports = ?, sources = ?, last_seen = ? "
                    "WHERE engagement = ? AND host = ?",
                    (json.dumps(ports), json.dumps(sources), now, eng, host))
            for p in ports:
                port = int(p.get("port") or 0)
                proto = str(p.get("proto") or "")
                cur = self._conn.execute(
                    "SELECT port FROM services WHERE engagement = ? AND "
                    "host = ? AND port = ? AND proto = ?",
                    (eng, host, port, proto))
                if cur.fetchone() is None:
                    self._conn.execute(
                        "INSERT INTO services (engagement, host, port, proto, "
                        "state, service, version, first_seen, last_seen) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (eng, host, port, proto, p.get("state", ""),
                         p.get("service", ""), p.get("version", ""), now, now))
                    services += 1
                else:
                    self._conn.execute(
                        "UPDATE services SET state = ?, service = ?, version = ?, "
                        "last_seen = ? WHERE engagement = ? AND host = ? AND "
                        "port = ? AND proto = ?",
                        (p.get("state", ""), p.get("service", ""),
                         p.get("version", ""), now, eng, host, port, proto))
        return hosts, services

    def _sync_credentials(self, eng: str, graph) -> int:
        if graph is None:
            return 0
        now = _now()
        added = 0
        for c in (getattr(graph, "credentials", []) or []):
            user = str(c.get("username") or "")
            target = str(c.get("target") or "")
            if not user:
                continue
            secret_hash = sha256_secret(str(c.get("secret") or ""))
            cur = self._conn.execute(
                "SELECT username FROM credentials WHERE engagement = ? AND "
                "username = ? AND target = ?", (eng, user, target))
            if cur.fetchone() is None:
                self._conn.execute(
                    "INSERT INTO credentials (engagement, username, secret_hash, "
                    "target, source, first_seen, last_seen) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (eng, user, secret_hash, target, c.get("source", ""), now, now))
                added += 1
            else:
                self._conn.execute(
                    "UPDATE credentials SET secret_hash = ?, source = ?, "
                    "last_seen = ? WHERE engagement = ? AND username = ? AND "
                    "target = ?",
                    (secret_hash, c.get("source", ""), now, eng, user, target))
        return added

    # ------------------------------------------------------------------ #
    # Consultas / relatorios
    def stats(self, engagement: str) -> dict:
        eng = (engagement or DEFAULT_ENGAGEMENT).strip() or DEFAULT_ENGAGEMENT
        def _count(sql: str) -> int:
            return int(self._conn.execute(sql, (eng,)).fetchone()[0])
        sev_rows = self._conn.execute(
            "SELECT severity, COUNT(*) AS n FROM findings WHERE engagement = ? "
            "GROUP BY severity", (eng,)).fetchall()
        severity = {r["severity"] or "Info": r["n"] for r in sev_rows}
        return {
            "engagement": eng,
            "findings": _count("SELECT COUNT(*) FROM findings WHERE engagement = ?"),
            "occurrences": int(self._conn.execute(
                "SELECT COALESCE(SUM(occurrences), 0) FROM findings "
                "WHERE engagement = ?", (eng,)).fetchone()[0]),
            "severity": severity,
            "hosts": _count("SELECT COUNT(*) FROM hosts WHERE engagement = ?"),
            "services": _count("SELECT COUNT(*) FROM services WHERE engagement = ?"),
            "credentials": _count(
                "SELECT COUNT(*) FROM credentials WHERE engagement = ?"),
            "runs": _count("SELECT COUNT(*) FROM runs WHERE engagement = ?"),
        }

    def findings(self, engagement: str) -> List[dict]:
        eng = (engagement or DEFAULT_ENGAGEMENT).strip() or DEFAULT_ENGAGEMENT
        cur = self._conn.execute(
            "SELECT * FROM findings WHERE engagement = ? "
            "ORDER BY (CASE severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 "
            "WHEN 'Medium' THEN 2 WHEN 'Low' THEN 3 ELSE 4 END), fid",
            (eng,))
        return [dict(r) for r in cur.fetchall()]

    def hosts(self, engagement: str) -> List[dict]:
        eng = (engagement or DEFAULT_ENGAGEMENT).strip() or DEFAULT_ENGAGEMENT
        cur = self._conn.execute(
            "SELECT * FROM hosts WHERE engagement = ? ORDER BY host", (eng,))
        return [dict(r) for r in cur.fetchall()]

    def credentials(self, engagement: str) -> List[dict]:
        """Retorna credenciais SEM o texto claro (apenas o hash)."""
        eng = (engagement or DEFAULT_ENGAGEMENT).strip() or DEFAULT_ENGAGEMENT
        cur = self._conn.execute(
            "SELECT username, secret_hash, target, source, first_seen, last_seen "
            "FROM credentials WHERE engagement = ? ORDER BY username", (eng,))
        return [dict(r) for r in cur.fetchall()]

    def export(self, engagement: str, path: Optional[Path] = None) -> Path:
        """Exporta o engajamento inteiro para JSON (credenciais so com hash)."""
        eng = (engagement or DEFAULT_ENGAGEMENT).strip() or DEFAULT_ENGAGEMENT
        data = {
            "engagement": self.get_engagement(eng),
            "stats": self.stats(eng),
            "findings": self.findings(eng),
            "hosts": self.hosts(eng),
            "credentials": self.credentials(eng),
            "runs": self.list_runs(eng),
        }
        out = Path(path) if path else (
            self.db_path.parent / f"{eng}.export.json")
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(data, indent=2, ensure_ascii=False),
                       encoding="utf-8")
        return out

    def handoff_markdown(self, engagement: str) -> str:
        """Relatorio de continuidade (handoff.md) para a proxima sessao."""
        eng = (engagement or DEFAULT_ENGAGEMENT).strip() or DEFAULT_ENGAGEMENT
        e = self.get_engagement(eng) or {}
        st = self.stats(eng)
        lines: List[str] = []
        lines.append(f"# Handoff de Engajamento: {eng}")
        lines.append("")
        lines.append(f"**Gerado em:** {_now()}  ")
        if e.get("pentest_type"):
            lines.append(f"**Tipo de pentest:** {e['pentest_type']}  ")
        if e.get("standard"):
            lines.append(f"**Padrao:** {e['standard']}  ")
        lines.append(f"**Criado em:** {e.get('created', '?')} | "
                     f"**Atualizado em:** {e.get('updated', '?')}  ")
        if e.get("scope"):
            lines.append(f"**Escopo autorizado:** {', '.join(e['scope'])}  ")
        if e.get("scope_deny"):
            lines.append(f"**Fora de escopo (denylist):** "
                         f"{', '.join(e['scope_deny'])}  ")
        lines.append("")
        lines.append("## Resumo")
        lines.append("")
        lines.append(f"- Achados unicos: **{st['findings']}** "
                     f"(ocorrencias acumuladas: {st['occurrences']})")
        sev = ", ".join(f"{k}: {v}" for k, v in st["severity"].items()) or "-"
        lines.append(f"- Severidade: {sev}")
        lines.append(f"- Hosts mapeados: {st['hosts']} | Servicos: "
                     f"{st['services']} | Credenciais (hash): {st['credentials']}")
        lines.append(f"- Runs registrados: {st['runs']}")
        lines.append("")
        lines.append("## Achados")
        lines.append("")
        if st["findings"]:
            lines.append("| ID | Sev | Titulo | Alvo | ATT&CK | Status | Ocor. |")
            lines.append("|----|-----|--------|------|--------|--------|-------|")
            for f in self.findings(eng):
                title = str(f.get("title") or "").replace("|", "\\|")
                lines.append(
                    f"| {f.get('fid') or '-'} | {f.get('severity')} | {title} "
                    f"| `{f.get('target') or '-'}` | {f.get('technique_id')} "
                    f"| {f.get('status')} | {f.get('occurrences')} |")
        else:
            lines.append("_Nenhum achado persistido._")
        lines.append("")
        lines.append("## Hosts e Servicos")
        lines.append("")
        hosts = self.hosts(eng)
        if hosts:
            for h in hosts:
                ports = json.loads(h.get("ports") or "[]")
                ptxt = ", ".join(
                    f"{p.get('port')}/{p.get('proto')}"
                    + (f" ({p.get('service')})" if p.get("service") else "")
                    for p in ports) or "sem portas mapeadas"
                lines.append(f"- `{h['host']}`: {ptxt}")
        else:
            lines.append("_Nenhum host persistido._")
        lines.append("")
        lines.append("## Credenciais (apenas hash SHA-256)")
        lines.append("")
        creds = self.credentials(eng)
        if creds:
            lines.append("| Usuario | Alvo | Hash (prefixo) | Fonte |")
            lines.append("|---------|------|----------------|-------|")
            for c in creds:
                lines.append(
                    f"| {c['username']} | `{c['target']}` | "
                    f"`{(c['secret_hash'] or '')[:16]}...` | {c.get('source') or '-'} |")
        else:
            lines.append("_Nenhuma credencial persistida._")
        lines.append("")
        lines.append("## Proximos passos (sugeridos)")
        lines.append("")
        lines.append("- Revalidar achados nao confirmados (status != confirmado).")
        lines.append("- Repetir itens de checklist pendentes do tipo de pentest.")
        lines.append("- Retomar pelo mesmo engajamento: "
                     "`python -m pentagent run --engagement "
                     f"{eng} ...`")
        lines.append("")
        return "\n".join(lines)

    def write_handoff(self, engagement: str,
                      path: Optional[Path] = None) -> Path:
        eng = (engagement or DEFAULT_ENGAGEMENT).strip() or DEFAULT_ENGAGEMENT
        out = Path(path) if path else (
            self.db_path.parent / eng / "handoff.md")
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(self.handoff_markdown(eng), encoding="utf-8")
        return out
