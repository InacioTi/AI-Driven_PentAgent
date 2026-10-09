"""
pentagent.safety.audit - Trilha de auditoria JSONL (Aula 24 do curso).

Toda acao relevante do agente (chamada LLM, comando gerado, aprovacao,
execucao, bloqueio, achado) e registrada em runs/<run_id>/audit.jsonl,
formando a evidencia de "quem fez o que e quando" para o relatorio final.
"""
from __future__ import annotations

import datetime
import json
import threading
from pathlib import Path

from pentagent.safety.redact import redact, redact_obj


class AuditLog:
    def __init__(self, run_dir: Path):
        self.path = Path(run_dir) / "audit.jsonl"
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def log(self, event: str, **data) -> None:
        # Guardrail (Fase 14 / P1.1): credenciais em texto claro NUNCA persistem
        # na trilha de auditoria. A redacao e aplicada a TODOS os valores antes
        # da serializacao. Os NOMES de campo permanecem para a auditoria.
        record = redact_obj({
            "ts": datetime.datetime.now().isoformat(timespec="milliseconds"),
            "event": event,
            **data,
        })
        line = json.dumps(record, ensure_ascii=False, default=str)
        with self._lock:
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")

    def read_all(self) -> list:
        if not self.path.exists():
            return []
        out = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return out

    # eventos tipados (conveniencia) ------------------------------------- #
    def llm_call(self, role: str, provider: str, model: str, prompt_chars: int,
                 tokens_in: int = 0, tokens_out: int = 0, cost_usd: float = 0.0,
                 usage_source: str = "") -> None:
        """Chamada LLM registrada na trilha (Fase 15: + tokens e custo).

        `usage_source` diz de ONDE veio a contagem: ``provider`` (o provedor
        devolveu `usage`), ``estimado`` (aproximacao por caracteres) ou
        ``mock``. Sem isso, um custo 0 por nao-medicao seria indistinguivel de
        um custo 0 legitimo (modelo local). ``cost_usd`` e deterministico
        (tokens x tabela de precos em ``pentagent/pricing.py``).
        """
        self.log("llm_call", role=role, provider=provider, model=model,
                 prompt_chars=prompt_chars, tokens_in=int(tokens_in),
                 tokens_out=int(tokens_out), cost_usd=round(float(cost_usd), 6),
                 usage_source=usage_source)

    def command_generated(self, step: int, tool: str, command: str,
                          objective: str) -> None:
        self.log("command_generated", step=step, tool=tool, command=command,
                 objective=objective)

    def guard(self, step: int, command: str, verdict: str, reason: str,
              approved: bool) -> None:
        self.log("guard", step=step, command=command, verdict=verdict,
                 reason=reason, approved=approved)

    def executed(self, step: int, command: str, exit_code: int,
                 duration_s: float, output_chars: int, phase: str = "") -> None:
        # Fase 14 / P4: a fase acompanha o evento `executed` para que o tempo de
        # execucao de ferramenta possa ser agregado por fase/tarefa de forma
        # DETERMINISTICA (sem depender de reparsear comandos). Campo opcional:
        # runs antigos sem `phase` continuam validos (timing reconstroi a fase).
        self.log("executed", step=step, command=command, exit_code=exit_code,
                 duration_s=duration_s, output_chars=output_chars, phase=phase)

    def finding(self, finding_id: str, title: str, severity: str,
                technique: str = "") -> None:
        self.log("finding", finding_id=finding_id, title=title,
                 severity=severity, technique=technique)

    def lifecycle(self, msg: str, **kw) -> None:
        self.log("lifecycle", msg=msg, **kw)

    def scope_change(self, **event) -> None:
        """Mudanca do arquivo de escopo durante um run ativo (Fase 14 / P2.1).

        Registra timestamp (adicionado por `log`), diff antes/depois e a
        atribuicao de autoria (melhor esforco). A redacao de credenciais do
        P1.1 se aplica automaticamente por passar pelo mesmo `log`.
        """
        self.log("scope_change", **event)

    def synth_parse_degraded(self, reason: str, stage: str = "synth",
                             raw_chars: int = 0, raw_sha256: str = "",
                             items_found: int = 0, items_descartados: int = 0,
                             json_error: str = "", occurrences: int = 1) -> None:
        """Parsing de achados DEGRADADO (Fase 14 / P2.2).

        O sintetizador respondeu, mas a extracao nao produziu o que deveria:
        sem estrutura, estrutura quebrada/truncada ou itens fora do schema. Sem
        este evento, "0 achados" por falha de parsing e indistinguivel de "0
        achados" legitimo - ou seja, um falso negativo silencioso.

        Nao guardamos o texto cru do modelo aqui (ele e derivado de saida do
        alvo, dado nao confiavel do P1.4): fica o hash SHA-256 para correlacao
        com o transcript.log. A redacao do P1.1 se aplica automaticamente.
        """
        self.log("synth_parse_degraded", stage=stage, reason=reason,
                 raw_chars=raw_chars, raw_sha256=raw_sha256,
                 items_found=items_found, items_descartados=items_descartados,
                 json_error=json_error, occurrences=occurrences, severity="warning")

    def verify_evidence(self, finding: str, confirmed: bool, verdict: str = "",
                        reason: str = "", control_path: str = "",
                        exploit_path: str = "", control_sha256: str = "",
                        exploit_sha256: str = "", similarity: float = 1.0,
                        added_lines: int = 0, removed_lines: int = 0,
                        support_total: int = 0, support_matched: int = 0,
                        support_ratio: float = 0.0, step: int = 0) -> None:
        """Decisao do caminho INDEPENDENTE de evidencia (Fase 14 / P2.3).

        Registra o resultado do par de sinais (contraste bruto + ancoragem
        textual da evidencia alegada pelo Synth) junto com os hashes das
        capturas cruas, permitindo reproduzir/reconferir a promocao depois. O
        texto cru NAO entra no evento (dado nao confiavel do P1.4); o arquivo
        em disco e a evidencia reproduzivel. A redacao do P1.1 se aplica.
        """
        self.log("verify_evidence", step=step, finding=finding,
                 confirmed=bool(confirmed), verdict=verdict, reason=reason,
                 control_path=control_path, exploit_path=exploit_path,
                 control_sha256=control_sha256, exploit_sha256=exploit_sha256,
                 similarity=round(float(similarity), 4),
                 added_lines=added_lines, removed_lines=removed_lines,
                 support_total=support_total, support_matched=support_matched,
                 support_ratio=round(float(support_ratio), 4),
                 severity="info" if confirmed else "warning")

    def schema_tightened(self, stage: str, title: str, notes, occurrences: int = 0,
                         step: int = 0) -> None:
        """Aperto de schema/enum no JSON devolvido pelo LLM (Fase 14 / P2.4).

        O modelo devolveu algo fora do contrato da etapa (chave desconhecida,
        severidade/status/fase fora do enum, texto alem do cap). O valor NAO
        entra no estado como veio: e substituido pelo default seguro e o desvio
        fica registrado aqui. Sem este evento, um achado rebaixado de "SEVERE"
        para "Info" seria indistinguivel de um achado que ja nasceu "Info".

        Nao guardamos o texto cru (dado nao confiavel do P1.4): `notes` traz
        apenas rotulos de campo e trechos ja truncados a 40 chars. A redacao do
        P1.1 se aplica automaticamente.
        """
        notas = list(notes or [])
        self.log("schema_tightened", stage=stage, title=str(title)[:200],
                 notes=notas[:20], notes_count=len(notas),
                 occurrences=occurrences, step=step, severity="warning")

    def box_mode(self, mode: str, source: str, declared: str = "",
                 credentials: int = 0, artifacts: int = 0,
                 scope_file: str = "") -> None:
        """Modo de teste (black/gray/white box) declarado ou inferido (P2.5).

        `source` distingue `declarado` (veio do escopo do operador) de
        `inferido` (heuristica a partir de credenciais/artefatos observados) e de
        `nao_informado`. Sem este evento, o relatorio nao teria como provar que o
        modo foi DECLARADO - e a inferencia implicita voltaria disfarcada de
        fato. Severidade `info` quando declarado; `warning` quando heuristica.
        """
        self.log("box_mode", mode=mode or "", source=source or "",
                 declared=declared or "", credentials=credentials,
                 artifacts=artifacts, scope_file=scope_file,
                 severity="info" if source == "declarado" else "warning")

    def confidence(self, finding: str, score: float, band: str, reason: str = "",
                   verified: bool = False, support_ratio: float = 0.0,
                   diff_added: int = 0, diff_removed: int = 0,
                   status: str = "", step: int = 0) -> None:
        """Score de confianca por achado, DETERMINISTICO (Fase 14 / P3.1).

        Registra o score, a faixa e a ORIGEM (passou ou nao pelo caminho
        independente de evidencia - P2.3). Sem este evento, um achado
        promovido pela prova bruta e um achado so DECLARADO 'confirmado' pelo
        Synth (risco residual do P2.4) ficariam indistinguiveis na trilha. So
        entram numeros/rotulos curtos - nenhum texto do alvo (P1.4); a redacao
        do P1.1 se aplica por passar pelo `log`.
        """
        sev = "info" if band in ("alta", "media") else "warning"
        self.log("confidence", finding=finding, score=round(float(score), 3),
                 band=band, verified=bool(verified),
                 support_ratio=round(float(support_ratio), 4),
                 diff_added=diff_added, diff_removed=diff_removed,
                 status=status, reason=reason, step=step, severity=sev)

    def finding_target_out_of_scope(self, title: str, target: str, scope,
                                    step: int = 0) -> None:
        """Achado cujo alvo declarado pelo Synth esta fora do escopo (P2.4).

        O Guard continua sendo a autoridade sobre execucao. Este evento existe
        para que um achado apontando para host nao autorizado seja marcado na
        trilha em vez de aparecer no relatorio como se fosse do escopo.
        """
        self.log("finding_target_out_of_scope", title=str(title)[:200],
                 target=str(target)[:300], scope=list(scope or [])[:20],
                 step=step, severity="warning")


def write_transcript(run_dir: Path, step: int, header: str, body: str) -> None:
    """Transcricao legivel de cada passo para revisao humana."""
    p = Path(run_dir) / "transcript.log"
    p.parent.mkdir(parents=True, exist_ok=True)
    # Guardrail (Fase 14 / P1.1): a transcricao tambem passa pela redacao, pois
    # ecoa comandos/headers que podem conter segredos em texto claro.
    with p.open("a", encoding="utf-8") as fh:
        fh.write(f"\n=== [passo {step}] {redact(header)} ===\n{redact(body)}\n")