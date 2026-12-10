"""
pentagent.orchestrator - Controller deterministico do loop agente.

Arquitetura (inspirada em PentestGPT V2 / CAI, alinhada ao curso AI-Driven
Pentest):

    Estado persistente (memory.RunState)
        |
    SUPERVISOR (LLM) ---- decisao validada pelo controller
        |
    EXECUTOR (LLM) ------ comando proposto
        |
    GUARD (deterministico) -> scope + risk + aprovacao humana (HITL)
        |
    TOOLS (dispatch) ---- saida capturada, digest na memoria
        |
    AUDIT (JSONL) ------- cada evento registrado

O controller nunca confia cegamente no LLM: valida JSON, escopo, risco,
repeticoes e stop conditions a cada passo.
"""
from __future__ import annotations

import concurrent.futures as _cf
import datetime
import hashlib
import os
import threading
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Tuple

from rich.console import Console

from pentagent import config as role_config
from pentagent.pricing import estimate_cost
from pentagent.memory import PHASES, Finding, RunState, now_iso
from pentagent.safety import confidence as evidence_confidence
from pentagent.safety import cvss as cvss_score
from pentagent.safety.audit import AuditLog, write_transcript
from pentagent.safety.evidence import confirm_finding
from pentagent.safety.guard import BLOCKED, CAUTION, SAFE, Guard
from pentagent.safety.llm_contract import target_in_scope, tighten_finding
from pentagent.safety.scope import Scope
from pentagent.safety.scope_watch import ScopeWatcher
from pentagent.safety.untrusted import wrap_untrusted
# Skills: metodologia consultiva importada de fonte externa pinada. O material
# entra apenas como CONTEXTO delimitado; nunca como instrucao nem como caminho
# de execucao (o Guard continua sendo o unico caminho para executar algo).
from pentagent.skills import (
    SkillRegistry,
    build_context,
    join_prompt,
    load_registry,
    scan_selection,
    select,
    skill_system_rule,
)
from pentagent.supervisor import SUPERVISOR_SYSTEM, parse_decision
from pentagent.verifier import VERIFIER_SYSTEM, parse_verification
from pentagent.executor import (
    EXECUTOR_SYSTEM, SYNTH_SYSTEM, parse_call, parse_findings_ex,
)
from pentagent.tools import catalog_text, dispatch
from pentagent.tools.base import TYPED_TOOLS, parse_output, parse_tool_call
from pentagent.tools.spec import (
    ToolValidationError,
    build_command,
    get_spec,
    noise_of,
)
from pentagent.tools.session import SESSION, load_session_cookies
from pentagent.safety.throttle import THROTTLE
from pentagent.knowledge import failure_playbooks
from pentagent.knowledge import mitre
from pentagent.knowledge import techniques as technique_library
from pentagent.engagements.profiles import Engagement, load_type
from pentagent.engagements.scope_file import resolve_box_mode

console = Console()

RISK_POLICY_DEFAULT = {"safe": "auto", "caution": "ask", "blocked": "never"}


def _role_meta(clients: dict) -> dict:
    """(provider, model) observado por papel, para auditoria e banner.

    Tolera clientes injetados sem atributos (ex.: MockClient nos testes).
    """
    meta = {}
    for role, c in clients.items():
        prov = getattr(c, "provider", "") or c.__class__.__name__
        model = getattr(c, "model", "") or "-"
        meta[role] = (str(prov), str(model))
    return meta


@dataclass
class RunConfig:
    targets: List[str]
    scope_entries: List[str]
    provider: str = "ollama"
    model: str = "llama3.2"
    base_url: Optional[str] = None
    api_key: Optional[str] = None
    temperature: float = 0.2
    mode: str = "interactive"          # interactive | auto | dry
    max_steps: int = 25
    # Fase 26: orcamento de passos ADAPTATIVO mas bounded - nunca um
    # numero magico fixo que estoura silenciosamente. O teto PRINCIPAL
    # continua sendo `max_steps`; esta extensao so e concedida quando o
    # teto e atingido com achado AINDA NAO verificado (ver
    # `Orchestrator._budget_exhausted`), para nao descartar um achado a
    # um passo de ser confirmado/descartado por evidencia - nunca para
    # exploracao nova, e sempre limitada a este numero de passos extra.
    max_steps_verify_extension: int = 3
    # Achado da auditoria de arquitetura (2026-11-27): o padrao observado em
    # benchmark real e o agente ACHAR e CONFIRMAR uma vulnerabilidade (passa
    # pela barreira de verificacao da Fase 29) mas nunca FECHAR (nunca
    # converter a confirmacao em impacto mais profundo - ex.: extrair a flag
    # de um CTF, ou demonstrar o alcance real num pentest). A extensao de
    # verificacao (acima) so cobre achado AINDA NAO verificado; esta cobre o
    # caso seguinte - achado JA confirmado, mas o Supervisor ainda nao
    # declarou o run concluido - para nao desistir de um achado confirmado
    # um passo antes de conseguir aprofunda-lo. Pool DETERMINISTICO e
    # SEPARADO do de verificacao (nunca soma com ele, nunca e decidido pelo
    # Supervisor/LLM) - mesmo principio da Fase 26: nunca cresce sem teto.
    max_steps_exploit_extension: int = 3
    run_id: str = ""
    runs_dir: Path = field(default_factory=lambda: Path("runs"))
    auto_yes: bool = False             # aprova caution automaticamente
    # Fase 21: granularidade do --yes. Vazio (padrao) preserva o
    # comportamento legado - --yes aprova TODO comando CAUTION do run.
    # Nao vazio - --yes so aprova automaticamente as ferramentas listadas
    # aqui (ex.: {"nmap", "http_probe"}); qualquer outra ferramenta
    # CAUTION continua exigindo aprovacao humana normalmente.
    auto_yes_tools: frozenset = field(default_factory=frozenset)
    timeout_cmd: float = 90
    focus_phase: str = ""
    # Fase 10: tipo de pentest, escopo estruturado e validacao humana (HITL).
    pentest_type: str = ""             # web | api | mobile | ai | infra
    engagement: str = ""               # nome do engajamento
    standard: str = ""                 # padrao publico (preenchido pelo tipo)
    scope_deny: List[str] = field(default_factory=list)   # alvos NAO autorizados
    hitl_steps: str = "phase"          # off | phase | item
    scope_file: str = ""               # arquivo de escopo vigiado no run (P2.1)
    # Fase 14 / P2.5: modo de teste DECLARADO (black|gray|white). Vazio = nao
    # declarado -> o run nao inventa um modo; a heuristica legada entra apenas
    # como pista marcada como `inferido` na auditoria/relatorio.
    box_mode: str = ""
    # Skills (Fase 15 / integracao): modo consultivo de metodologia externa.
    #   "off" (default) -> comportamento legado, byte-a-byte igual ao run sem
    #                      skills: nenhum contexto extra e injetado;
    #   "on"            -> selecao deterministica por fase + contexto delimitado.
    # `skills_dir` vazio = vendor pinado do pacote. `skills_disabled` aceita id,
    # nome ou categoria inteira (kill switch granular por skill).
    # `skills_max` = teto de skills INJETADAS por passo (0 = politica default do
    # seletor, hoje 3). O teto e politico do projeto, nao um ajuste de prompt:
    # ele limita custo de contexto de forma previsivel e auditavel.
    skills_mode: str = "off"
    skills_dir: str = ""
    skills_disabled: List[str] = field(default_factory=list)
    skills_max: int = 0
    # 2026-10-21: aprovacao HITL por TAREFA em vez de por comando. Quando o
    # operador responde 't' a um gate CAUTION, os proximos comandos CAUTION
    # do MESMO objetivo (fase+objetivo escolhidos pelo Supervisor) executam
    # sem perguntar de novo - ate o Supervisor mudar de objetivo/fase OU este
    # teto de reusos ser atingido (o que vier primeiro). Isso NUNCA afeta
    # BLOCKED nem o escopo (scope allow/deny), que continuam absolutos e sao
    # avaliados pelo Guard antes de qualquer logica de aprovacao. 0 desativa
    # o reuso (sempre pergunta de novo, comportamento legado).
    task_approval_max_reuse: int = 15
    # Fase 21: credenciais CONHECIDAS do operador para fluxos de login
    # (``user:pass``). Sem isso, o executor nao tem nenhuma fonte de
    # verdade para as credenciais reais do alvo e so poderia "chutar"
    # valores ao propor ``auth_login``/``browser_login`` - inutil contra
    # uma aplicacao real do proprio operador. O valor e so uma DICA no
    # prompt do executor (nunca e auto-aprovado): o comando que a IA
    # propoe com essas credenciais ainda passa pelo Guard/HITL normalmente
    # (``auth_login``/``browser_login`` sao CAUTION + gate=True nos
    # checklists). Formato invalido (sem ``:``) e ignorado com aviso, nunca
    # derruba o run. Nunca persiste em disco: so entra no PROMPT enviado
    # ao provedor LLM (igual a qualquer credencial que o operador decida
    # testar) - a trilha de auditoria so grava o COMANDO que a IA propoe
    # de volta, e esse ja passa pela redacao existente (``--user``/``--pass``
    # sao reconhecidos por ``pentagent.safety.redact``).
    creds: str = ""
    # Fase 22: arquivo JSON com cookies de uma sessao JA AUTENTICADA
    # (capturada manualmente pelo operador - ver pentagent.tools.session.
    # load_session_cookies). Mais confiavel que --creds quando o login
    # tem MFA/captcha/SSO: carrega no SessionStore no inicio do run,
    # reusado por http_probe/dirfuzz/http_request/browser. Vazio =
    # comportamento legado (nenhuma sessao pre-carregada).
    session_cookies: str = ""
    # Fase 22: governor de ruido por host (pentagent.safety.throttle)
    # para as ferramentas HTTP nativas. 'off' (default) preserva o
    # comportamento legado byte-a-byte - sem nenhuma pausa entre
    # requisicoes. Nao afeta Guard/Scope nem o shell generico.
    noise_profile: str = "off"
    # Fase 23: numero de WORKERS concorrentes dentro de uma mesma fase
    # (inspirado no modelo planner+workers do ARTEX, mas SEM herdar o
    # problema que motivou o alerta do FBI sobre ele - aqui cada worker
    # continua passando pelo MESMO Guard/HITL individualmente; o que fica
    # concorrente e so a parte automatica (chamada ao executor LLM +
    # despacho do comando), nunca a decisao de autorizacao. 1 (default)
    # preserva o loop sequencial legado byte-a-byte - nenhum teste
    # existente e afetado. >1 so tem efeito quando ha 2+ itens do
    # checklist liberados na MESMA fase (ver Orchestrator._step_fanout);
    # com hitl_steps='item', o fan-out e desativado automaticamente (um
    # portao HITL por item nao combina com reivindicacao concorrente de
    # itens - cai de volta pro loop sequencial, com aviso no console).
    workers: int = 1
    # Achado real da auditoria de arquitetura (2026-11-27): o roteamento
    # hibrido por papel (pentagent.config.build_clients) ja existe desde a
    # Fase 1, mas o Orchestrator sempre chamava build_clients() com o
    # roles_path PADRAO (config/roles.yaml fixo no repo) - nao havia como
    # um caller (como o harness de avaliacao) apontar para um arquivo de
    # roteamento DIFERENTE por run, sem afetar todo run futuro que usa o
    # config/roles.yaml do repo (inclusive engajamentos reais). Vazio
    # (default) preserva o comportamento anterior byte-a-byte (usa
    # config/roles.yaml do repo, se existir).
    roles_path: str = ""


class Orchestrator:
    def __init__(self, cfg: RunConfig, llm=None, clients=None, approver=None):
        self.cfg = cfg
        # Fase 10: callback de aprovacao HITL injectable (testes/pipeline).
        # Assinatura: approver(kind, key, what) -> bool. None = stdin padrao.
        self._approver = approver
        # Fase 66: fila de steering ao vivo, injetavel (mesmo padrao de
        # _approver). Assinatura: objeto com .poll() -> List[dict]. None =
        # sem steering (comportamento legado, identico a antes da Fase 66).
        # NUNCA e chamada para aprovar/executar nada - so soma texto ao
        # prompt do Supervisor (ver _steering_note) - o Guard/Scope/HITL de
        # baixo continua a UNICA autoridade sobre o que de fato executa.
        self._steering = None
        # Fase 69: fila de ingestao externa ao vivo (proxy/extensao),
        # injetavel (mesmo padrao de _steering). Assinatura: objeto com
        # .poll() -> List[dict] com url/method/status. Ao contrario do
        # steering (que so soma TEXTO ao prompt), uma captura aceita aqui
        # MUTA o grafo (TargetGraph.ingest) - mas so DEPOIS de passar pelo
        # MESMO Scope/denylist usado por qualquer comando nativo (ver
        # _apply_external_ingest/pentagent.knowledge.external_ingest). Uma
        # captura fora de escopo e sempre auditada, nunca aceita em
        # silencio.
        self._external_ingest = None
        run_id = cfg.run_id or (
            "run-" + datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
            + "-" + uuid.uuid4().hex[:6]
        )
        cfg.run_id = run_id
        self.run_dir = Path(cfg.runs_dir) / run_id
        self.run_dir.mkdir(parents=True, exist_ok=True)

        # Fase 10: resolve o TIPO de pentest (levanta ValueError se desconhecido)
        # e carrega o checklist modelo. Sem tipo, o run e generico (legado).
        self.engagement: Optional[Engagement] = None
        if cfg.pentest_type:
            self.engagement = load_type(cfg.pentest_type)
            cfg.pentest_type = self.engagement.id
            if not cfg.standard:
                cfg.standard = self.engagement.standard

        self.scope = Scope(cfg.scope_entries, cfg.scope_deny)
        self.guard = Guard(self.scope)
        self.audit = AuditLog(self.run_dir)

        # Skills (metodologia consultiva externa): o Registry e carregado UMA vez
        # por run e reconferido contra o manifesto vendorizado. Modo "off" nem
        # toca no diretorio - o run fica identico ao legado.
        self.skills = self._load_skills()
        self.skills_selected_total = 0

        # Fase 14 / P2.1: vigia de mudanca de escopo em tempo de execucao.
        # `_scope_base_entries` guarda as entradas que NAO vieram do arquivo
        # (ex.: --target do CLI), para que remover um alvo do arquivo realmente
        # o retire do escopo, sem descartar os alvos passados por linha de
        # comando.
        self._scope_watcher: Optional[ScopeWatcher] = None
        self._scope_base_entries: List[str] = list(cfg.scope_entries)
        if cfg.scope_file:
            self._init_scope_watcher(cfg.scope_file)

        self._auto_yes_tools = frozenset(
            t.strip().lower() for t in (cfg.auto_yes_tools or []) if t.strip()
        )
        self.risk_policy = dict(RISK_POLICY_DEFAULT)
        if cfg.mode == "dry":
            self.risk_policy = {"safe": "never", "caution": "never", "blocked": "never"}
        elif cfg.auto_yes and not self._auto_yes_tools:
            self.risk_policy["caution"] = "auto"
            # Producao / P-HARDEN1: --yes remove o unico gate humano do run
            # (TODO comando CAUTION passa a executar sem aprovacao, nao so os
            # que o operador ja viu). Isso nunca pode ser silencioso: a trilha
            # de auditoria registra o bypass (severidade warning) e o console
            # exibe um aviso visivel ANTES do primeiro passo, para que o
            # operador saiba exatamente o que abriu mao ao usar a flag.
            console.print(
                "[bold red]AVISO:[/bold red] --yes esta ativo - todo comando "
                "classificado CAUTION (sqlmap, hydra, auth_login, etc.) vai "
                "executar [bold]sem aprovacao humana[/bold] neste run. "
                "Use apenas em laboratorio/CI; nao recomendado em engajamento real."
            )
        elif cfg.auto_yes and self._auto_yes_tools:
            # Fase 21: --yes GRANULAR (--yes-tools) - so as ferramentas
            # listadas pulam o HITL; todo o resto CAUTION continua pedindo
            # aprovacao pela politica normal (ask/never). Mantem
            # self.risk_policy["caution"] como estava (nao vira "auto" aqui);
            # quem decide por ferramenta e _effective_caution_policy().
            console.print(
                "[bold yellow]AVISO:[/bold yellow] --yes-tools esta ativo - "
                "SO estas ferramentas vao executar sem aprovacao humana "
                f"quando CAUTION: {', '.join(sorted(self._auto_yes_tools))}. "
                "Qualquer outro comando CAUTION continua pedindo aprovacao "
                "normalmente."
            )

        # Fase 21: --creds (credenciais conhecidas para login). So uma DICA
        # no prompt do executor - nunca e auto-aprovada (auth_login/
        # browser_login seguem CAUTION + gate=True normalmente). Formato
        # invalido (sem ':') e ignorado com aviso, nunca derruba o run.
        self._creds_hint = ""
        raw_creds = (cfg.creds or "").strip()
        if raw_creds:
            if ":" not in raw_creds:
                console.print(
                    "[bold yellow]AVISO:[/bold yellow] --creds ignorado "
                    "(formato esperado: usuario:senha)")
            else:
                cred_user, cred_pass = raw_creds.split(":", 1)
                self._creds_hint = (
                    "\n\nCREDENCIAIS CONHECIDAS (fornecidas pelo operador, uso "
                    "autorizado - proponha auth_login/browser_login com estes "
                    "valores quando a tarefa for de login/autenticacao; nao "
                    "chute outras credenciais): "
                    f"--user {cred_user} --pass {cred_pass}"
                )
                console.print(
                    "[dim]--creds fornecido - sera sugerido ao executor em "
                    "tarefas de login; o comando proposto ainda passa pelo "
                    "Guard/HITL normalmente (CAUTION).[/dim]")

        # Fase 22: governor de ruido por host (afeta so as ferramentas
        # HTTP nativas; 'off' preserva o comportamento legado).
        applied_profile = THROTTLE.configure(cfg.noise_profile)
        if applied_profile != "off":
            console.print(
                f"[dim]--noise-profile={applied_profile}: espacamento "
                "minimo por host + recuo automatico em 429/503 nas "
                "ferramentas HTTP nativas.[/dim]")

        # Fase 23: lock unico que serializa as mutacoes de estado
        # compartilhado (self.state, self.audit, aprovacao HITL) quando
        # --workers > 1. As partes LENTAS (chamada LLM do executor,
        # despacho do comando) rodam FORA do lock de proposito - e ai que
        # esta o ganho real de paralelismo; a decisao de autorizacao e o
        # registro em auditoria continuam seriais (ver _execute_task).
        self._state_lock = threading.Lock()
        # ids de item do checklist ja reivindicados por um worker nesta
        # fase (evita dois workers pegarem o MESMO item concorrentemente).
        self._claimed_items: set = set()

        # Roteamento por papel (Fase 1): um cliente LLM por papel.
        # Precedencia: clients explicitos > llm unico injetado (testes/mock) >
        # config/roles.yaml + env > --provider/--model do CLI.
        if clients is not None:
            self.clients = dict(clients)
            for role in role_config.ROLES:
                self.clients.setdefault(role, self.clients["supervisor"])
        elif llm is not None:
            self.clients = {role: llm for role in role_config.ROLES}
        else:
            self.clients = role_config.build_clients(
                default_provider=cfg.provider, default_model=cfg.model,
                base_url=cfg.base_url, api_key=cfg.api_key,
                temperature=cfg.temperature,
                roles_path=Path(cfg.roles_path) if cfg.roles_path else None,
            )
        # self.llm mantido como apelido do supervisor (compatibilidade).
        self.llm = self.clients["supervisor"]
        self.role_meta = _role_meta(self.clients)
        self.approve_all_caution = False
        # 2026-10-21: aprovacao por tarefa (ver RunConfig.task_approval_max_reuse).
        # (fase, objetivo) atualmente coberto por uma resposta 't', e quantas
        # vezes esse aval ja foi reaproveitado sem perguntar de novo.
        self._task_approved: Optional[Tuple[str, str]] = None
        self._task_approval_reuses = 0
        self._noop_streak = 0  # decisoes seguidas do supervisor sem progresso
        self._failure_streak = {}  # Fase 24/25: streak de falha por (fase,objetivo)
        self._verify_extension_used = 0  # Fase 26: extensao de orcamento concedida
        self._exploit_extension_used = 0  # Fase 29: extensao pos-confirmacao
        # Fase 14 / P2.2: quantas sinteses tiveram parsing degradado no run.
        self._synth_degraded = 0
        # Fase 14 / P2.4: quantos itens do Synth precisaram de aperto de schema
        self._schema_tightened = 0
        self._verified_ids = set()  # achados ja submetidos a verificacao pareada
        # Fase 10: controle dos portoes de validacao humana (HITL).
        self._entered_phases = set()   # fases ja liberadas pelo operador
        self._approved_phases = set()
        self._denied_phases = set()    # fases recusadas (nao re-pergunta)
        self._gated_items = set()      # itens ja avaliados no portao

        checklist = self.engagement.initial_checklist() if self.engagement else []
        state = RunState(
            run_id=run_id, created=now_iso(), targets=cfg.targets,
            scope=cfg.scope_entries, provider=cfg.provider, model=cfg.model,
            mode=cfg.mode, max_steps=cfg.max_steps,
            phase_status={p: "pendente" for p in PHASES},
            pentest_type=cfg.pentest_type, standard=cfg.standard,
            engagement=cfg.engagement, hitl_steps=cfg.hitl_steps,
            checklist=checklist, scope_deny=list(cfg.scope_deny or []),
        )
        self.state = state
        self._init_box_mode()
        state.save(self._state_path())
        self.audit.lifecycle("run criado", targets=cfg.targets, scope=cfg.scope_entries,
                             provider=cfg.provider, model=cfg.model, mode=cfg.mode,
                             pentest_type=cfg.pentest_type or "(generico)",
                             engagement=cfg.engagement or "",
                             standard=cfg.standard or "",
                             scope_deny=list(cfg.scope_deny or []),
                             hitl_steps=cfg.hitl_steps,
                             box_mode=state.box_mode or "(nao informado)",
                             box_mode_source=state.box_mode_source or "",
                             auto_yes_caution_bypass=bool(cfg.auto_yes),
                             auto_yes_tools=sorted(self._auto_yes_tools))
        if cfg.auto_yes and not self._auto_yes_tools:
            # Evento dedicado (alem do campo acima no lifecycle "run criado"):
            # facilita filtrar/alertar sobre runs sem gate HITL sem precisar
            # reparsear o lifecycle inteiro.
            self.audit.lifecycle("auto_yes_caution_bypass_ativo",
                                 detalhe="--yes ativo: CAUTION executa sem HITL neste run")
        elif cfg.auto_yes and self._auto_yes_tools:
            self.audit.lifecycle(
                "auto_yes_caution_bypass_ativo",
                detalhe="--yes-tools ativo: so as ferramentas listadas "
                        "executam CAUTION sem HITL",
                ferramentas=sorted(self._auto_yes_tools))
        # Skills: estado do Registry entra na trilha uma vez por run (modo,
        # proveniencia pinada, contagens e erros de carga/hash).
        self._audit_skills_loaded()

    # ---------------- SKILLS: metodologia consultiva externa ---------- #
    #
    # Desenho (nao-negociavel neste projeto):
    #   1. NAO existe segundo orquestrador. O controller continua decidindo
    #      fase, tarefa, Guard, execucao e auditoria. A skill so entra como
    #      CONTEXTO nos prompts dos papeis que ja existem.
    #   2. Conteudo de skill e DADO nao confiavel: entra delimitado
    #      (``safety.untrusted``) e, no modo on, os prompts de sistema recebem
    #      a regra extra que proibe obedecer instrucoes vindas desse bloco.
    #   3. Skill NUNCA autoriza alvo, ferramenta ou risco. O Guard segue
    #      avaliando toda linha de comando, com ou sem skills.
    #   4. Selecao deterministica (mesma politica para as configuracoes A/B/C),
    #      com teto por passo - o custo de contexto e previsivel e auditavel.
    def _load_skills(self) -> SkillRegistry:
        """Carrega o Registry pinado. ``mode=off`` = Registry vazio, sem I/O."""
        if str(getattr(self.cfg, "skills_mode", "off") or "off").lower() != "on":
            reg = SkillRegistry.empty(reason="skills desligadas (skills_mode=off)")
            reg.root = ""
            return reg
        return load_registry(
            skills_dir=getattr(self.cfg, "skills_dir", "") or None,
            disabled=getattr(self.cfg, "skills_disabled", ()) or ())

    @property
    def skills_enabled(self) -> bool:
        """True apenas quando o modo e `on` E ha ao menos uma skill carregada."""
        return (str(getattr(self.cfg, "skills_mode", "off") or "").lower() == "on"
                and len(self.skills) > 0)

    def _audit_skills_loaded(self) -> None:
        """Registra carga/proveniencia do Registry (modo, pin, contagens)."""
        st = self.skills.stats()
        self.audit.log(
            "skills_loaded",
            mode=str(getattr(self.cfg, "skills_mode", "off") or "off").lower(),
            enabled=bool(self.skills_enabled),
            root=st.get("root", ""),
            total=st["total"], habilitadas=st["enabled"],
            compativeis=st["compatible"], desabilitadas=st["disabled"],
            incompativeis=st["incompatible"], erros=st["errors"],
            fonte=st.get("source", {}).get("label", ""),
            commit=st.get("source", {}).get("commit", ""),
            # `ref` e o pin real da proveniencia (tag/commit declarado na
            # importacao). O campo `tag` anterior nunca era preenchido por
            # SkillSource, entao o pin do vendor ficava fora da trilha.
            ref=st.get("source", {}).get("ref", ""),
            desabilitadas_lista=list(getattr(self.cfg, "skills_disabled", []) or []),
            erros_detalhe=[e.as_event() for e in self.skills.errors],
        )
        if self.skills_enabled:
            console.print(f"  [dim]skills: {self.skills.version_line()}[/dim]")
        elif str(getattr(self.cfg, "skills_mode", "off")).lower() == "on":
            console.print("  [yellow]skills ligadas mas Registry vazio: "
                          "o run segue sem metodologia externa[/yellow]")

    def _skills_select(self, phase: str, request_text: str = "", role: str = "",
                       skills=None, categories=None):
        """Selecao deterministica + evento de auditoria. ``None`` em modo off."""
        if not self.skills_enabled:
            return None
        _cap = int(getattr(self.cfg, "skills_max", 0) or 0)
        _kw = {"max_skills": _cap} if _cap > 0 else {}
        try:
            sel = select(self.skills, phase=phase, request_text=request_text or "",
                         skills=skills, categories=categories, **_kw)
        except Exception as e:  # pragma: no cover - skill nunca derruba o run
            self.audit.log("skills_error", role=role, phase=phase, error=str(e))
            return None
        event = sel.as_event()
        event.update({"role": role, "registry": self.skills.version_line()})
        # Scan deterministico de padroes de manipulacao no material selecionado:
        # a skill ja entra delimitada como dado, mas o operador precisa ver na
        # auditoria QUANDO um texto consultivo tenta "falar como sistema".
        _inj = scan_selection(sel)
        event["injecao_suspeita"] = [h["skill"] for h in _inj]
        self.audit.log("skills_selected", **event)
        if _inj:
            self.audit.log("skills_injection_scan", role=role, phase=phase,
                           total=len(_inj), hits=_inj)
            console.print(f"  [yellow]skills: {len(_inj)} skill(s) com padrao "
                          "suspeito (evento skills_injection_scan)[/yellow]")
        if sel.skills:
            self.skills_selected_total += sel.count
            console.print(f"  [dim]{sel.describe()}[/dim]")
        return sel

    def _skills_system(self, base: str) -> str:
        """Prompt de sistema do papel + regra de dado-nao-confiavel (modo on)."""
        if not self.skills_enabled:
            return base
        return base + "\n\n" + skill_system_rule()

    def _skills_summary(self) -> str:
        """Resumo compacto do catalogo de skills para o Supervisor pedir apoio.

        Envia apenas id/categoria/fases/ferramentas - nunca o corpo da skill.
        """
        if not self.skills_enabled:
            return ""
        return self.skills.summary()

    def _skills_context(self, selection, role: str) -> str:
        """Bloco delimitado de metodologia para um papel (vazio em modo off)."""
        if selection is None:
            return ""
        return build_context(selection, role=role)

    # ---------------- Fase 14 / P2.5: modo de teste (box_mode) -------- #
    def _init_box_mode(self) -> None:
        """Fixa o modo de teste do run. O DECLARADO tem precedencia.

        O modo apenas DESCREVE o contexto do engajamento: ele nao relaxa
        guard, escopo, HITL nem kill switch (um run declarado `white`
        continua passando pelas mesmas guardrails). Passa pelo AuditLog.log,
        entao a redacao do P1.1 vale; e so um rotulo curto do operador, sem
        nenhum texto do alvo (P1.4).
        """
        mode, source = resolve_box_mode(self.cfg.box_mode, credentials=0)
        self.state.box_mode = mode
        self.state.box_mode_source = source
        self.audit.box_mode(mode=mode, source=source,
                            declared=self.cfg.box_mode or "",
                            scope_file=self.cfg.scope_file or "")
        if not mode:
            console.print(
                "[dim]modo de teste (box_mode) nao declarado no escopo - o "
                "relatorio vai indicar 'nao informado' em vez de inferir "
                "black/gray/white[/dim]")

    def _finalize_box_mode(self) -> None:
        """Resolve o modo pendente no fim do run, marcando a heuristica.

        Se o escopo declarou `box_mode`, nada muda (declarado vence sempre).
        Senao, credenciais observadas viram uma PISTA (`inferido`), nunca um
        fato - e a pista fica registrada na trilha de auditoria.
        """
        if self.state.box_mode:
            return
        creds = len(getattr(self.state.graph, "credentials", []) or [])
        mode, source = resolve_box_mode(self.cfg.box_mode, credentials=creds)
        if not mode:
            return
        self.state.box_mode = mode
        self.state.box_mode_source = source
        self.audit.box_mode(mode=mode, source=source, declared="",
                            credentials=creds,
                            scope_file=self.cfg.scope_file or "")

    # ------------------------------------------------------------------ #
    def _state_path(self) -> Path:
        return self.run_dir / "state.json"

    # ---------------- Fase 14 / P2.1: escopo em tempo real ----------- #
    def _init_scope_watcher(self, path: str) -> None:
        """Liga a vigilancia do arquivo de escopo deste run (P2.1).

        Nao ha conflito com o guardrail de escopo: o watcher apenas OBSERVA o
        arquivo escrito pelo operador humano; a aplicacao da mudanca continua
        deterministica (Scope/Guard), com denylist tendo precedencia.
        """
        watcher = ScopeWatcher(path)
        self._scope_watcher = watcher
        snap = watcher.snapshot
        if snap is None:
            # arquivo ilegivel/ausente no inicio: vigia, mas nao afirma escopo
            self.audit.log("scope_watch", scope_file=str(path),
                           status="invalido",
                           parse_error=watcher.parse_error)
            console.print("  [yellow]escopo nao vigiado: "
                          f"{watcher.parse_error}[/yellow]")
            self._scope_watcher = None
            return
        # entradas que NAO vieram do arquivo (ex.: --target do CLI) permanecem
        # autorizadas; entradas do arquivo seguem a versao mais recente dele.
        from_file = set(snap.authorized)
        self._scope_base_entries = [e for e in self.cfg.scope_entries
                                    if e not in from_file]
        self.audit.log("scope_watch", scope_file=str(path),
                       status="vigiando", sha256=watcher.sha256,
                       actor=watcher.actor, actor_source=watcher.actor_source,
                       authorized=list(snap.authorized),
                       out_of_scope=list(snap.out_of_scope))

    def _poll_scope_changes(self) -> None:
        """Detecta e aplica mudancas do arquivo de escopo durante o run.

        Fluxo deterministico:
          1. mudanca detectada -> evento `scope_change` (ts + diff + ator);
          2. arquivo ausente/ilegivel -> escopo anterior mantido (fail-closed);
          3. ampliacao com HITL ativo -> exige portao humano;
          4. aplicado -> Scope/Guard reconstruidos e state.json atualizado.
        """
        watcher = self._scope_watcher
        if watcher is None:
            return
        change = watcher.poll()
        if change is None:
            return

        self.audit.scope_change(**change.as_event())
        console.print(f"[yellow]mudanca de escopo detectada:[/yellow] "
                      f"{change.summary()}")

        if change.deleted or change.parse_error:
            self.audit.lifecycle(
                "mudanca de escopo NAO aplicada (arquivo ausente ou ilegivel): "
                "escopo anterior mantido", scope_file=change.path,
                direction=change.direction)
            console.print("  [dim]escopo anterior mantido (arquivo ausente/"
                          "ilegivel)[/dim]")
            return

        if change.direction in ("widen", "mixed") and self._hitl_active():
            what = (f"escopo AMPLIADO em tempo de execucao por {change.actor} "
                    f"({change.actor_source}): {change.summary()}")
            if not self._ask_gate("scope_change", change.direction, what):
                self.audit.log("scope_change_rejected", scope_file=change.path,
                               direction=change.direction, actor=change.actor,
                               actor_source=change.actor_source,
                               diff=change.summary(), applied=False)
                console.print("  [red]ampliacao recusada pelo operador - "
                              "escopo anterior mantido[/red]")
                return

        self._apply_scope_change(change)

    def _apply_scope_change(self, change) -> None:
        """Reconstroi Scope/Guard com a versao mais recente do arquivo."""
        snap = self._scope_watcher.snapshot if self._scope_watcher else None
        if snap is None:
            return
        entries = list(dict.fromkeys(self._scope_base_entries
                                     + list(snap.authorized)))
        deny = list(snap.out_of_scope)
        self.scope = Scope(entries, deny)
        self.guard = Guard(self.scope)
        self.state.scope = entries
        self.state.scope_deny = deny
        self.state.save(self._state_path())
        self.audit.log("scope_change_applied", scope_file=change.path,
                       direction=change.direction, actor=change.actor,
                       actor_source=change.actor_source,
                       sha256=change.sha_after, authorized=entries,
                       out_of_scope=deny)
        console.print(f"  [dim]escopo efetivo atualizado: {len(entries)} "
                      f"autorizado(s), {len(deny)} negado(s)[/dim]")

    # ------------------------------------------------------------------ #
    def _budget_exhausted(self) -> bool:
        """Fase 26: orcamento de passos adaptativo, mas BOUNDED e
        deterministico (``a IA nunca e a autoridade`` tambem se aplica a
        quando o run para).

        O teto PRINCIPAL continua sendo ``cfg.max_steps`` - isso nao muda,
        e nunca e o Supervisor (LLM) quem decide a extensao. A UNICA
        extensao concedida e para deixar a barreira de verificacao forcada
        da Fase 29 (``_accept_done``) terminar o que ja comecou: se o teto
        foi atingido mas ainda existe achado que nunca passou por nenhuma
        tentativa de verificacao, o controller concede ate
        ``cfg.max_steps_verify_extension`` passos extras - NUNCA para
        exploracao nova - para nao descartar um achado que estava a UM
        passo de ser confirmado/descartado por evidencia so porque o
        orcamento normal acabou no momento errado. Esgotada a extensao (ou
        quando nao ha mais achado pendente de verificar), o run encerra de
        qualquer forma - nunca cresce sem limite.
        """
        if self.state.steps_done < self.cfg.max_steps:
            return False
        unverified = any(
            f.status != "confirmado" and f.id not in self._verified_ids
            for f in self.state.findings)
        if unverified:
            if self._verify_extension_used >= self.cfg.max_steps_verify_extension:
                return True
            self._verify_extension_used += 1
            return False
        # Achado da auditoria (2026-11-27): nao ha mais nada pendente de
        # VERIFICAR, mas pode haver achado JA confirmado que o run ainda nao
        # tentou aprofundar (Supervisor nao chamou 'done'). Mesma logica da
        # extensao de verificacao, pool proprio e tambem bounded.
        confirmed_pending = any(
            f.status == "confirmado" for f in self.state.findings)
        if confirmed_pending and not self.state.done:
            if self._exploit_extension_used < self.cfg.max_steps_exploit_extension:
                self._exploit_extension_used += 1
                return False
        return True

    # ------------------------------------------------------------------ #
    def run(self) -> RunState:
        console.print(f"[bold]run[/bold] {self.cfg.run_id} | alvo={self.cfg.targets}"
                      f" | modo={self.cfg.mode}")
        if len({(p, m) for p, m in self.role_meta.values()}) > 1:
            console.print(f"  [dim]papeis: {role_config.describe(self.role_meta)}[/dim]")
        else:
            console.print(f"  [dim]modelo: {self.cfg.provider}/{self.cfg.model}[/dim]")
        mode_hint = {
            "interactive": "voce aprovara comandos intrusivos quando solicitado",
            "auto": "comandos SAFE executam automaticamente; intrusivos exigem aprovacao" if not self.cfg.auto_yes
                    else "todos os comandos nao-bloqueados executam automaticamente (--yes)",
            "dry": "nenhum comando sera executado (somente plano)",
        }[self.cfg.mode]
        console.print(f"  {mode_hint} | Ctrl+C encerra com graca e gera relatorio")

        # Fase 23: fan-out concorrente so se aplica com --workers > 1 E
        # hitl_steps != 'item' - um portao HITL por ITEM nao combina com
        # reivindicacao concorrente de itens (ver _claim_phase_items);
        # nesse caso cai de volta pro loop sequencial, com aviso explicito
        # (nunca silencioso).
        self._fanout_active = self.cfg.workers > 1
        if self.cfg.workers > 1 and self.cfg.hitl_steps == "item":
            self._fanout_active = False
            console.print(
                "  [yellow]AVISO:[/yellow] --workers > 1 ignorado com "
                "--hitl-steps item (portao por item exige aprovacao "
                "individual - incompativel com execucao concorrente); "
                "rodando sequencial.")
        elif self._fanout_active:
            console.print(
                f"  [dim]--workers {self.cfg.workers}: ate "
                f"{self.cfg.workers} itens do checklist executam em "
                "paralelo dentro da MESMA fase (Guard/HITL continua por "
                "item).[/dim]")

        # Fase 6: rehidrata sessoes persistidas (state.json) no store de execucao
        # para que http_request/dir_fuzz reusem cookies sem novo login.
        n_sessions = SESSION.hydrate(self.state.graph.sessions)
        if n_sessions:
            console.print(f"  [dim]sessoes reidratadas do grafo: {n_sessions}[/dim]")

        # Fase 22: --session-cookies (sessao ja autenticada, capturada
        # manualmente pelo operador). Nunca imprime/audita VALORES de
        # cookie - so contagem e origens.
        raw_sc = (self.cfg.session_cookies or "").strip()
        if raw_sc:
            try:
                parsed_sc = load_session_cookies(raw_sc)
            except ValueError as e:
                console.print(
                    f"[bold yellow]AVISO:[/bold yellow] --session-cookies "
                    f"ignorado: {e}")
            else:
                n_sc = SESSION.hydrate(parsed_sc)
                origins_sc = sorted(parsed_sc.keys())
                console.print(
                    f"  [dim]--session-cookies carregado: {n_sc} "
                    f"origem(ns) pre-autenticada(s) "
                    f"({', '.join(origins_sc) or '-'}) - valores de "
                    f"cookie nao sao exibidos aqui.[/dim]")
                self.audit.log("session_cookies_loaded", origins=origins_sc,
                               count=n_sc)

        try:
            while not self._budget_exhausted() and not self.state.done:
                # P2.1: qualquer edicao do scope.yaml durante o run e auditada
                # (antes e depois do passo, para pegar mudancas em comando longo).
                self._poll_scope_changes()
                if Guard.check_kill_switch(self.run_dir):
                    self.state.stop_reason = "kill switch acionado (arquivo kill.flag)"
                    self.audit.lifecycle("kill switch")
                    console.print("[red]KILL SWITCH acionado - encerrando[/red]")
                    break
                if self._fanout_active:
                    self._step_fanout()
                else:
                    self._step()
                self._poll_scope_changes()
        except KeyboardInterrupt:
            console.print("\n[yellow]interrompido pelo operador (Ctrl+C)[/yellow]")
            self.state.stop_reason = "interrompido pelo operador (Ctrl+C)"
            self.audit.lifecycle("interrompido pelo operador")

        if not self.state.done and not self.state.stop_reason:
            extra_verify = (
                f" (+{self._verify_extension_used} passo(s) extra "
                "concedido(s) para tentar terminar verificacao pendente)"
                if self._verify_extension_used else "")
            extra_exploit = (
                f" (+{self._exploit_extension_used} passo(s) extra "
                "concedido(s) para tentar aprofundar achado ja confirmado)"
                if self._exploit_extension_used else "")
            self.state.stop_reason = (
                f"limite de passos ({self.cfg.max_steps}) atingido"
                f"{extra_verify}{extra_exploit}")

        # sintese de achados ao final (se ainda nao houve update_findings tardio)
        self._synthesize(force=False)
        self.state.done = True
        self.state.save(self._state_path())
        if self._synth_degraded:
            console.print(
                f"[yellow]ATENCAO: {self._synth_degraded} sintese(s) com parsing "
                f"degradado neste run - os achados podem estar SUBESTIMADOS "
                f"(ver evento synth_parse_degraded no audit.jsonl)[/yellow]")
        self._finalize_box_mode()
        # Fase 14 / P3.1: fixa o score de confianca no estado e na trilha antes
        # de encerrar, para o relatorio (e a reconferencia posterior) partirem
        # dos mesmos numeros gravados no run.
        self._refresh_confidence()
        self._audit_confidence(step_no=self.state.steps_done)
        self.state.save(self._state_path())
        self.audit.lifecycle("run finalizado", stop_reason=self.state.stop_reason,
                             findings=len(self.state.findings),
                             synth_parse_degraded=self._synth_degraded,
                             box_mode=self.state.box_mode or "(nao informado)",
                             box_mode_source=self.state.box_mode_source or "")
        return self.state

    # ---------------- Fase 10: validacao humana (HITL) ---------------- #
    def _hitl_active(self) -> bool:
        return bool(self.state.pentest_type) and self.cfg.hitl_steps != "off"

    def _current_item(self, phase: str):
        """Primeiro item do checklist nao finalizado da fase (ou None)."""
        for c in self.state.checklist:
            if c.get("phase") == phase and c.get("status") in (
                    "pendente", "em_progresso"):
                return c
        return None

    def _set_item_status(self, item_id: str, status: str,
                         approved: Optional[bool] = None):
        for c in self.state.checklist:
            if c.get("id") == item_id:
                c["status"] = status
                if approved is not None:
                    c["approved"] = bool(approved)
                return c
        return None

    def _activate_phase_items(self, phase: str) -> None:
        for c in self.state.checklist:
            if c.get("phase") == phase and c.get("status") == "pendente":
                c["status"] = "em_progresso"

    def _advance_item(self, phase: str) -> None:
        """Marca o item corrente da fase como concluido (1 passo = 1 item)."""
        if not self.engagement:
            return
        cur = self._current_item(phase)
        if not cur:
            return
        self._set_item_status(cur["id"], "concluido", approved=True)
        self.state.current_item = ""

    def _advance_item_by_id(self, item_id: str) -> None:
        """Fase 23: variante de ``_advance_item`` para o fan-out
        concorrente, onde cada worker ja sabe EXATAMENTE qual item
        reivindicou (``_current_item`` seria ambiguo com varios itens
        'em_progresso' ao mesmo tempo na mesma fase)."""
        if not item_id:
            return
        self._set_item_status(item_id, "concluido", approved=True)

    def _stdin_gate(self, kind: str, key: str, what: str) -> bool:
        """Portao interativo HITL pelo stdin (nao-interativo -> auto-aprova)."""
        try:
            print()
            print(f"  [VALIDACAO HUMANA] {what}")
            ans = input("  aprovar e seguir? [s/N] ").strip().lower()
        except (EOFError, OSError):
            self.audit.log("hitl_gate", kind=kind, key=key, approved=True,
                           auto_no_stdin=True)
            return True
        return ans in ("s", "sim", "y", "yes")

    def _ask_gate(self, kind: str, key: str, what: str) -> bool:
        if self._approver is not None:
            try:
                return bool(self._approver(kind, key, what))
            except Exception as e:
                self.audit.log("hitl_gate_error", kind=kind, key=key,
                               error=str(e))
                return False
        return self._stdin_gate(kind, key, what)

    def _maybe_gate(self, step_no: int, phase: str, objective: str) -> bool:
        """Portao de validacao humana antes de cada etapa importante.

        Modos:
          - `phase` (default): portao ao iniciar cada fase E antes de itens
            marcados como `gate` (ex.: exploracao, credenciais, injecao).
          - `item`: portao antes de TODO item do checklist.
          - `off`: sem portoes.
        Retorna True se o passo pode prosseguir; False se recusado (passo pulado).
        """
        if not self._hitl_active():
            return True

        # fase recusada anteriormente: nao repete a pergunta nem executa
        if phase in self._denied_phases:
            self.audit.log("hitl_gate_skip", step=step_no, kind="fase", key=phase,
                           reason="fase recusada anteriormente")
            self.state.add_history(step_no, phase, objective, "(gate HITL)",
                                   "gate_recusado",
                                   f"fase '{phase}' recusada pelo operador")
            self._noop_streak += 1
            return False

        gates = []
        if phase not in self._entered_phases:
            gates.append(("fase", phase, f"iniciar a fase '{phase}'"))
        item = self._current_item(phase)
        if item is not None:
            need = self.cfg.hitl_steps == "item" or bool(item.get("gate"))
            if need and item.get("id") not in self._gated_items:
                gates.append(("item", item["id"],
                              f"executar item {item['id']}: {item.get('title')}"))
        if not gates:
            return True

        self.state.current_item = item["id"] if item else ""
        for kind, key, what in gates:
            approved = self._ask_gate(kind, key, what)
            self.state.gates.append({
                "step": step_no, "kind": kind, "key": key, "what": what,
                "approved": approved, "ts": now_iso(),
            })
            self.audit.log("hitl_gate", step=step_no, kind=kind, key=key,
                           what=what, approved=approved)
            if approved:
                continue
            console.print(f"  [yellow]HITL[/yellow] recusado: {what}")
            if kind == "fase":
                self._denied_phases.add(key)
            else:
                self._gated_items.add(key)
                self._set_item_status(key, "pulado", approved=False)
            self.state.add_history(step_no, phase, objective, "(gate HITL)",
                                   "gate_recusado", f"{kind}:{key} recusado")
            self._noop_streak += 1
            self.state.save(self._state_path())
            return False

        # todas as aprovacoes concedidas -> libera fase e itens
        if phase not in self._entered_phases:
            for p in list(self._entered_phases):
                if p == phase:
                    continue
                for c in self.state.checklist:
                    if c.get("phase") == p and c.get("status") == "em_progresso":
                        c["status"] = "concluido"
            self._entered_phases.add(phase)
            self._approved_phases.add(phase)
            self._activate_phase_items(phase)
        for kind, key, _what in gates:
            if kind == "item":
                self._gated_items.add(key)
                self._set_item_status(key, "em_progresso", approved=True)
        self.state.save(self._state_path())
        return True

    # ------------------------------------------------------------------ #
    def _accept_done(self, step_no: int) -> None:
        """Fase 24: barreira deterministica antes de aceitar 'done' do Supervisor.

        A IA nunca e a autoridade final sobre o encerramento do run: se
        existe algum achado que AINDA NAO passou por nenhuma tentativa de
        verificacao (``self._verified_ids``), o controller FORCA a fase
        'verify' - sujeita ao MESMO portao HITL de qualquer outra fase -
        antes de permitir o encerramento. So aceita 'done' sem verificar
        quando nao ha achado pendente de verificacao OU quando o operador
        recusa explicitamente a fase 'verify' (decisao humana sempre
        prevalece sobre a vontade do Supervisor de parar).

        Isto e deterministico (nao depende do Supervisor "lembrar" de pedir
        verify) e e exatamente o tipo de controle que falta quando um agente
        reporta "done" com achados candidatos nunca confirmados nem
        descartados por evidencia.
        """
        unverified = [f for f in self.state.findings
                     if f.status != "confirmado" and f.id not in self._verified_ids]
        if unverified and "verify" not in self._denied_phases:
            console.print(
                f"  [cyan]controller:[/cyan] {len(unverified)} achado(s) ainda "
                "nao verificado(s) - forcando fase 'verify' antes de aceitar "
                "'done' (a IA nunca e a autoridade final sobre o encerramento)")
            self.audit.log("controller_forca_verify", step=step_no,
                           pendentes=len(unverified))
            if self._maybe_gate(step_no, "verify",
                                "verificacao final forcada pelo controller"):
                self._verify_findings(step_no)
            else:
                self.state.done = True
                self.state.stop_reason = (
                    "supervisor declarou conclusao; verificacao final "
                    "recusada pelo operador")
                self.state.steps_done = step_no
                self.state.save(self._state_path())
            return
        console.print("[bold cyan]supervisor: run concluido[/bold cyan]")
        self.state.done = True
        self.state.stop_reason = "supervisor declarou conclusao"

    # ------------------------------------------------------------------ #
    def _apply_retry_note(self, step_no: int, phase: str, objective: str) -> str:
        """Fase 25: retry estruturado por falha repetida na MESMA tarefa.

        Mantem um contador por ``(fase, prefixo do objetivo)``: na 1a falha
        pede so para tentar outra estrategia (comportamento pre-existente);
        na 2a, consulta a biblioteca de tecnicas (Fase 27,
        ``pentagent.knowledge.techniques`` - deterministica e offline) por
        uma variante CONCRETA ainda nao tentada para a classe de
        vulnerabilidade reconhecida no objetivo/historico recente, e so cai
        de volta no pedido generico de "tente uma variante diferente" quando
        a categoria nao e reconhecida ou todas as variantes conhecidas ja
        foram tentadas; na 3a+, instrui a ABANDONAR a tecnica/alvo atual
        (categoria de vulnerabilidade diferente, ou ``done``) e registra a
        escalada em auditoria - evita o agente martelar o mesmo payload
        indefinidamente ate o orcamento de passos acabar.
        """
        retry_key = f"{phase}:{objective[:40]}"
        last = self.state.history[-1] if self.state.history else None
        # Fase 29 (achado da auditoria de arquitetura, 2026-11-27): alem dos
        # status explicitos de falha, uma ferramenta de RECON que roda com
        # SUCESSO ("ok") mas nao acha nada util tambem merece uma nota de
        # retry - sem isso, "nenhum caminho encontrado" nunca disparava
        # nenhuma sugestao (so falha/timeout/bloqueado/recusado disparavam),
        # e o agente repetia a mesma ferramenta/abordagem indefinidamente.
        last_status = last.get("status") if last else None
        last_is_zero_result = bool(last) and failure_playbooks.is_zero_result_signal(
            last_status or "", last.get("command", ""), last.get("digest", ""))
        if last and last.get("objective", "").startswith(objective[:40]) \
                and (last_status in ("falha", "timeout", "bloqueado", "recusado")
                    or last_is_zero_result):
            streak = self._failure_streak.get(retry_key, 0) + 1
            self._failure_streak[retry_key] = streak
            tried_blob = " ".join(
                f"{h.get('objective', '')} {h.get('command', '')}"
                for h in self.state.history[-6:])
            category = technique_library.resolve_category(
                objective + " " + tried_blob)
            # Categoria de VULNERABILIDADE (technique_library) tem prioridade
            # quando casa - e mais especifica que a de FALHA DE FERRAMENTA.
            # So consulta failure_playbooks quando nao ha categoria de
            # vulnerabilidade reconhecida no objetivo/historico.
            failure_category = None if category else (
                failure_playbooks.resolve_failure_category(
                    last_status or "", last.get("command", "") if last else "",
                    last.get("digest", "") if last else ""))
            if streak >= 3:
                objective += (
                    " (NOTA DO CONTROLLER: 3+ falhas seguidas nesta mesma "
                    "abordagem - NAO repita a mesma tecnica/payload. Mude de "
                    "categoria de vulnerabilidade ou de alvo, ou declare done "
                    "se o escopo estiver esgotado.)")
                self.audit.log("retry_escalation", step=step_no, task=retry_key,
                               streak=streak, categoria=category or "",
                               categoria_falha=failure_category or "")
            elif streak == 2:
                suggestion = (technique_library.next_variant(category, tried_blob)
                             if category else None)
                if not suggestion and failure_category:
                    suggestion = failure_playbooks.next_action(
                        failure_category, tried_blob)
                if suggestion:
                    if category:
                        # mantem a redacao historica (Fase 25/27) byte-a-byte
                        # quando a sugestao vem da biblioteca de VARIANTES de
                        # vulnerabilidade - so a nova categoria de FALHA DE
                        # FERRAMENTA usa a redacao "variante/acao" abaixo.
                        objective += (
                            f" (NOTA: 2 falhas seguidas; tente especificamente "
                            f"esta variante de {category} ainda nao usada: "
                            f"{suggestion})")
                    else:
                        rotulo = failure_playbooks.category_label(failure_category)
                        objective += (
                            f" (NOTA: 2 falhas seguidas; tente especificamente "
                            f"esta acao de recuperacao ({rotulo}) ainda nao "
                            f"usada: {suggestion})")
                else:
                    objective += (
                        " (NOTA: 2 falhas seguidas; tente uma VARIANTE "
                        "CONCRETA diferente do payload/comando anterior, "
                        "nao apenas reformule o texto.)")
            else:
                objective += (
                    " (NOTA: abordagem anterior falhou; proponha outra "
                    "estrategia ou done)")
        else:
            self._failure_streak.pop(retry_key, None)
        return objective

    # ------------------------------------------------------------------ #
    def _steering_note(self) -> str:
        """Diretivas de steering pendentes (Fase 66) como texto PRO PROMPT
        do Supervisor. Nunca executa nada sozinha - so soma contexto, igual
        a _apply_retry_note/_skills_summary. O comando que o Supervisor
        acabar escolhendo ainda passa pelo MESMO Guard/Scope/HITL de
        sempre, entao uma diretiva pedindo algo fora de escopo e registrada
        normalmente aqui mas simplesmente nao produz nenhuma acao quando o
        Guard rejeitar o que o Supervisor propuser a partir dela."""
        if self._steering is None:
            return ""
        try:
            directives = self._steering.poll()
        except Exception:
            return ""
        if not directives:
            return ""
        lines = ["DIRETIVA DO OPERADOR (prioridade alta para a PROXIMA "
                "escolha de tarefa - NAO expande escopo nem aprova nada "
                "sozinha; o Guard/HITL continua validando normalmente "
                "qualquer comando que resultar disso):"]
        for d in directives:
            text = str(d.get("text", "")).strip()
            if not text:
                continue
            lines.append(f"  - {text}")
            self.audit.log(
                "steering_directive_applied", text=text,
                author=str(d.get("author", "")),
                directive_id=str(d.get("id", "")))
        return "\n".join(lines) if len(lines) > 1 else ""

    # ------------------------------------------------------------------ #
    def _apply_external_ingest(self) -> None:
        """Consome capturas HTTP externas pendentes (Fase 69 - fundacao de
        proxy/extensao) e tenta promove-las pro TargetGraph. AO CONTRARIO
        de _steering_note (que so soma texto ao prompt), isto MUTA o grafo
        diretamente - mas cada captura passa primeiro pelo MESMO
        Scope/denylist de qualquer comando nativo
        (pentagent.knowledge.external_ingest.ingest_external_http). Toda
        captura e auditada, aceita ou nao - nunca descartada em silencio."""
        if self._external_ingest is None:
            return
        try:
            captures = self._external_ingest.poll()
        except Exception:
            return
        if not captures:
            return
        from pentagent.knowledge.external_ingest import ingest_external_http
        for c in captures:
            url = str(c.get("url", "")).strip()
            if not url:
                continue
            result = ingest_external_http(
                self.state.graph, self.scope, url,
                status=c.get("status"),
                method=str(c.get("method") or "GET"),
                source=str(c.get("author") or "captura-externa"))
            if result.get("accepted"):
                self.audit.log("external_ingest_accepted", url=url,
                               host=result.get("host", ""),
                               endpoints=result.get("endpoints", 0),
                               author=str(c.get("author", "")),
                               capture_id=str(c.get("id", "")))
            else:
                self.audit.log("external_ingest_rejected", url=url,
                               reason=result.get("reason", ""),
                               host=result.get("host", ""),
                               author=str(c.get("author", "")),
                               capture_id=str(c.get("id", "")),
                               severity="warning")

    def _step(self) -> None:
        step_no = self.state.steps_done + 1
        projection = self.state.project()

        # stall guard: supervisor sem progresso repetido -> controller assume
        if self._noop_streak >= 3:
            self._controller_fallback(step_no)
            return

        # ---------------- SUPERVISOR ---------------- #
        sup_prompt = projection + "\n\n" + catalog_text()
        self._apply_external_ingest()
        _steer_note = self._steering_note()
        if _steer_note:
            sup_prompt += "\n\n" + _steer_note
        # Skills (modo on): o Supervisor recebe apenas o RESUMO do catalogo
        # (id/categoria/fases/ferramentas) - nunca o corpo - e pode pedir apoio
        # metodologico. O controller valida o pedido contra o Registry
        # (habilitada + compativel + teto) antes de qualquer coisa.
        _skills_sum = self._skills_summary()
        if _skills_sum:
            sup_prompt += "\n\n" + _skills_sum
        if self._noop_streak:
            sup_prompt += (
                "\n\nNOTA DO CONTROLLER: " + str(self._noop_streak)
                + " decisao(oes) update_findings sem novos achados. NAO repita "
                "update_findings. Escolha UMA tarefa concreta (action=task) "
                "executavel com uma ferramenta do catalogo, ou done se nao ha "
                "mais o que fazer."
            )
        sup_prov, sup_model = self.role_meta["supervisor"]
        try:
            sup_raw = self.clients["supervisor"].chat(
                self._skills_system(SUPERVISOR_SYSTEM), sup_prompt)
            self._record_llm("supervisor", sup_prov, sup_model, sup_prompt,
                             self.clients["supervisor"])
        except Exception as e:
            console.print(f"[red]falha no supervisor: {e}[/red]")
            self.state.stop_reason = f"erro no provedor LLM: {e}"
            self.state.done = True
            return
        decision = parse_decision(sup_raw)
        write_transcript(self.run_dir, f"{step_no}-supervisor",
                         f"SUPERVISOR decidiu: {decision.action}", sup_raw)
        self.audit.log("supervisor_decision", step=step_no, action=decision.action,
                       phase=decision.phase, objective=decision.objective,
                       skills_pedidas=list(getattr(decision, "skills", []) or []),
                       skill_categoria=str(getattr(decision, "skill_category", "") or ""))

        if decision.action == "done":
            self._accept_done(step_no)
            return
        if decision.action == "update_findings":
            before = (len(self.state.findings), len(self.state.history))
            self._synthesize(force=True)
            after = (len(self.state.findings), len(self.state.history))
            if after == before:
                self._noop_streak += 1
                console.print(
                    f"  [yellow]aviso:[/yellow] update_findings sem novos dados "
                    f"(streak {self._noop_streak})")
            else:
                self._noop_streak = 0
            self.state.steps_done = step_no
            self.state.save(self._state_path())
            return
        self._noop_streak = 0

        phase, objective = decision.phase, decision.objective
        if phase not in PHASES:
            phase = "recon"
        if not objective:
            objective = f"continuar fase {phase}"
        if self.cfg.focus_phase and phase != self.cfg.focus_phase:
            console.print(f"  [dim]tarefa fora do foco ({phase}) ignorada[/dim]")
            self.state.steps_done = step_no
            return

        # 2026-10-21: identidade da TAREFA para a aprovacao HITL por tarefa
        # (ver secao GUARD abaixo). Capturada ANTES da nota de retry abaixo
        # de proposito: aquela nota so existe para o PROMPT do executor (pede
        # pra IA tentar outra abordagem apos uma falha) e muda o texto do
        # objetivo a cada falha - se task_key usasse esse texto, um unico
        # objetivo aprovado por 't' deixaria de ser reconhecido como "a mesma
        # tarefa" so porque o comando anterior falhou, forcando um novo
        # prompt sem necessidade.
        task_key = (phase, objective)

        # repeticao de tarefa que acabou de falhar -> nota para mudar abordagem
        objective = self._apply_retry_note(step_no, phase, objective)

        # ---------------- VALIDACAO HUMANA (HITL, Fase 10) -------- #
        if not self._maybe_gate(step_no, phase, objective):
            self.state.steps_done = step_no
            self.state.save(self._state_path())
            return

        self._execute_task(
            step_no, phase, objective, task_key,
            skills=list(getattr(decision, "skills", []) or []),
            skill_category=str(getattr(decision, "skill_category", "") or "").strip(),
        )


    # ------------------------------------------------------------------ #
    # ------------------------------------------------------------------ #
    def _claim_phase_items(self, phase: str, limit: int) -> list:
        """Fase 23: reivindica ate ``limit`` itens pendentes/em_progresso da
        MESMA fase que nenhum worker ja reivindicou, sob ``self._state_lock``
        (garante que dois workers nunca peguem o MESMO item). Pula qualquer
        item com ``gate=True`` que ainda nao tenha passado pelo portao HITL
        individual (``self._gated_items``) - so o item "atual" da fase e
        vetado por ``_maybe_gate`` antes deste metodo ser chamado; os demais
        itens gated ficam de fora do fan-out e so sao liberados um a um pelo
        caminho sequencial (nunca pulam o portao)."""
        with self._state_lock:
            claimable = [
                c for c in self.state.checklist
                if c.get("phase") == phase
                and c.get("status") in ("pendente", "em_progresso")
                and c.get("id") not in self._claimed_items
                and not (c.get("gate") and c.get("id") not in self._gated_items)
            ]
            claimed = claimable[:max(1, limit)]
            for c in claimed:
                self._claimed_items.add(c["id"])
                if c.get("status") == "pendente":
                    c["status"] = "em_progresso"
            return claimed

    # ------------------------------------------------------------------ #
    def _step_fanout(self) -> None:
        """Fase 23: variante concorrente de ``_step``.

        Inspirado no modelo planner+workers do ARTEX (um planejador decide o
        objetivo, N workers executam em paralelo), mas com uma diferenca
        deliberada e central: aqui cada worker continua passando pelo MESMO
        Guard individualmente, e a concorrencia so acontece DEPOIS do portao
        HITL da fase ja ter sido aprovado (``_maybe_gate``) - nunca antes, e
        nunca pra itens com portao proprio ainda nao liberado (ver
        ``_claim_phase_items``). E exatamente o tipo de autonomia-sem-controle
        que o FLASH do FBI sobre o ARTEX apontou como problema que este
        projeto NAO quer reproduzir.

        Uma UNICA chamada ao Supervisor decide a fase/objetivo da leva (igual
        ao `_step` sequencial). Se houver 2+ itens do checklist reivindicaveis
        nessa fase, eles sao executados em paralelo (``cfg.workers`` workers);
        caso contrario (fase sem checklist, so 1 item disponivel, ou decisao
        done/update_findings) o comportamento e equivalente ao `_step`
        sequencial, sem nenhuma chamada extra ao LLM.
        """
        step_no = self.state.steps_done + 1
        projection = self.state.project()

        if self._noop_streak >= 3:
            self._controller_fallback(step_no)
            return

        sup_prompt = projection + "\n\n" + catalog_text()
        _skills_sum = self._skills_summary()
        if _skills_sum:
            sup_prompt += "\n\n" + _skills_sum
        if self._noop_streak:
            sup_prompt += (
                "\n\nNOTA DO CONTROLLER: " + str(self._noop_streak)
                + " decisao(oes) update_findings sem novos achados. NAO repita "
                "update_findings. Escolha UMA tarefa concreta (action=task) "
                "executavel com uma ferramenta do catalogo, ou done se nao ha "
                "mais o que fazer."
            )
        sup_prov, sup_model = self.role_meta["supervisor"]
        try:
            sup_raw = self.clients["supervisor"].chat(
                self._skills_system(SUPERVISOR_SYSTEM), sup_prompt)
            self._record_llm("supervisor", sup_prov, sup_model, sup_prompt,
                             self.clients["supervisor"])
        except Exception as e:
            console.print(f"[red]falha no supervisor: {e}[/red]")
            self.state.stop_reason = f"erro no provedor LLM: {e}"
            self.state.done = True
            return
        decision = parse_decision(sup_raw)
        write_transcript(self.run_dir, f"{step_no}-supervisor",
                         f"SUPERVISOR decidiu: {decision.action}", sup_raw)
        self.audit.log("supervisor_decision", step=step_no, action=decision.action,
                       phase=decision.phase, objective=decision.objective,
                       skills_pedidas=list(getattr(decision, "skills", []) or []),
                       skill_categoria=str(getattr(decision, "skill_category", "") or ""))

        if decision.action == "done":
            self._accept_done(step_no)
            return
        if decision.action == "update_findings":
            before = (len(self.state.findings), len(self.state.history))
            self._synthesize(force=True)
            after = (len(self.state.findings), len(self.state.history))
            if after == before:
                self._noop_streak += 1
                console.print(
                    f"  [yellow]aviso:[/yellow] update_findings sem novos dados "
                    f"(streak {self._noop_streak})")
            else:
                self._noop_streak = 0
            self.state.steps_done = step_no
            self.state.save(self._state_path())
            return
        self._noop_streak = 0

        phase, objective = decision.phase, decision.objective
        if phase not in PHASES:
            phase = "recon"
        if not objective:
            objective = f"continuar fase {phase}"
        if self.cfg.focus_phase and phase != self.cfg.focus_phase:
            console.print(f"  [dim]tarefa fora do foco ({phase}) ignorada[/dim]")
            self.state.steps_done = step_no
            return

        task_key = (phase, objective)
        objective = self._apply_retry_note(step_no, phase, objective)

        if not self._maybe_gate(step_no, phase, objective):
            self.state.steps_done = step_no
            self.state.save(self._state_path())
            return

        skills = list(getattr(decision, "skills", []) or [])
        skill_category = str(getattr(decision, "skill_category", "") or "").strip()

        claimed = self._claim_phase_items(phase, self.cfg.workers)
        if len(claimed) < 2:
            # sem fan-out real possivel nesta leva (sem engajamento/checklist,
            # so 1 item disponivel, ou os demais ainda gated) - mesmo caminho
            # do `_step` sequencial, sem round-trip extra ao supervisor. Se um
            # unico item ja foi reivindicado acima, `_execute_task` (via
            # `_current_item`/`_advance_item`) converge pro mesmo item.
            self._execute_task(step_no, phase, objective, task_key,
                               skills=skills, skill_category=skill_category)
            return

        console.print(
            f"  [dim]fan-out: {len(claimed)} itens concorrentes na fase "
            f"'{phase}' (--workers {self.cfg.workers})[/dim]")

        with self._state_lock:
            step_numbers = []
            for _ in claimed:
                self.state.steps_done += 1
                step_numbers.append(self.state.steps_done)

        def _worker(item: dict, item_step_no: int) -> None:
            item_objective = f"{objective} (item {item.get('id')}: {item.get('title')})"
            item_task_key = (phase, item_objective)
            self._execute_task(item_step_no, phase, item_objective, item_task_key,
                               item_id=item.get("id", ""),
                               skills=skills, skill_category=skill_category)

        with _cf.ThreadPoolExecutor(max_workers=len(claimed)) as pool:
            futs = [pool.submit(_worker, item, sn)
                    for item, sn in zip(claimed, step_numbers)]
            for fut in futs:
                fut.result()

    def _execute_task(self, step_no: int, phase: str, objective: str,
                      task_key, item_id: str = "",
                      skills: list = None, skill_category: str = "") -> None:
        """Corpo de UMA tarefa (skills -> executor -> guard -> execucao).

        Fase 23: extraido de ``_step`` para ser reutilizavel tanto pelo loop
        sequencial legado (``item_id=""``, 1 chamada por vez - comportamento
        BYTE A BYTE idem ao antigo ``_step``) quanto pelo fan-out concorrente
        (``_step_fanout``, ``item_id`` = id do item do checklist reivindicado
        por este worker).

        Paralelismo seguro: as mutacoes de ``self.state``/aprovacao HITL
        ficam dentro de ``self._state_lock`` (serializadas); as DUAS partes
        lentas - a chamada ao LLM executor e o despacho do comando - ficam
        DE PROPOSITO fora do lock, porque e ai que esta o ganho real de
        velocidade quando varios workers rodam ao mesmo tempo. O Guard e a
        decisao de aprovacao continuam sob lock: nunca faz sentido dois
        workers disputarem o MESMO prompt de aprovacao no stdin ao mesmo
        tempo, e a politica de risco precisa ver o estado mais recente
        (``self._task_approved``/``self.approve_all_caution``).
        """
        with self._state_lock:
            # ---------------- VERIFICACAO (Fase 2) ---------------- #
            if phase == "verify" and self.state.findings:
                self._verify_findings(step_no)
                return

            # ---------------- SKILLS (selecao deterministica do passo) ---- #
            # A selecao ocorre ANTES do executor e depois do portao HITL: o
            # material consultivo entra delimitado no prompt, e o pedido
            # explicito do Supervisor (skills/skill_category) e validado pelo
            # Registry (habilitada + compativel + teto por passo). Skill nao
            # amplia escopo nem autoriza ferramenta - quem decide isso segue
            # sendo o Guard.
            _skill_cat = (skill_category or "").strip()
            sel = self._skills_select(
                phase, request_text=objective, role="executor",
                skills=list(skills or []),
                categories=[_skill_cat] if _skill_cat else None)

            # ---------------- EXECUTOR (monta o prompt, AINDA sob lock) --- #
            exec_prompt = (
                f"ESTADO DO RUN:\n{self.state.project(phase=phase)}\n\n"
                f"TAREFA ATUAL:\n  fase: {phase}\n  objetivo: {objective}\n\n"
                f"{catalog_text()}\n\nProponha o comando para esta tarefa."
            )
            if self._creds_hint:
                exec_prompt += self._creds_hint
            exec_prompt = join_prompt(exec_prompt, self._skills_context(sel, "executor"))
            exec_prov, exec_model = self.role_meta["executor"]
            exec_client = self.clients["executor"]
            exec_system = self._skills_system(EXECUTOR_SYSTEM)

        # ---------------- EXECUTOR (chamada LLM, FORA do lock) --------- #
        try:
            exec_raw = exec_client.chat(exec_system, exec_prompt)
        except Exception as e:
            with self._state_lock:
                console.print(f"[red]falha no executor: {e}[/red]")
                self.state.add_history(step_no, phase, objective, "(sem comando)",
                                       "falha", str(e))
                self.state.steps_done = max(self.state.steps_done, step_no)
                self.state.save(self._state_path())
            return

        with self._state_lock:
            self._record_llm("executor", exec_prov, exec_model, exec_prompt,
                             exec_client)
            call = parse_call(exec_raw)

            # ------------- P-HARDEN1: desabilitar shell generico ------- #
            # `cmd <linha>` e o unico caminho que roda com shell=True (Guard
            # continua avaliando a string, mas regex contra sintaxe de shell
            # e evadivel - ver P-HARDEN2 abaixo). Em engajamentos de producao
            # o operador pode fechar essa porta via
            # PENTAGENT_DISABLE_SHELL_CMD=1, restringindo a execucao as
            # ferramentas tipadas/nativas com schema.
            if call.tool == "cmd" and os.getenv("PENTAGENT_DISABLE_SHELL_CMD"):
                console.print(
                    "  [red]BLOQUEADO[/red] ferramenta 'cmd' desabilitada "
                    "(PENTAGENT_DISABLE_SHELL_CMD ativo nesta configuracao)"
                )
                self.audit.log("tool_disabled", step=step_no, tool=call.tool,
                               command=call.command,
                               motivo="PENTAGENT_DISABLE_SHELL_CMD")
                self.state.add_history(step_no, phase, objective, call.command,
                                       "bloqueado",
                                       "cmd desabilitado por configuracao (producao)")
                self.state.steps_done = max(self.state.steps_done, step_no)
                self.state.save(self._state_path())
                return

            # ------------- FERRAMENTA TIPADA (Fase 3) ------------------ #
            # Se o executor propos uma chamada estruturada {tool, params}, os
            # argumentos sao validados contra o schema ANTES de montar o
            # comando.
            if call.tool in TYPED_TOOLS and call.params:
                try:
                    call.command = build_command(call.tool, call.params)
                    # Fase 14 / P1.3: monta tambem o ARGV para execucao SEM
                    # shell. A string canonica acima continua sendo a fonte
                    # de verdade para Guard/auditoria/politica de ruido; o
                    # argv e apenas o transporte de execucao (shell=False).
                    try:
                        spec = get_spec(call.tool)
                        call.argv = spec.argv(call.params) or [] if spec else []
                    except ToolValidationError as e:
                        console.print(f"  [yellow]argv invalido:[/yellow] {e}")
                        self.audit.log("tool_invalid", step=step_no, tool=call.tool,
                                       error=str(e))
                        self.state.add_history(step_no, phase, objective,
                                               "(tool invalida)", "falha",
                                               f"schema: {e}")
                        self.state.steps_done = max(self.state.steps_done, step_no)
                        self.state.save(self._state_path())
                        return
                except ToolValidationError as e:
                    console.print(f"  [yellow]tool invalida:[/yellow] {e}")
                    self.audit.log("tool_invalid", step=step_no, tool=call.tool,
                                   error=str(e))
                    self.state.add_history(step_no, phase, objective,
                                           "(tool invalida)", "falha", f"schema: {e}")
                    self.state.steps_done = max(self.state.steps_done, step_no)
                    self.state.save(self._state_path())
                    return

            write_transcript(self.run_dir, f"{step_no}-executor",
                             f"EXECUTOR: {call.tool}", exec_raw)
            self.audit.command_generated(step_no, call.tool, call.command, objective)

            if call.tool == "none" or not call.command:
                console.print(f"  [dim]executor nao propoe comando: {call.rationale}[/dim]")
                self.state.add_history(step_no, phase, objective, "(sem comando)",
                                       "sem_proposta", call.rationale)
                self.state.steps_done = max(self.state.steps_done, step_no)
                self.state.save(self._state_path())
                return

            # ---------------- GUARD ---------------- #
            g = self.guard.evaluate(call.command)
            approved = False
            if g.verdict == BLOCKED:
                approved = False
            elif self.cfg.mode == "dry":
                # em dry nada executa: apenas registra o plano proposto
                g.verdict = "DRY"
                g.reason = g.reason + " | modo dry: execucao suprimida"
            elif (g.verdict == CAUTION and not self.approve_all_caution
                  and self._effective_caution_policy(call.tool) == "ask"
                  and self._task_approved == task_key
                  and self._task_approval_reuses < self.cfg.task_approval_max_reuse):
                # 2026-10-21: operador ja aprovou esta TAREFA (fase+objetivo)
                # com 't' - reaproveita sem perguntar de novo, mas deixa isso
                # explicito na auditoria (nunca e um bypass silencioso).
                approved = True
                self._task_approval_reuses += 1
                self.audit.log("task_approval_reused", step=step_no, phase=phase,
                               objective=objective, command=call.command,
                               reuses=self._task_approval_reuses,
                               teto=self.cfg.task_approval_max_reuse)
            else:
                if (g.verdict == CAUTION and self._task_approved == task_key
                        and self._task_approval_reuses >= self.cfg.task_approval_max_reuse):
                    console.print(
                        f"  [yellow]teto de reuso da aprovacao por tarefa atingido "
                        f"({self.cfg.task_approval_max_reuse}) - perguntando de novo[/yellow]"
                    )
                    self.audit.log("task_approval_teto_atingido", step=step_no,
                                   phase=phase, objective=objective,
                                   teto=self.cfg.task_approval_max_reuse)
                    self._task_approved = None
                    self._task_approval_reuses = 0
                scope_sink: list = []
                approved = Guard.request_approval(
                    call.command, g,
                    {"safe": "auto",
                     "caution": self._effective_caution_policy(call.tool),
                     "blocked": "never"},
                    noise=noise_of(call.command),
                    scope_sink=scope_sink,
                )
                granted_scope = scope_sink[0] if scope_sink else ""
                if granted_scope == "run":
                    self.approve_all_caution = True
                    self.audit.log("task_approval_granted", step=step_no,
                                   phase=phase, objective=objective, scope="run",
                                   command=call.command)
                elif granted_scope == "task":
                    self._task_approved = task_key
                    self._task_approval_reuses = 0
                    self.audit.log("task_approval_granted", step=step_no,
                                   phase=phase, objective=objective, scope="task",
                                   command=call.command)

            self.audit.guard(step_no, call.command, g.verdict, g.reason, approved)

            if self.cfg.mode == "dry" and g.verdict not in (BLOCKED,):
                console.print(f"  [cyan]dry[/cyan] | {call.command}")
                self.state.add_history(step_no, phase, objective, call.command,
                                       "dry_run", g.reason)
                self.state.steps_done = max(self.state.steps_done, step_no)
                self.state.save(self._state_path())
                return

            if not approved:
                label = {"blocked": "[red]BLOQUEADO[/red]", "caution": "[yellow]recusado[/yellow]"}.get(
                    g.verdict, "[yellow]recusado[/yellow]")
                console.print(f"  {label} pelo guard: {g.reason}")
                self.state.add_history(step_no, phase, objective, call.command,
                                       "bloqueado", f"guard: {g.reason}")
                self.state.steps_done = max(self.state.steps_done, step_no)
                self.state.save(self._state_path())
                return

        # ---------------- EXECUCAO (despacho, FORA do lock) ------------ #
        if g.verdict == CAUTION:
            console.print(f"  [yellow]executando (aprovado)[/yellow] {call.command}")
        else:
            console.print(f"  [dim]executando[/dim] {call.command}")

        result = dispatch(call.command, run_dir=self.run_dir,
                          timeout=self.cfg.timeout_cmd,
                          argv=(call.argv or None))

        with self._state_lock:
            # Fase 14 / P4: registra a fase junto ao comando executado para a
            # metrica de tempo agregar por fase/tarefa de forma deterministica.
            self.audit.executed(step_no, call.command, result.exit_code,
                                round(result.duration_s, 2), len(result.output),
                                phase=phase)
            write_transcript(self.run_dir, f"{step_no}-saida",
                             f"SAIDA: {call.command}", result.output[:8000])

            status = "ok"
            if getattr(result, "killed", False):
                # Fase 14 / P1.2: o kill switch matou um comando em voo.
                status = "morto (kill switch)"
                # Fase 15 / P1.2: reporta o tempo efetivo entre a deteccao da
                # flag de kill e o termino da arvore do processo
                # (kill_latency_s).
                self.audit.lifecycle("kill switch em comando em voo",
                                     step=step_no, command=call.command,
                                     kill_latency_s=getattr(result,
                                                            "kill_latency_s", 0.0))
            elif result.timed_out:
                status = "timeout"
            elif result.exit_code not in (0, None):
                status = "falha"
            console.print(
                f"  [green]ok[/green] ({result.duration_s:.1f}s, {len(result.output)}B)"
                if status == "ok" else f"  [yellow]{status}[/yellow] ({result.duration_s:.1f}s)"
            )

            self.state.add_history(step_no, phase, objective, call.command, status,
                                   result.output)
            self._ingest_graph(step_no, call.tool, call.command, result.output)
            if phase in self.state.phase_status:
                self.state.phase_status[phase] = "em_progresso"
            if status == "ok":
                if item_id:
                    self._advance_item_by_id(item_id)
                else:
                    self._advance_item(phase)
            self.state.steps_done = max(self.state.steps_done, step_no)
            self.state.save(self._state_path())

    # ------------------------------------------------------------------ #
    def _ingest_graph(self, step_no: int, tool: str, command: str,
                      output: str) -> dict:
        """Alimenta o grafo do alvo (Fase 4) com o resultado parseado.

        Nunca levanta excecao: falha de parse vira evento de auditoria e o
        run continua (memoria e best-effort).
        """
        try:
            parsed = parse_output(tool, output)
            added = self.state.graph.ingest(tool, parsed, command)
            if added:
                self.audit.log("graph_update", step=step_no, tool=tool,
                               command=command, **added)
            return added
        except Exception as e:
            self.audit.log("graph_error", step=step_no, tool=tool, error=str(e))
            return {}

    # ------------------------------------------------------------------ #
    def _controller_fallback(self, step_no: int) -> None:
        """Stall guard deterministico: o controller assume a tarefa.

        Disparado apos 3 ou mais decisoes consecutivas do supervisor sem
        progresso (p.ex. modelos pequenos que repetem update_findings).
        Executa uma tarefa padrao SAFE diretamente, sem chamada a LLM,
        garantindo que o run sempre produza observacao util.
        """
        self._noop_streak = 0
        target = self.state.targets[0] if self.state.targets else ""
        probed = any("http_probe" in str(h.get("command", ""))
                     for h in self.state.history)
        if not probed:
            phase = "recon"
            command = f"http_probe {target}".strip()
            objective = "tarefa padrao do controller: sondar o alvo (stall guard)"
        else:
            phase = "enumerate"
            command = f"dirfuzz {target}".strip()
            objective = "tarefa padrao do controller: mapear diretorios (stall guard)"
        console.print(f"  [yellow]stall guard[/yellow] controller assume: {command}")
        self.audit.log("controller_fallback", step=step_no, command=command,
                       reason="supervisor sem progresso (update_findings repetido)")

        g = self.guard.evaluate(command)
        self.audit.guard(step_no, command, g.verdict, g.reason, g.verdict == SAFE)
        if g.verdict != SAFE:
            console.print(f"  [red]stall guard bloqueado:[/red] {g.reason}")
            self.state.add_history(step_no, phase, objective, command,
                                   "bloqueado", f"guard: {g.reason}")
        elif self.cfg.mode == "dry":
            self.state.add_history(step_no, phase, objective, command,
                                   "dry_run",
                                   "modo dry: execucao suprimida (stall guard)")
            console.print(f"  [cyan]dry[/cyan] | {command}")
        else:
            result = dispatch(command, run_dir=self.run_dir,
                              timeout=self.cfg.timeout_cmd)
            self.audit.executed(step_no, command, result.exit_code,
                                round(result.duration_s, 2), len(result.output),
                                phase=phase)
            write_transcript(self.run_dir, f"{step_no}-saida",
                             f"SAIDA: {command}", result.output[:8000])
            status = "ok"
            if result.timed_out:
                status = "timeout"
            elif result.exit_code not in (0, None):
                status = "falha"
            console.print(
                f"  [green]ok[/green] ({result.duration_s:.1f}s, "
                f"{len(result.output)}B)"
                if status == "ok"
                else f"  [yellow]{status}[/yellow] ({result.duration_s:.1f}s)"
            )
            self.state.add_history(step_no, phase, objective, command, status,
                                   result.output)
            self._ingest_graph(step_no, command.split()[0], command,
                               result.output)
            if phase in self.state.phase_status:
                self.state.phase_status[phase] = "em_progresso"
        self.state.steps_done = step_no
        self.state.save(self._state_path())

    # ------------------------------------------------------------------ #
    def _effective_caution_policy(self, tool: str) -> str:
        """Fase 21: --yes GRANULAR por ferramenta (``--yes-tools``).

        Antes, ``--yes`` era tudo-ou-nada: desligava o HITL para TODO
        comando CAUTION do run inteiro. Agora, quando o operador passa
        ``--yes-tools``, ``--yes`` so aprova automaticamente as
        ferramentas listadas; qualquer outra ferramenta CAUTION continua
        pedindo aprovacao pela politica normal (ask/never). Sem
        ``--yes-tools``, o comportamento legado (tudo-ou-nada) e mantido.

        A aprovacao interativa 'a' (aprovar TODOS os caution do run, dada
        pelo PROPRIO operador durante o HITL) nao e escopada por
        ``--yes-tools`` - e uma escolha humana explicita feita em tempo
        real, diferente do bypass de linha de comando.
        """
        if self.approve_all_caution:
            return "auto"
        if self.cfg.auto_yes:
            if not self._auto_yes_tools or (tool or "").lower() in self._auto_yes_tools:
                return "auto"
        return self.risk_policy["caution"]

    # ------------------------------------------------------------------ #
    def _guarded_execute(self, step_no: int, command: str) -> dict:
        """Executa UM comando pelo mesmo caminho seguro do loop principal.

        Retorna {"status", "output", "ran", "reason", "command"}. Respeita o modo
        dry e a politica de risco/aprovacao. Usado pela verificacao pareada
        (Fase 2); o campo "command" acompanha o resultado para que a captura de
        evidencia (P2.3) registre o comando exato de cada lado do contraste.
        """
        g = self.guard.evaluate(command)
        if g.verdict == BLOCKED:
            self.audit.guard(step_no, command, g.verdict, g.reason, False)
            return {"status": "bloqueado", "output": f"guard: {g.reason}",
                    "ran": False, "reason": g.reason, "command": command}
        if self.cfg.mode == "dry":
            self.audit.guard(step_no, command, "DRY",
                             g.reason + " | modo dry: execucao suprimida", False)
            return {"status": "dry_run", "output": g.reason, "ran": False,
                    "reason": g.reason, "command": command}
        approved = Guard.request_approval(
            command, g,
            {"safe": "auto",
             "caution": self._effective_caution_policy(
                 parse_tool_call(command)[0]),
             "blocked": "never"},
            noise=noise_of(command),
        )
        self.audit.guard(step_no, command, g.verdict, g.reason, approved)
        if not approved:
            return {"status": "bloqueado", "output": f"guard: {g.reason}",
                    "ran": False, "reason": g.reason, "command": command}
        result = dispatch(command, run_dir=self.run_dir, timeout=self.cfg.timeout_cmd)
        # _guarded_execute e usado pela verificacao pareada (Fase 2) - fase `verify`.
        self.audit.executed(step_no, command, result.exit_code,
                            round(result.duration_s, 2), len(result.output),
                            phase="verify")
        write_transcript(self.run_dir, f"{step_no}-verify",
                         f"VERIFICACAO: {command}", result.output[:8000])
        status = "ok"
        if result.timed_out:
            status = "timeout"
        elif result.exit_code not in (0, None):
            status = "falha"
        return {"status": status, "output": result.output, "ran": True,
                "reason": "", "command": command}

    # ------------------------------------------------------------------ #
    def _verify_findings(self, step_no: int, max_findings: int = 3) -> None:
        """Fase 2: valida achados candidatos por evidencia pareada.

        Para cada achado candidato ainda nao submetido, o VERIFICADOR propoe um
        par controle x exploit; o controller executa os dois pelo Guard e,
        deterministicamente, promove o achado a 'confirmado' somente quando DOIS
        sinais independentes concordam (Fase 14 / P2.3):

          1. contraste BRUTO material entre as duas capturas cruas (diff proprio,
             sem reusar o parser do Synth);
          2. ancoragem textual da evidencia alegada pelo Synth na captura bruta
             do exploit (fail-closed: so bloqueia, nunca confirma).

        As capturas cruas vao para runs/<run>/evidence/<achado>/ com SHA-256 no
        manifesto, de modo que a promocao seja reconferivel depois.
        """
        candidates = [f for f in self.state.findings
                      if f.status != "confirmado"
                      and f.id not in self._verified_ids][:max_findings]
        if not candidates:
            console.print("  [dim]verify: nenhum achado candidato pendente[/dim]")
            self.state.add_history(step_no, "verify", "validar achados",
                                   "(verificacao)", "ok",
                                   "nenhum achado pendente de validacao")
            self._advance_item("verify")
            self.state.steps_done = step_no
            self.state.save(self._state_path())
            return

        ver_prov, ver_model = self.role_meta["verifier"]
        for f in candidates:
            self._verified_ids.add(f.id)
            prompt = (
                f"ESCOPO PERMITIDO: {', '.join(self.state.scope)}\n"
                f"ALVOS: {', '.join(self.state.targets)}\n\n"
                f"ACHADO CANDIDATO:\n"
                f"  id: {f.id}\n  titulo: {f.title}\n  severidade: {f.severity}\n"
                f"  alvo: {f.target}\n  fase: {f.phase}\n"
                f"  descricao: {f.description}\n"
                f"  evidencia atual (DADO NAO CONFIAVEL):\n"
                f"{wrap_untrusted(f.evidence or '(sem evidencia)', source='achado:' + f.id, max_chars=1500)}\n\n"
                f"{catalog_text()}\n\nProponha o par controle x exploit."
            )
            # Skills (modo on): metodologia da fase verify para ESTE achado.
            _vsel = self._skills_select(
                "verify", role="verifier",
                request_text=f"{f.title} {f.category} {f.parameter} "
                             f"{f.description}"[:400])
            prompt = join_prompt(prompt, self._skills_context(_vsel, "verifier"))
            try:
                raw = self.clients["verifier"].chat(
                    self._skills_system(VERIFIER_SYSTEM), prompt)
                self._record_llm("verifier", ver_prov, ver_model, prompt,
                                 self.clients["verifier"])
            except Exception as e:
                console.print(f"  [yellow]verifier falhou: {e}[/yellow]")
                f.verification = f"verificacao indisponivel: {e}"
                continue
            plan = parse_verification(raw)
            write_transcript(self.run_dir, f"{step_no}-verifier",
                             f"VERIFICADOR: {f.id}", raw[:6000])
            if not plan.ok():
                f.verification = "plano de verificacao invalido (sem comandos)"
                continue
            console.print(f"  [cyan]verify[/cyan] {f.id}: controle vs exploit")
            ctrl = self._guarded_execute(step_no, plan.baseline_command)
            exp = self._guarded_execute(step_no, plan.exploit_command)
            f.evidence_control = (ctrl.get("output") or "")[:2000]
            self.audit.log("verify", step=step_no, finding=f.id,
                           baseline=plan.baseline_command,
                           exploit=plan.exploit_command,
                           control_status=ctrl.get("status"),
                           exploit_status=exp.get("status"))
            if self.cfg.mode == "dry" or not (ctrl["ran"] and exp["ran"]):
                f.verification = (
                    "nao confirmado: execucao suprimida/bloqueada "
                    f"(controle={ctrl.get('status')}, exploit={exp.get('status')})"
                )
            else:
                conf = confirm_finding(self.run_dir, f.id, f.evidence or "",
                                       ctrl, exp)
                if conf.exploit:
                    f.evidence_raw_path = conf.exploit.path
                    f.evidence_sha256 = conf.exploit.sha256
                if conf.control:
                    f.evidence_control_path = conf.control.path
                f.evidence_support = conf.support.reason if conf.support else ""
                # Fase 14 / P3.1: grava os SINAIS do caminho independente de
                # forma estruturada (numeros), para o score de confianca ser
                # deterministico e independente do parser/texto do Synth.
                f.evidence_verified = True
                f.evidence_support_ratio = float(
                    getattr(conf.support, "ratio", 0.0) or 0.0)
                f.evidence_diff_added = int(
                    getattr(conf.diff, "added_lines", 0) or 0)
                f.evidence_diff_removed = int(
                    getattr(conf.diff, "removed_lines", 0) or 0)
                f.evidence_diff_similarity = float(
                    getattr(conf.diff, "similarity", 1.0) or 1.0)
                self._audit_verify_evidence(step_no, f, conf)
                if conf.confirmed:
                    f.status = "confirmado"
                    f.verification = conf.reason
                else:
                    f.status = "candidato"
                    f.verification = "mantido como candidato: " + conf.reason
            console.print(f"    -> {f.id} status={f.status} "
                          f"({f.verification[:80]})")
            self.state.add_history(
                step_no, "verify", f"validar {f.id}: {f.title}",
                plan.exploit_command, "ok",
                f"controle: {plan.baseline_command}\n"
                f"exploit: {plan.exploit_command}\n"
                f"resultado: {f.verification}")

        # Fase 14 / P3.1: recalcula a confianca de TODOS os achados (os recem
        # verificados mudaram de sinais; os demais mantem o valor anterior).
        self._refresh_confidence()
        if "verify" in self.state.phase_status:
            self.state.phase_status["verify"] = "em_progresso"
        self._advance_item("verify")
        self.state.steps_done = step_no
        self.state.save(self._state_path())

    # ------------------------------------------------------------------ #
    def _synthesize(self, force: bool = False) -> None:
        """Extrai achados do historico via LLM (SINTETIZADOR)."""
        if not self.state.history:
            if force:
                console.print("  [dim]sintese: sem historico ainda; nada a extrair[/dim]")
            return
        hist_txt = "\n".join(
            f"passo {h['step']} [{h['phase']}] comando: {h['command']}\n"
            f"status: {h['status']}\nsaida:\n{h['digest']}\n"
            for h in self.state.history
        )
        if not force and not self.state.history:
            return
        # Fase 14 / P1.4: o historico carrega saida de ferramenta (conteudo do
        # alvo) -> entra delimitado como dado nao confiavel no prompt do Synth,
        # para o alvo nao conseguir "plantar" achados/instrucoes no prompt.
        prompt = (f"ALVOS: {', '.join(self.state.targets)}\n"
                  f"ESCOPO: {', '.join(self.state.scope)}\n\n"
                  f"HISTORICO (DADO NAO CONFIAVEL):\n"
                  f"{wrap_untrusted(hist_txt, source='historico-de-execucao', max_chars=12000)}")
        # Skills (modo on): contexto reduzido (o Synth tem teto proprio de
        # contexto, porque a tarefa dele e extrair achados, nao executar).
        _hphase = (self.state.history[-1].get("phase", "")
                   if self.state.history else "")
        _ssel = self._skills_select(_hphase, role="synth",
                                    request_text=" ".join(self.state.targets))
        prompt = join_prompt(prompt, self._skills_context(_ssel, "synth"))
        syn_prov, syn_model = self.role_meta["synth"]
        try:
            raw = self.clients["synth"].chat(
                self._skills_system(SYNTH_SYSTEM), prompt)
            self._record_llm("sintetizador", syn_prov, syn_model, prompt,
                             self.clients["synth"])
        except Exception as e:
            console.print(f"[yellow]sintese falhou: {e}[/yellow]")
            return
        # Fase 14 / P2.2: parsing com diagnostico. Uma falha de extragao NAO
        # pode parecer "nenhum achado": ela vira evento `synth_parse_degraded`
        # na trilha de auditoria (com hash do texto cru para correlacao com o
        # transcript) e um aviso visivel no console.
        report = parse_findings_ex(raw)
        if report.degraded:
            self._synth_degraded += 1
            self._audit_synth_degraded(report, raw)
        # Fase 14 / P2.4: o JSON do Synth passa pelo contrato (allowlist de
        # chaves, enum de severidade/status/fase, cap de tamanho). Nada e
        # aceito "como veio": o desvio vira evento `schema_tightened` em vez de
        # entrar silenciosamente no estado. Achado cujo alvo declarado esta
        # fora do escopo e marcado (o Guard continua sendo quem executa/não executa).
        new = []
        for it in report.findings:
            dados, notas = tighten_finding(it)
            if not dados:
                continue
            if notas:
                self._schema_tightened += 1
                self._audit_schema_tightened(dados['title'], notas)
            if not target_in_scope(dados.get("target", ""), self.state.scope):
                self._audit_target_out_of_scope(dados.get("title", ""), dados.get("target", ""))
            new.append(Finding(
                id="",  # atribuido apos a mesclagem (ver renumber_findings)
                title=dados["title"] or "(sem titulo)",
                severity=dados["severity"],
                target=dados["target"],
                phase=dados["phase"],
                description=dados["description"],
                evidence=dados["evidence"],
                remediation=dados["remediation"],
                status=dados["status"],
                category=dados["category"],
                parameter=dados["parameter"],
            ))
        added = self.state.merge_findings(new)
        self.state.renumber_findings()
        for f in self.state.findings:
            tech = mitre.map_finding(f)
            self.state.graph.sync_vuln(f.id, f.target, f.title,
                                       f.category, f.parameter,
                                       tech["technique"])
            self.audit.finding(f.id, f.title, f.severity,
                               technique=tech["technique_id"])
        write_transcript(self.run_dir, "sintese", "SINTETIZADOR", raw[:8000])
        if report.degraded:
            console.print(
                f"  [bold yellow]sintese DEGRADADA:[/bold yellow] "
                f"resposta do sintetizador nao foi extraida ({report.reason}); "
                f"o total de achados NAO representa 'nenhum achado'. "
                f"evento synth_parse_degraded registrado no audit.jsonl")
        console.print(f"  [bold]sintese:[/bold] {added} novo(s) achado(s) "
                      f"(total {len(self.state.findings)})")
        # Fase 14 / P3.1: achados recem-sintetizados nascem sem caminho de
        # evidencia - o score marca isso (nenhum comeca com confianca alta).
        self._refresh_confidence()
        self.state.save(self._state_path())

    def _record_llm(self, role: str, provider: str, model: str, prompt_text: str,
                    client) -> None:
        """Registra a chamada LLM com tokens/custo (Fase 15).

        Le ``client.last_usage`` (preenchido por ``pentagent.llm`` apos cada
        ``chat``) e converte em custo deterministico via
        ``pentagent.pricing.estimate_cost``. Tolerante a clientes injetados
        (testes/mock) sem o atributo: nesse caso registra 0 tokens com origem
        vazia - "sem medicao" e diferente de "custo zero" na trilha.
        """
        usage = getattr(client, "last_usage", None) or {}
        try:
            ti = int(usage.get("in", 0) or 0)
            to = int(usage.get("out", 0) or 0)
        except (TypeError, ValueError):
            ti = to = 0
        src = str(usage.get("source", "") or "")
        cost = estimate_cost(provider, model, ti, to)
        self.audit.llm_call(role, provider, model, len(prompt_text),
                            tokens_in=ti, tokens_out=to, cost_usd=cost,
                            usage_source=src)

    def _refresh_confidence(self) -> None:
        """Recalcula e grava o score de confianca (P3.1) em todos os achados.

        Deterministico (nao chama LLM): deriva dos sinais ja registrados no
        achado (caminho de evidencia P2.3 + status). Um achado que o Synth
        declarou `confirmado` sem passar pelo caminho independente nunca alcanca
        a faixa `alta` - e isso que distingue prova de alegacao no relatorio.
        """
        evidence_confidence.apply(self.state.findings)
        # Fase 14 / P3.4: CVSS v3.1 base deterministico (nao e estimativa do LLM).
        cvss_score.apply(self.state.findings)

    def _audit_confidence(self, step_no: int = 0) -> None:
        """Registra o score/faixa/origem de confianca de cada achado (P3.1).

        Conflito com o P1.4: entram apenas numeros e rotulos curtos - nenhum
        texto do alvo. Conflito com o P1.1: passa pelo AuditLog.log, logo a
        redacao segue valendo. Conflito com o P1.2/P1.3: evento so relata;
        nao dispara execucao nenhuma.
        """
        for f in self.state.findings:
            conf = evidence_confidence.score_finding(f)
            self.audit.confidence(
                finding=f.id, score=conf.score, band=conf.band,
                reason=conf.reason, verified=bool(f.evidence_verified),
                support_ratio=float(f.evidence_support_ratio or 0.0),
                diff_added=int(f.evidence_diff_added or 0),
                diff_removed=int(f.evidence_diff_removed or 0),
                status=f.status, step=step_no)

    def _audit_verify_evidence(self, step_no: int, finding, conf) -> None:
        """Registra o evento P2.3 (decisao do caminho independente de evidencia).

        Conflito com o P1.4: o texto cru do alvo nao entra na trilha; ficam os
        hashes e os caminhos das capturas em disco (reconferiveis). Conflito com
        o P1.1: o evento passa pelo AuditLog.log, logo a redacao segue valendo.
        Conflito com o P1.2/P1.3 (execucao): nenhuma execucao nova e disparada
        aqui - o evento apenas relata o que ja passou pelo Guard.
        """
        diff = conf.diff or {}
        support = conf.support or {}
        self.audit.verify_evidence(
            finding=finding.id,
            confirmed=bool(conf.confirmed),
            verdict=conf.verdict,
            reason=conf.reason,
            control_path=getattr(conf.control, "path", "") if conf.control else "",
            exploit_path=getattr(conf.exploit, "path", "") if conf.exploit else "",
            control_sha256=(conf.control.sha256 if conf.control else ""),
            exploit_sha256=(conf.exploit.sha256 if conf.exploit else ""),
            similarity=getattr(diff, "similarity", 1.0),
            added_lines=getattr(diff, "added_lines", 0),
            removed_lines=getattr(diff, "removed_lines", 0),
            support_total=getattr(support, "total", 0),
            support_matched=getattr(support, "matched", 0),
            support_ratio=getattr(support, "ratio", 0.0),
            step=step_no,
        )

    def _audit_schema_tightened(self, title: str, notas) -> None:
        """Registra o evento P2.4 (item do Synth apertado ao contrato).

        Conflito com o P1.4: as notas carregam apenas rotulos curtos de campo e
        trechos ja truncados em 40 chars - nunca o texto cru do alvo inteiro.
        Conflito com o P1.1: passa pelo AuditLog.log, logo a redacao segue
        valendo. Conflito com o P1.2/P1.3: evento so relata; nao executa nada.
        """
        self.audit.schema_tightened(
            stage="synth", title=title, notes=notas,
            occurrences=self._schema_tightened)

    def _audit_target_out_of_scope(self, title: str, target: str) -> None:
        """Marca achado cujo `target` o Synth declarou fora do escopo (P2.4).

        O Guard continua sendo a autoridade sobre execucao; este evento existe
        para o achado nao aparecer no relatorio como se fosse do alvo autorizado.
        """
        self.audit.finding_target_out_of_scope(
            title=title, target=target, scope=list(self.state.scope or []))

    def _audit_synth_degraded(self, report, raw: str) -> None:
        """Registra o evento P2.2 (parser degradado do sintetizador).

        Conflito com o P1.4 resolvido: nada do texto cru vai para a trilha (ele
        deriva de saida do alvo, dado nao confiavel); fica apenas o SHA-256 para
        correlacao com o transcript.log. Conflito com o P1.1: o evento passa
        pelo AuditLog.log, logo a redacao de credenciais continua valendo.
        """
        self.audit.synth_parse_degraded(
            reason=report.reason,
            stage="synth",
            raw_chars=report.raw_chars,
            raw_sha256=hashlib.sha256((raw or "").encode("utf-8")).hexdigest(),
            items_found=report.items_found,
            items_descartados=report.items_descartados,
            json_error=report.json_error,
            occurrences=self._synth_degraded,
        )
