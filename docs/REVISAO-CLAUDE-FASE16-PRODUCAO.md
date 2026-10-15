# Revisão Claude — prontidão para produção (2026-10-15)

Primeira revisão feita com acesso direto ao código (não apenas à descrição do
projeto). Resumo do que foi encontrado e corrigido nesta rodada.

## Confirmado em código (não era garantido antes, só descrito)

- Redação de credenciais em `audit.jsonl`/`transcript.log` — implementada e
  determinística (`pentagent/safety/redact.py`), aplicada automaticamente em
  todo `AuditLog.log()`.
- Kill switch derruba a árvore de processo em voo, não só entre passos
  (`tools/base.py::_terminate_tree`, `taskkill /F /T` no Windows +
  `terminate()`/`kill()` de fallback, polling de 0.5s).
- Verifier compara controle × exploit por similaridade de texto
  (`SequenceMatcher`, threshold 0.98) — decisão determinística, não o LLM se
  autoavaliando.
- Escopo allowlist/denylist com precedência da denylist, aplicado a qualquer
  comando (inclusive o caminho de shell legado).

## Riscos reais identificados e corrigidos (P-HARDEN1/2)

1. **`--yes` desligava o HITL de forma silenciosa.** Corrigido: console emite
   aviso explícito e a auditoria grava `auto_yes_caution_bypass_ativo` +
   campo `auto_yes_caution_bypass` no lifecycle `run criado`.
2. **`cmd` (shell genérico, `shell=True`) sempre disponível**, avaliado só por
   regex do Guard — evadível via encadeamento (`;`, `&&`, `||`, pipe, crase,
   `$(...)`). Corrigido com duas camadas:
   - `PENTAGENT_DISABLE_SHELL_CMD=1` desliga a ferramenta `cmd` por completo.
   - `Guard.evaluate` agora eleva para `CAUTION` qualquer comando que
     encadeie/substitua, mesmo sem casar nenhum padrão individual
     (`pentagent/safety/guard.py`, `_CHAIN_PATTERNS`).

Testes novos em `tests/test_p_harden_producao.py` (13 casos), suíte completa
sem regressão (904 testes, exceto `test_kill_switch.py`, que depende de
subprocess real e não foi validado neste ambiente de revisão — validar no
ambiente de desenvolvimento habitual antes do próximo release).

## Limitações que continuam abertas (não corrigidas nesta rodada)

- Classificação de risco por regex tem cobertura limitada ao catálogo
  conhecido; não é análise semântica.
- `--yes` ainda é tudo-ou-nada por run (não há granularidade por classe de
  ação).
- XBEN real (104 desafios) e taxa de FP em amostra grande continuam não
  executados nesta máquina.

## Avaliação de uso em pentest real

Para laboratório e alvos internos simples (web, auth fraca, enumeração): a
cadeia escopo → guard → HITL → auditoria é real e tem valor probatório.
Para engajamento de cliente pago: recomendado não usar `--yes` fora de
laboratório, manter `PENTAGENT_DISABLE_SHELL_CMD=1` como padrão, e revisar o
catálogo de regex do Guard antes de cada tipo de engajamento novo (AD, cloud,
mobile ainda não têm padrões próprios).
