# AI-Driven PentAgent — Arquitetura simples

Versão resumida para apresentação (sem o detalhamento C4 completo em
`PROMPT-ARQUITETURA.md`). Objetivo: mostrar em uma imagem a ideia central —
**a IA propõe, o controller decide**.

```mermaid
flowchart LR
    OP[Operador<br/>define escopo] --> LOOP

    subgraph LOOP[" "]
        direction TB
        LLM["LLM propoe<br/>Supervisor -> Executor -> Sintetizador -> Verifier"]
        GUARD{"Controller<br/>Escopo + Risk Guard"}
        LLM -->|"comando JSON"| GUARD
    end

    GUARD -->|"BLOCKED"| AUDIT[(Auditoria<br/>audit.jsonl)]
    GUARD -->|"CAUTION"| HITL{Humano aprova?}
    HITL -->|nao| AUDIT
    HITL -->|sim| TOOL
    GUARD -->|"SAFE"| TOOL["Ferramenta<br/>executa no alvo"]
    TOOL --> ALVO[(Alvo autorizado)]
    TOOL --> AUDIT
    ALVO -.saida nao confiavel.-> LLM
    AUDIT --> REPORT[Relatorio assinado]
```

**Em uma frase:** o LLM só sugere; todo comando passa por escopo + classificação
de risco antes de tocar o alvo, e `CAUTION` sempre pede aprovação humana —
exceto se `--yes` estiver ativo (nesse caso o run fica marcado na auditoria,
nunca de forma silenciosa; ver `SECURITY.md`).

**Por que o LLM nunca vira seta direta para o alvo:** essa é a garantia
central do projeto. Mesmo quando o LLM "decide" algo, o que ele produz é texto
JSON — uma proposta. O Controller (código determinístico) é o único caminho
que toca a ferramenta, e só depois de checar escopo (allowlist/denylist) e
classificar risco (SAFE/CAUTION/BLOCKED).

Detalhamento completo (C4, diagrama de sequência do loop, legenda por
camada) em [`PROMPT-ARQUITETURA.md`](PROMPT-ARQUITETURA.md) e no histórico de
revisões em `REVISAO-CLAUDE*.md`.
