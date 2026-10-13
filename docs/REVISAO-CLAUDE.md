# PROMPT DE REVISÃO — opinião de outra IA sobre o PentAgent

> **HISTÓRICO / superseded:** este documento descreve o estado até a **Fase 13**.
> Para o status **atual** (Fase 15, com P1/P2/P3 medidos nesta máquina) use
> **`docs/REVISAO-CLAUDE-FASE15.md`**. Mantido apenas como texto-base histórico;
> não use os números daqui como estado atual.

Documento pronto para **copiar e colar** num assistente (ex.: Claude) e pedir uma
revisão crítica. Contém: a ideia original, o que já foi implementado, como o
sistema funciona, quanto custa rodar em produção (em reais) e o que se espera de
volta (sugestões de melhoria).

> Nota: os valores em reais são **estimativas** de ordem de grandeza (câmbio de
> referência ~R$ 5,50/US$ 1,00 e preços de out/2026); confirme sempre nos sites
> oficiais dos provedores antes de contratar.

---

## PROMPT (copie a partir daqui)

```
Contexto: quero sua opinião crítica e sugestões de melhoria sobre um projeto meu
de PENTEST AUTÔNOMO COM AGENTES DE IA. Segue o resumo completo.

1) IDEIA INICIAL
Construir um agente de pentest autônomo onde um LLM (ou vários, por papel) conduz
o teste de um alvo dentro de um escopo autorizado, com trilha de auditoria e
"humano no loop". A premissa central é que a IA NUNCA é a autoridade final:
o controle (escopo, risco, execução de comando) é determinístico, feito por
código Python, e a IA apenas propõe. O objetivo é ter um pipeline reproduzível de
recon -> enumeração -> teste -> exploração -> verificação, guiado por metodologia
de mercado (PTES/OWASP/NIST SP 800-115), para uso profissional e educacional.

2) O QUE JÁ FOI IMPLEMENTADO (fases 1 a 13)
- Núcleo: orquestrador com loop passo a passo, 5 fases e "stall guard"
  (um controller determinístico assume após 3 decisões sem progresso).
- Guardrails: escopo obrigatório por allowlist/denylist (scope.py), guard de
  risco SAFE/CAUTION/BLOCKED (guard.py), kill switch (kill.flag) e auditoria
  (audit.jsonl + transcript.log).
- HITL: aprovação humana por comando (interactive/auto) e gates por etapa.
- Roteamento de modelo POR PAPEL (supervisor, executor, synth, verifier) via
  config/roles.yaml, com precedência por variáveis de ambiente.
- Verifier independente: valida achados com evidência pareada (baseline vs.
  exploit) e taxa de falso positivo.
- Camada de FERRAMENTAS TIPADAS (ToolSpec): http_probe, dirfuzz, http_request,
  nmap, sqlmap, auth_login, browser, search_exploit etc., com schema, validação,
  build_command e parsers tolerantes.
- Relatório markdown + store SQLite por engajamento + engenharia de detecção
  (MITRE ATT&CK -> Sigma/SPL/KQL).
- Tipos de pentest e checklists customizáveis (config/pentest-types/) e análise
  de binário local (file/strings/nm/objdump/checksec).
- Qualidade: CI no GitHub Actions (lint ruff + matriz Python 3.10-3.13), Docker,
  Makefile, 276 testes automatizados.
- FASE 13 (recém-concluída): integração das ferramentas de MERCADO para
  enumeração de conteúdo — dirsearch e feroxbuster (ambas free) — como ToolSpecs
  tipadas (dirsearch_run/feroxbuster_run, risco SAFE, pegada moderate), suporte a
  WORDLISTS EXTERNAS (SecLists) via variável PENTAGENT_WORDLISTS_DIR, com
  validação anti-injeção de shell e anti-path-traversal, e o dir_fuzz nativo
  passou a aceitar wordlist externa somada à embutida.

3) COMO FUNCIONA (resumo técnico)
- O usuário aponta um alvo AUTORIZADO e um tipo de pentest. O supervisor (LLM)
  escolhe a próxima tarefa; o executor (LLM) propõe um comando ou uma ferramenta
  tipada; o código valida escopo e risco; o comando roda (ou pede aprovação);
  o sintetizador extrai achados; o verifier valida. Tudo é registrado.
- É agnóstico de provedor: fala HTTP direto (OpenAI-compatible) e Anthropic;
  também roda 100% local via Ollama/LM Studio (custo zero).
- É defensivo por design: nada roda sem escopo; ferramentas intrusivas pedem
  aprovação; alvo local (lab stdlib) para demonstração.

4) QUANTO CUSTA EM PRODUÇÃO (estimativas em reais)
- Infra: VPS 24x7 modesto (2-4 vCPU, 8 GB) ~R$ 80-200/mês; ou 0 se rodar local.
- Modelos (API, pagos por token). Estimativa de ordem de grandeza por mês de uso
  profissional moderado (vários engajamentos):
  * Config econômica (supervisor/verifier em Sonnet, executor/synth em modelo
    barato tipo DeepSeek Flash): ~R$ 200-600/mês.
  * Config de qualidade máxima (supervisor em Opus, verifier em Sonnet): pode
    passar de R$ 1.500-3.000/mês dependendo do volume.
  * 100% local via Ollama (Qwen/DeepSeek aberto): custo por token ZERO (só a
    máquina), com qualidade menor que os top de linha.
- Ferramentas de mercado (dirsearch/feroxbuster/wordlists SecLists): gratuitas.
- Observação honesta: o maior custo variável é token de LLM em runs longos, e ele
  é medido no audit.jsonl (evento llm_call) e no harness de avaliação.

5) O QUE EU QUERO DE VOCÊ
- Critique a ARQUITETURA e a SEPARAÇÃO DE RESPONSABILIDADES (IA propõe,
  código decide).
- Aponte RISCOS DE SEGURANÇA do próprio agente (abuso, prompt injection,
  execução de comando, vazamento de escopo) e como mitigar.
- Sugira MELHORIAS concretas e priorizadas (impacto x esforço), incluindo:
  novas ferramentas de mercado que façam sentido para recon/enumeração;
  cobertura de testes; observabilidade; e como reduzir custo de token sem perder
  qualidade.
- Diga onde eu errei, o que está faltando e qual seria o seu "próximo passo"
  mais valioso se você fosse o mantenedor deste projeto.

6) RESTRIÇÕES
- Uso apenas em alvos AUTORIZADOS (ético/legal). Não sugira nada para atacar
  terceiros sem permissão.
- Responda em português, de forma técnica e direta.
```

## FIM DO PROMPT
