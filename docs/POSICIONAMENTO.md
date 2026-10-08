# Posicionamento do AI-Driven PentAgent (Fase 14 / P4.4)

Este documento situa o **AI-Driven PentAgent** frente a três referências
conhecidas de pentest/supervisão ofensiva com IA — **XBOW**, **PentestGPT** e
**CAI (Cybersecurity AI, aliasrobotics)**. O objetivo é ser **honesto**: onde o
projeto se diferencia, onde é mais fraco e quando faz sentido usar outro.

> Escopo: comparação de **filosofia e arquitetura**, não de resultados de
> benchmark. Este projeto **não** reivindica desempenho igual aos produtos/bancos
> citados; ele reivindica um conjunto específico de **garantias determinísticas**.

---

## 1. Resumo em uma tabela

| Dimensão | AI-Driven PentAgent | XBOW | PentestGPT (V2) | CAI (aliasrobotics) |
|---|---|---|---|---|
| Natureza | framework/estudo open-source | produto comercial + benchmark | pesquisa/ferramenta | framework open-source |
| Licença | MIT (código) | proprietária | — | MIT |
| Autoridade da IA | **a IA nunca decide sozinha** | autônoma | assistente do humano | framework de agentes |
| Controle do loop | **orquestrador determinístico** + stall guard | motor próprio | supervisor/executor + controller | orquestração de agentes |
| Escopo | **allowlist obrigatória** com denylist | próprio | manual | configurável |
| HITL | **de primeira classe** (`off/phase/item`) | opcional | central | configurável |
| Evidência | **captura crua reproduzível + SHA-256** | próprio | — | — |
| Relatório | auditável (CVSS determinístico, SARIF, assinatura) | próprio | — | — |
| Avaliação | harness próprio offline (`python -m eval`) | benchmark público (104 web) | benchmarks (13 máquinas) | benchmark ABC |
| Extensibilidade | tipos/checklists/ferramentas pela CLI | fechada | limitada | ampla (agentes/tools) |

As células marcadas "próprio/—" indicam que o detalhe **não é comparado aqui**
(falta de informação pública estável ou de escopo equivalente), não uma
afirmação de ausência.

---

## 2. XBOW

- **O que é**: plataforma comercial de pentest autônomo com um **benchmark
  público** de referência (104 desafios web). É o parâmetro de "estado da arte"
  autônomo.
- **Filosofia**: maximizar **autonomia** — o agente resolve o desafio de ponta a
  ponta com mínima intervenção humana.
- **Onde este projeto difere**: aqui a autonomia é **deliberadamente contida**.
  A IA propõe; o **guard** decide o risco (`SAFE`/`CAUTION`/`BLOCKED`) e o
  **escopo (allowlist)** é obrigatório. O alvo deste projeto é **auditabilidade
  e segurança de execução dentro de um contrato de teste**, não cobertura máxima
  autônoma.
- **Quando escolher XBOW**: quando o objetivo é medir/atingir desempenho
  autônomo em benchmarks e a relação comercial/licença permite.

## 3. PentestGPT (V2)

- **O que é**: assistente de pentest baseado em LLM, com módulos de
  *Reasoning/Generation/Parsing*; a V2 introduz **supervisor/executor** e um
  **controller determinístico** para evitar que o LLM trave. Benchmarks com
  ~13 máquinas (HTB/VulnHub).
- **Filosofia**: o LLM **assiste** o pentester humano; o humano dirige.
- **Onde este projeto difere**: incorpora a mesma lição (supervisor/executor +
  controller determinístico + stall guard), mas acrescenta **camadas de
  guardrail que a V2 não tem por padrão** — allowlist de escopo obrigatória,
  classificação de risco por comando, kill switch efetivo contra subprocess,
  HITL por item/fase e **trilha de auditoria** de cada decisão.
- **Quando escolher PentestGPT**: quando você quer um **copiloto** de baixo
  atrito para uso interativo, sem a parafernália de guardrails/escopo.

## 4. CAI (Cybersecurity AI — aliasrobotics)

- **O que é**: framework open-source (MIT) de **agentes** de segurança, com
  ecossistema amplo de agentes/ferramentas e um benchmark (ABC).
- **Filosofia**: fornecer um **arcabouço genérico** de agentes que o operador
  compõe à vontade.
- **Onde este projeto difere**: aqui o foco não é generalidade, e sim a
  **garantia determinística do caminho crítico**: parser de achados fail-closed,
  evidência verificada por **dois sinais independentes** (contraste bruto +
  ancoragem textual), **score de confiança** e **CVSS determinístico** que não
  dependem do texto do LLM. O CAI é mais amplo e flexível; este projeto é mais
  **estreito e rígido** por desenho.
- **Quando escolher CAI**: quando você precisa de um **framework extensível**
  de agentes e não de um pipeline opinativo com guardrails fixos.

---

## 5. Onde este projeto se destaca

1. **IA sem autoridade final** — toda decisão crítica (executar comando,
   promover achado, ampliar escopo) passa por um controlador determinístico ou
   por um humano.
2. **Escopo como contrato** — allowlist obrigatória; denylist com precedência;
   mudanças de escopo em tempo de execução viram evento auditável (`P2.1`).
3. **Prova vs. alegação** — a *alegação* do LLM (dado não confiável, `P1.4`)
   nunca se apresenta com a força da *prova*: o achado só é "alto" com captura
   crua **e** promoção por dois sinais independentes (`P3.1`).
4. **Relatório auditável** — evidência bruta reproduzível com SHA-256 (`P3.2`),
   cadeia de ataque reconstruída do grafo (`P3.3`), CVSS v3.1 determinístico
   (`P3.4`), export SARIF/DefectDojo/Faraday (`P3.5`) e **assinatura formal**
   hash+timestamp+aprovador (`P3.6`).
5. **Observabilidade de qualidade** — harness próprio offline com **cobertura** e
   **taxa de FP** (`P3.7`), consolidados num **dashboard** sem CDN/JS (`P4.1`).

## 6. Limitações honestas

- **Sem benchmark público comparável**: o harness roda contra o **lab embutido**
  e alvos privados (evita contaminação). Não há número de cobertura/FP contra
  XBOW/HTB para comparar de igual para igual.
- **Modelo-dependente**: a qualidade das decisões depende do backend de LLM.
  Modelos 3B (ex.: `llama3.2`) servem **apenas** para smoke test.
- **Assinatura ≠ PKI**: a assinatura (`P3.6`) prova integridade e atribuição ao
  processo via hash/HMAC; não é assinatura digital com chave privada.
- **CVSS é ponto de partida**: o vetor determinístico é conservador e deve ser
  revisado pelo operador conforme o contexto real.
- **Menos genérico que o CAI**: em troca de garantias, perde flexibilidade de
  composição de agentes.

---

## 7. Conclusão

O AI-Driven PentAgent **não** compete com XBOW em autonomia de benchmark, nem
com o CAI em generalidade de framework. Ele ocupa um nicho diferente: um
**pipeline de pentest com IA cujo caminho crítico é determinístico, auditável e
contido por escopo/guards**, pensado para execução **autorizada** dentro de um
contrato de teste, com evidência reproduzível e relatório assinado. As
referências acima continuam sendo as fontes certas para autonomia, copiloto
interativo e framework genérico, respectivamente.

## Referências

- XBOW benchmark — <https://xbow.com/> (104 desafios web).
- PentestGPT (V2: supervisor/executor + controller determinístico).
- CAI — Cybersecurity AI, aliasrobotics (MIT) — <https://github.com/aliasrobotics/cai>.
- Curso AI-Driven Pentest — Iran Macedo (AulasHack), CC BY 4.0.
