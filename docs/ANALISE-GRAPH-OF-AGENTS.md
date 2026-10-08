# Análise de trade-off — "Graph of Agents" do Strix

> **Status:** ANÁLISE PEDIDA PELO OPERADOR (decisão, sem implementação).
> Conclusão antecipada: **não implementar** o modelo de multi-agente paralelo
> livre no PentAgent. O documento justifica e propõe, se algum dia fizer sentido,
> uma alternativa **bounded e determinística** (uma frota de execução paralela,
> com autoridade de decisão única). Nada disso é feito sem opt-in explícito.

---

## 1. O que é o "Graph of Agents" do Strix
No Strix (usestrix/strix), vários agentes especializados trabalham **em paralelo**
sobre a mesma superfície, trocando mensagens/resultados e/ou explorando caminhos
independentes simultaneamente. O grafo é dinâmico: agentes podem se multiplicar
conforme descobrem novos ramos, sem um controlador sequencial único ditando cada
passo. Ganho principal: **velocidade e cobertura ampla** via paralelismo.

## 2. O que é o PentAgent hoje (baseline)
Orquestrador **sequencial e determinístico** em 5 fases (`recon → enumerate →
test → exploit → verify`), com **autoridade única em código**:

- `Scope` (allowlist/denylist) e `Guard` (SAFE/CAUTION/BLOCKED) decidem **cada**
  comando, sem delegar ao LLM;
- HITL por comando/etapa (gargalo **intencional**);
- kill switch (`kill.flag`) com polling;
- trilha de auditoria JSONL linha a linha (`audit.jsonl`) + `transcript.log`;
- Verifier independente com evidência pareada;
- stall guard: após decisões sem progresso, o controlador **determinístico**
  assume.

Decisão de design do projeto: **a IA nunca é a autoridade final**.

---

## 3. Comparação por eixo

| Eixo | PentAgent (sequencial, determinístico) | Strix (graph of agents) |
|---|---|---|
| **Velocidade** | Menor em superfícies largas (1 passo por vez) | **Maior** — paralelismo real |
| **Auditabilidade** | **Total**: um evento por comando, ordem clara, "quem fez o que e quando" | Difícil: eventos entrelaçados de N agentes; reconstruir a ordem causal exige esforço |
| **HITL por etapa** | **Garantido** — não avança sem aprovação | Atrito: paralelismo e aprovação humana passo-a-passo são conflitantes |
| **Autoridade final** | Código determinístico (Scope/Guard) | Tende a ser o próprio agente (autonomia) |
| **Determinismo/reprodução** | **Alto** — reparseando a trilha, reproduz-se o run | Baixo — entrelaçamento não determinístico |
| **Custo** | **Previsível** (nº de chamadas LLM por passo) | Volátil (agentes se multiplicam) |
| **Kill switch** | Simples (1 loop) | Complexo (encerrar N agentes/threads/subprocessos em voo) |
| **Blast radius de prompt injection (P1.4)** | Contido por passo | Amplificado: 1 injeção pode propagar entre agentes |
| **Consistência de estado** | Trivial (estado único) | Requer locking/merge; risco de corrida no grafo do alvo |
| **Aderência ao princípio do projeto** | **Alta** | **Baixa** |

---

## 4. Ganhos e perdas concretos

**Ganhos do paralelismo (que perdemos hoje):**
1. Wall-clock menor em superfícies largas (ex.: fuzz de N diretórios + N hosts).
2. Cobertura simultânea de ramos independentes (ex.: web + API ao mesmo tempo).
3. Uso melhor do tempo de I/O (esperar um `sqlmap` enquanto outro probe roda).

**Perdas que o paralelismo impõe (que hoje são diferenciais):**
1. **Auditabilidade sequencial** — a trilha "quem fez o que e quando" fica
   difusa; o relatório de custódia (base do laudo e da assinatura P3.6) perde
   força.
2. **HITL granular** — aprovação por etapa deixa de ser natural; ou você bloqueia
   por agente, ou relaxa o controle (o que fere o princípio central).
3. **Controle determinístico** — fica difícil garantir "o código decide" quando N
   agentes decidem em paralelo.
4. **Reprodutibilidade** — achados de reteste (P5) dependem de reconstruir o
   passo original; com paralelismo isso é frágil.
5. **Custo previsível** — agentes que se multiplicam tornam o "R$ por run" (hoje
   um **diferencial** de posicionamento) imprevisível.
6. **Segurança do próprio agente** — kill switch, redação (P1.1) e delimitação de
   dado não confiável (P1.4) ficam muito mais difíceis com N execuções concorrentes.

---

## 5. Recomendação

**NÃO implementar o graph-of-agents livre.** Ele é incompatível com os três
pilares do PentAgent (autoridade humana final, controle determinístico,
auditabilidade sequencial) e transforma diferenciais confirmados em passivos.

Se o objetivo for só **reduzir wall-clock** sem violar o princípio, a alternativa
segura é **paralelismo bounded na camada de EXECUÇÃO**, nunca na de DECISÃO:

- **Autoridade continua única e sequencial**: um controlador decide *o que* rodar
  (Guard/Scope/HITL intactos).
- Só comandos **SAFE, independentes e read-only** podem rodar numa pequena frota
  concorrente (ex.: N scans de diretório em hosts distintos da allowlist).
- Cada tarefa concorrente registra seu **próprio** bloco na trilha, com um
  `batch_id`, preservando a ordem causal (o paralelismo vira detalhe de execução,
  não de decisão).
- Kill switch encerra a frota inteira (um `batch_id` = um abort).
- CAUTION/intrusivos **nunca** entram na frota (seguem 1-a-1 com aprovação).

Isso captura a maior parte do ganho real (paralelização de ferramenta — que é
exatamente o que o P4.4 mede como "tempo de execução de ferramenta") **sem**
adotar a filosofia de autonomia do Strix.

Implementar essa frota bounded seria uma **Fase separada**, opt-in
(`--parallel-safe N`, default `1` = desligado), com testes dedicados. Não está no
escopo atual e não deve ser iniciada sem decisão explícita do operador.

---

## 6. Decisão registrada
- [x] Avaliado o trade-off (este documento).
- [ ] **Não** implementar graph-of-agents livre — **recomendação**.
- [ ] (Opcional, fase futura) frota de execução paralela bounded + opt-in.
