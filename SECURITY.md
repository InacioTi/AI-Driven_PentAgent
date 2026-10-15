# Política de Segurança

## 1. Este projeto executa ações ofensivas — use com autorização

O **AI-Driven PentAgent** gera e executa comandos de teste de intrusão. Ele foi
feito para **laboratório e engajamentos autorizados**.

- Use apenas contra sistemas para os quais você tem **autorização explícita,
  escrita e dentro da vigência** (contrato, escopo assinado, regras de
  engajamento).
- O projeto **impede** a IA de sair do escopo (allowlist, Guard, kill switch),
  mas essas travas são uma camada de segurança adicional — **não** substituem
  sua responsabilidade legal e contratual.
- Testes não autorizados são crime em várias jurisdições (no Brasil:
  Lei nº 12.737/2012 e art. 154-A do Código Penal).

Postura do projeto: **a IA nunca é a autoridade**. Toda ação relevante passa por
escopo, classificação de risco, aprovação humana (HITL) e auditoria.

## 2. Versões suportadas

O projeto está em `0.1.0` (pré-1.0) e evolui rápido. Correções de segurança são
aplicadas **apenas** no branch `main`.

| Versão | Suporte de segurança |
|---|---|
| `0.1.x` | sim |
| anteriores | não |

## 3. Reportar uma vulnerabilidade

Se você encontrou um problema **neste projeto** (por exemplo: forma de burlar o
escopo/Guard, injeção via saída de ferramenta, exposição de credencial em
`state.json`/`audit.jsonl`, falha no servidor MCP):

1. **Não** abra issue pública com o PoC completo.
2. Envie um relatório privado pelas **Security Advisories** do repositório
   (aba *Security* → *Report a vulnerability*) ou por contato direto com o
   mantenedor (`@InacioTi` no GitHub).
3. Inclua: descrição, impacto, versão/commit, passos de reprodução mínimos e, se
   possível, uma sugestão de correção.
4. Prazo esperado: **confirmação em até 7 dias** e correção/mitigação discutida
   antes de qualquer divulgação pública (divulgação coordenada, padrão de 90
   dias).

Não execute testes destrutivos, negação de serviço, exfiltração de dados de
terceiros ou engenharia social contra pessoas/serviços que você não controla —
nem para "provar" a vulnerabilidade.

## 4. Segredos e dados sensíveis

- **Chaves de API**: coloque em `.env` (que está no `.gitignore`) ou em
  variáveis de ambiente. Nunca faça commit de chave.
  `OPENAI_API_KEY`, `OPENROUTER_API_KEY`, `GROQ_API_KEY`, `ANTHROPIC_API_KEY`,
  `ANTHROPIC_BASE_URL`.
- **Artefatos de análise de binário**: restrinja a raiz com
  `PENTAGENT_ARTIFACTS_DIR` (padrão: `artifacts/`). Ferramentas de binário
  validam o caminho e bloqueiam metacaracteres de shell.
- **Credenciais obtidas em teste**: o `EngagementStore` persiste credenciais
  **apenas como hash SHA-256** (nunca em texto claro). Sessões/cookies em
  `state.json` devem ser tratados como dado sensível do cliente.
- **Servidor MCP HTTP**: sem TLS próprio, bind em `127.0.0.1` por padrão.
  Exponha apenas por túnel/VPN e sempre com `PENTAGENT_MCP_TOKEN` definido.
- **Dados de engajamento**: `runs/`, `engagements/*.db`, `artifacts/` e
  `handoff.md` estão no `.gitignore`/`.dockerignore` — mantenha assim.

## 5. Configuração recomendada de instalação

- Rode com um usuário dedicado sem privilégios (a imagem Docker já usa um).
- Escopo explícito: `--target`/`--scope`, ou `config/scope.yaml`
  (allowlist + denylist).
- Aprovação humana ligada por padrão (`--mode interactive`); `--yes` apenas com
  plena consciência do que será auto-aprovado (`CAUTION`) — o run fica
  marcado na auditoria (`auto_yes_caution_bypass_ativo`) para não ser
  silencioso.
- Em engajamento real, defina `PENTAGENT_DISABLE_SHELL_CMD=1` para desligar a
  ferramenta `cmd` (shell genérico, `shell=True`) e restringir a execução às
  ferramentas tipadas/nativas com schema validado.
- Kill switch conhecido: crie `runs/<run_id>/kill.flag` para parar no próximo
  passo.
- Preserve `runs/<run_id>/audit.jsonl` e `transcript.log`: são a evidência de
  que o teste foi conduzido dentro do escopo.

## 6. Escopo desta política

Esta política cobre **a ferramenta e o código deste repositório**. Ela não
autoriza, endossa ou cobre testes contra qualquer sistema de terceiros — para
isso vale exclusivamente a autorização do proprietário do alvo.
