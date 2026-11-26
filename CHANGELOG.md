# Changelog

Todas as mudanças relevantes deste projeto são registradas aqui.
O formato segue [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/)
e o projeto adota [Versionamento Semântico](https://semver.org/lang/pt-BR/).

## [Não lançado]

### Adicionado

- **Pagina de trafego/requisicoes `/trafego` (Fase 57, 2026-11-26)**: quarta e ultima das paginas inspiradas no ARTEX pedidas pelo operador (apos Achados cross-run, Config de LLM/provider e Ativos/escopo - Fases 54/55/56). Ate aqui, "quais requisicoes HTTP o agente fez" so dava pra reconstruir abrindo o feed de raciocinio de um run por vez (`/run/<id>/feed`, Fase 37) e juntando mentalmente os eventos `command_generated` (ferramenta+comando) com `guard` (aprovado/bloqueado) e `executed` (codigo de saida/duracao) pelo mesmo `step` - nao havia uma visao CROSS-RUN tipo a pagina "Traffic"/"Requests" do ARTEX. Novo modulo `pentagent/reporting/traffic.py`: `HTTP_TRAFFIC_TOOLS` classifica (documentando, nunca inventando) qual subconjunto de `pentagent.tools.base.NATIVE_TOOLS` (Fase 3) de fato faz chamada de rede contra o alvo (http_probe, http_request, header_probe, form_probe, cors_probe, dirfuzz, inject_fuzz, browser, browser_login, auth_login, burp_mcp, bbot_run e os probes de nuvem) - ferramentas puramente locais (bin_hash, search_exploit, cloud_iam_policy_lint) ou de outro protocolo (ad_ldap_probe, LDAP) ficam de fora por nao serem "trafego" nesse sentido. `collect_traffic()` le o `audit.jsonl` JA EXISTENTE de cada run conhecido (reusando `_read_events` do viewer, mesma fonte do feed), junta os tres eventos do mesmo `step` numa linha de "requisicao" e filtra pras ferramentas de rede - so agregacao de leitura, nenhum evento novo e gravado nem reinterpretado; um `step` bloqueado pelo Guard (sem `executed` correspondente) ainda aparece, pois a tentativa de requisicao em si ja e trafego relevante de mostrar. Nova `render_traffic()` em `pentagent/reporting/viewer.py`: tabela com quando/run/ferramenta/comando/veredito do Guard/codigo de saida/duracao/fase, mais recente primeiro, com filtro por ferramenta via querystring (`?tool=...`, mesmo padrao de pills de `/inbox`). Nova letra C13 no docstring do modulo: rota 100% leitura, nenhuma requisicao nova e feita, mesma classe de seguranca de `/ativos`/`/llm`/`/inbox` (sem exigir `--launch-ui`). Link "Trafego" na sidebar persistente, entre "Ativos" e "Dashboard". 17 testes novos em `tests/test_p57_trafego_requisicoes.py` (`collect_traffic` junta eventos do mesmo step, ignora ferramenta fora de `HTTP_TRAFFIC_TOOLS`, inclui requisicao bloqueada pelo Guard sem `executed`, agrega cross-run, filtra por run_id e por ferramenta, ordena mais-recente-primeiro, lista vazia sem runs, step sem `command_generated` correspondente fica fora; `render_traffic` mostra linha/filtro/veredito de bloqueio, nao quebra sem trafego; rota HTTP 200 sem exigir `--launch-ui` e com filtro via querystring; link "Trafego" presente em qualquer pagina). Com esta fase, as quatro paginas inspiradas no ARTEX pedidas pelo operador (Achados cross-run, Config de LLM/provider, Ativos/escopo, Trafego/requisicoes) estao completas. Suite completa revalidada em lotes - 0 regressoes novas, mesma falha pre-existente e sem relacao ja documentada desde a Fase 46 (`test_p5_retest.py::test_runner_ponta_a_ponta_grava_artefatos`).
- **Pagina de inventario de ativos/escopo `/ativos` (Fase 56, 2026-11-26)**: terceira das quatro paginas inspiradas no ARTEX pedidas pelo operador. Ate aqui, "quais ativos esse Red Team ja tocou" exigia abrir run por run e olhar os alvos declarados (`state.targets`) ou os alvos de cada achado - nao havia uma visao unica cross-run, ao estilo da pagina "Assets" do ARTEX. Novo modulo `pentagent/reporting/assets.py`: `collect_assets()` agrega por HOST (reusando `target_host()` ja existente desde a Fase 34/`history.py` - mesmo criterio de agrupamento do `/history`, nenhuma heuristica nova) quantos runs/engajamentos ja tocaram cada ativo e quantos achados (total/confirmados/por severidade) ele acumulou - so contagem, nunca reclassifica nem altera nenhum achado; cobre tanto hosts declarados como alvo quanto hosts que so aparecem no alvo de um achado (ex.: redirecionamento/subdominio descoberto durante o proprio run). Nova `render_assets()` em `pentagent/reporting/viewer.py` mostra uma linha por ativo (runs, engajamentos, achados, confirmados, severidade, visto por ultimo), ordenada por mais confirmados primeiro. Nova letra C12 no docstring do modulo: rota 100% leitura, sem chamada de rede, mesma classe de seguranca de `/dashboard`/`/llm`/`/inbox` (sem exigir `--launch-ui`). Link "Ativos" adicionado a sidebar persistente, entre "Achados" e "Dashboard". 16 testes novos em `tests/test_p56_ativos_escopo.py` (`collect_assets` agrega por host, junta o mesmo host entre runs diferentes, inclui host que so aparece no alvo de um achado, ordena por confirmados-depois-total, lista vazia sem runs, `to_dict()`; `render_assets` mostra host/engajamento/severidade, nao quebra sem ativos, linka pro `/history`; rota HTTP 200 sem exigir `--launch-ui`; link "Ativos" presente em qualquer pagina); suite completa revalidada em lotes - 0 regressoes novas, mesma falha pre-existente e sem relacao ja documentada desde a Fase 46 (`test_p5_retest.py::test_runner_ponta_a_ponta_grava_artefatos`).
- **Pagina de configuracao de LLM por papel `/llm` (Fase 55, 2026-11-26)**: segunda das paginas inspiradas no ARTEX pedidas pelo operador (a primeira foi a Fase 54). O projeto ja tinha roteamento de provider/modelo POR PAPEL do agente desde a Fase 1/28 (`pentagent.config.resolve_all` - supervisor/executor/synth/verifier/reporter, cada um podendo usar um provider/modelo diferente via `PENTAGENT_PROVIDER_<PAPEL>`/`PENTAGENT_MODEL_<PAPEL>`, `config/roles.yaml` ou o default salvo em `/settings`, nessa ordem de precedencia), mas isso so era visivel rodando o CLI - o viewer web nao tinha nenhuma pagina equivalente aos cards de status de provider do ARTEX (Active/Healthy/Tripped). Nova `render_llm_config()` em `pentagent/reporting/viewer.py` reusa INTEIRAMENTE a resolucao ja existente (`config.resolve_all`, `config.load_roles_file`) - nenhuma logica de roteamento nova - e mostra, por papel: provider/modelo resolvido, de ONDE essa escolha vem (variavel de ambiente/`config/roles.yaml`/default de `/settings`), se uma chave de API foi DETECTADA (variavel de ambiente do provider via `pentagent.llm.provider_env_var`, OU chave salva em `/settings` pro MESMO provider - nunca a chave em si, mesma regra C1 de sempre) e se o modelo tem entrada na tabela de precos (`pentagent.pricing.price_for`). Nova letra C11 no docstring do modulo: rota 100% leitura, sem chamada de rede, mesma classe de seguranca de `/dashboard` (sem exigir `--launch-ui`). Link "LLM" adicionado a sidebar persistente, entre "Configuracoes" e "Consumo". 12 testes novos em `tests/test_p55_llm_config.py` (todos os 5 papeis aparecem; origem default quando nada configurado; variavel de ambiente tem precedencia; deteccao de chave via variavel de ambiente E via `/settings` salvo; sem nenhuma chave configurada mostra "nao detectada" nos 5 papeis; preco tabelado pra provider local (ollama) e nao tabelado pra modelo desconhecido; pagina nunca vaza a chave crua mesmo com uma salva; rota HTTP 200 sem exigir `--launch-ui`; link "LLM" presente em qualquer pagina); suite completa revalidada em lotes - 0 regressoes novas, mesma falha pre-existente e sem relacao ja documentada desde a Fase 46 (`test_p5_retest.py::test_runner_ponta_a_ponta_grava_artefatos`).
- **Achados cross-run ganham destaque na sidebar + cards de estatisticas estilo ARTEX (Fase 54, 2026-11-26)**: apos o reskin visual (Fase 52) e a troca de autenticacao (Fase 53), o operador pediu paginas inspiradas no ARTEX que "ele queria mas nao foram feitas" - a primeira delas, achados cross-run, JA EXISTIA desde a Fase 36 (`/inbox` - triagem central de achados de todos os runs numa lista so), mas tinha dois gaps reais: nunca apareceu na navegacao fixa depois do redesign da sidebar (Fase 35), e nao tinha o breakdown visual Critical/High/Medium/Low que a tela de Findings do ARTEX mostra de cara. Em vez de duplicar a funcionalidade numa pagina nova, esta fase fecha os dois gaps na pagina que ja existia: nova `summarize_severity()` em `pentagent/reporting/inbox.py` (contagem por severidade, nunca reclassifica nada - mesmo principio de `summarize()` que ja contava por status) alimenta uma nova fileira de cards de estatisticas (Total/Pendentes/Criticos/Altos/Medios/Baixos) no topo de `render_inbox`, sempre sobre o TOTAL de achados conhecidos - independente de qualquer filtro de status/severidade/engajamento/classe aplicado na tabela logo abaixo. Link "Achados" adicionado a sidebar persistente de TODAS as paginas do viewer (`Runs > Achados > Dashboard > + Novo run > Configuracoes > Consumo`), corrigindo o motivo mais provavel da reclamacao original do operador de que "nem todos os menus" apareciam - a pagina funcionava, so nunca tinha ficado visivel na navegacao fixa. 7 testes novos em `tests/test_p54_achados_cross_run.py` (`summarize_severity` com lista vazia e com contagem real; cards mostram os 6 rotulos e os numeros corretos; cards continuam refletindo o TOTAL mesmo com filtro de severidade aplicado; zero achados nao quebra a pagina; link "Achados" presente tanto no `/dashboard` quanto no proprio `/inbox`); suite completa revalidada em lotes - 0 regressoes novas, mesma falha pre-existente e sem relacao ja documentada desde a Fase 46 (`test_p5_retest.py::test_runner_ponta_a_ponta_grava_artefatos`).
- **Login usuario/senha substitui o token unico no viewer web (Fase 53, 2026-11-26)**: a pedido explicito do operador apos ver a interface completa (Fases 47-52) - "vamos trocar esse esquema de token e colocar usuario e senha". `build_server`/`serve`/`ViewerHandler` trocam o parametro `token` por `username`/`password` (operador UNICO, sem cadastro de varias contas - fora de escopo aqui), com as mesmas exigencias fail-closed de antes (bind fora do loopback e `--launch-ui` continuam exigindo senha explicita, so que agora chamada `--password` em vez de `--token`). Nova pagina `/login` (usuario+senha, SEM a sidebar - nao faz sentido mostrar links que o operador ainda nao pode acessar), comparando credenciais com `hmac.compare_digest` (tempo constante, nunca `==` puro). Sucesso cria uma sessao aleatoria (`secrets.token_urlsafe`, NUNCA a senha em si) guardada em memoria do processo com validade de 12h, devolvida num cookie `pentagent_session` (mesmo `HttpOnly`/`SameSite=Lax` do cookie de token da Fase 51 - substituido por este). Mudanca de comportamento deliberada: uma rota HTML sem sessao valida agora REDIRECIONA (303) para `/login` em vez de devolver um 401 cru - o proprio motivo do pedido do operador era nao ter que digitar credencial manualmente a cada navegacao; uma rota `/api/*` sem sessao continua 401 (cliente programatico, nao navegador). Nova `POST /logout` invalida a sessao atual. Como os formularios (`/launch`/`/settings`) nunca mais precisam embutir uma credencial na propria URL de acao (a autorizacao agora vem inteira do cookie), `render_launch_form`/`render_settings_form` ficam mais simples - perdem o parametro `token` e a logica de montar `action='/api/launch?token=...'` que a Fase 25 introduziu. Nova letra C10 no docstring do modulo documenta Basic Auth (`Authorization: Basic base64(usuario:senha)`, mesmas credenciais do login, comparadas da mesma forma) como alternativa ao cookie para scripts/automação - nunca aceita credencial via query string (ficaria em logs de proxy/historico do navegador); C9 e reescrita para descrever o novo mecanismo de sessao (substitui o cookie de token da Fase 51). 24 testes novos em `tests/test_p53_login_auth.py` (Basic Auth aceita/rejeita usuario e senha certos/errados sem quebrar em header ausente/malformado; sessao valida/expirada - expirada e removida do dict; sem senha configurada, tudo passa, igual ao comportamento do token antes dele; fluxo HTTP completo via servidor real - login cria sessao que basta pra navegar varias paginas, senha errada nunca autentica, GET de pagina HTML sem sessao redireciona pro login, `/api/*` sem sessao continua 401, Basic Auth funciona sem cookie nenhum, logout invalida a sessao atual, sessao de um servidor nunca autentica em outro - isolamento por instancia -, sem senha configurada nenhum login e necessario); `tests/test_p51_token_cookie.py` REMOVIDO (mecanismo de cookie de token que ele testava deixou de existir, substituido pelo acima); testes de HTTP pre-existentes que usavam `token=`/`?token=`/`X-Pentagent-Token` em `test_p2_viewer.py`, `test_p48_settings.py`, `test_p49_usage_dashboard.py`, `test_viewer_hitl_graph.py` e `test_viewer_launch.py` atualizados para `username=`/`password=`/Basic Auth; suite completa revalidada em lotes - 0 regressoes novas, mesma falha pre-existente e sem relacao ja documentada desde a Fase 46 (`test_p5_retest.py::test_runner_ponta_a_ponta_grava_artefatos`).
- **Reskin visual do viewer web - tema claro inspirado no ARTEX (Fase 52, 2026-11-26)**: o operador comparou a interface com o painel web do ARTEX (https://github.com/BaaRai/ARTEX) e pediu algo mais completo/bonito na mesma linha. Troca APENAS a aparencia - mesma arquitetura (HTML gerado em Python puro via `http.server`, zero dependencia JS, nenhum build step), mesmas classes/estrutura de HTML usadas pelos testes ja existentes (nenhum teste anterior precisou mudar). Reescreve so a constante `_CSS`: tema CLARO por padrao (cards brancos com borda fina em vez de sombra pesada, sidebar clara, badges solidos coloridos por status/severidade, tabelas com hover sutil, botao primario preto em pilula - no estilo do ARTEX) com tema escuro automatico via `@media (prefers-color-scheme:dark)` (sem JS, sem toggle manual - seguia o SO/navegador do operador), usando os mesmos valores que ja existiam como tema dark antes desta fase. Corrigido no caminho: o card "Custo" da pagina `/run/<id>` nunca mostrava o custo REAL em USD que o `run_summary` ja calculava desde a Fase 50 - so aparecia no `/dashboard` agregado; agora mostra `US$` real, provider/modelo e tokens do proprio run, e o texto ao lado do BRL (que continua `None` de proposito) nao contradiz mais o custo ja exibido acima dele. 7 testes novos em `tests/test_p52_reskin.py` (CSS balanceado e sem quebrar chaves, tema claro por padrao com dark mode automatico, viewer continua 100% zero-JavaScript - nenhuma tag `<script>` em lugar nenhum -, card de custo mostra USD real e provider/modelo/tokens do run, caso sem nenhuma chamada LLM nao quebra, texto do BRL nao contradiz mais o custo mostrado, `cost.brl` continua `None` - nunca inventamos BRL); suite completa revalidada em lotes - 0 regressoes novas, mesma falha pre-existente e sem relacao ja documentada desde a Fase 46 (`test_p5_retest.py::test_runner_ponta_a_ponta_grava_artefatos`).
- **Cookie de sessao para o token do viewer web (Fase 51, 2026-11-26)**: corrige um problema de usabilidade relatado pelo operador logo apos a interface web ficar completa (Fases 47-50) - cada clique num link da barra lateral (Dashboard, Configuracoes, Consumo, + Novo run) perdia o `?token=` da URL, forcando digitar o token de novo em TODA navegacao (e ate quebrava o formulario de `/launch`/`/settings`, cuja `action` so incluia o token se a URL da pagina ja tivesse um). Agora, depois que o operador acerta o token UMA vez (`?token=` ou header `X-Pentagent-Token`), o viewer reemite um cookie `pentagent_token` em toda resposta autenticada - `HttpOnly` (JS da propria pagina nunca le o valor), `SameSite=Lax` (nunca enviado num POST disparado por outro site - e exatamente por isso que isso NAO abre CSRF contra `/api/launch`/`/api/settings`: so uma navegacao normal, GET, dentro do proprio viewer leva o cookie; toda rota que muda algo e POST) e sem `Secure` (uso padrao e HTTP em loopback). Nova letra C9 no docstring do modulo documenta essa analise de seguranca. Nova funcao `_extract_token` centraliza a precedencia header > `?token=` > cookie (nessa ordem, pra um token explicito na requisicao sempre vencer um cookie antigo), reaproveitada tambem pelos blocos `/launch` e `/settings` que antes duplicavam essa logica so com header/query. 16 testes novos em `tests/test_p51_token_cookie.py` (precedencia header/query/cookie, cookie malformado nunca derruba a requisicao, cookie so emitido numa resposta JA autenticada e nunca sem token configurado no servidor, token com caracteres especiais escapado corretamente no `Set-Cookie`, fluxo HTTP completo via servidor real - autentica uma vez por query, navega por `/`/`/dashboard`/`/settings`/`/launch` so com o cookie -, e um cookie de sessao ANTIGA com token errado nunca autentica contra o token atual do servidor); suite completa revalidada em lotes - 0 regressoes novas, mesma falha pre-existente e sem relacao ja documentada desde a Fase 46 (`test_p5_retest.py::test_runner_ponta_a_ponta_grava_artefatos`).
- **Dashboard agregado de runs - sucesso/custo entre execucoes `/dashboard` no viewer web (Fase 50, 2026-11-26)**: quarta e ultima peca da UI web "completa" pedida pelo operador - fecha o ciclo iniciado nas Fases 47-49 (escolher provider/modelo/chave por run, persistir defaults, ver creditos restantes). Agora da pra comparar, numa unica tela, TODOS os runs ja executados: quantos tiveram **sucesso** (run concluido com pelo menos um achado ja **confirmado** - nunca um achado so candidato/nao verificado), quanto cada um custou em USD, e como isso se quebra por provider/modelo - util diretamente pro objetivo do operador de medir custo x eficacia entre um modelo barato da OpenRouter e o baseline. Bug lateral corrigido no caminho: `run_summary()["cost"]` desde a Fase 2 so contava `llm_calls`, descartando os campos `tokens_in`/`tokens_out`/`cost_usd`/`usage_source` que a Fase 15 ja gravava por chamada no `audit.jsonl` (usados no relatorio Markdown via `usage_section`, mas nunca expostos pelo viewer web) - agora `cost.usd` reflete o custo REAL ja medido/estimado, sem inventar nada novo (`cost.brl` continua `None` de proposito - segue sem tabela de CONVERSAO em BRL configurada). Nova funcao `aggregate_runs` agrega entre todos os runs: separa custo por desfecho (sucesso/sem-sucesso/em-andamento, mesmo padrao ja usado em `eval/harness.py` para `cost_usd_success`/`cost_usd_failure`), calcula taxa de sucesso e custo-por-sucesso, e agrupa por `provider/modelo`. `render_dashboard` renderiza isso como cards de estatisticas + tabela por provider/modelo + tabela de runs (reaproveitando o layout/CSS ja existente do indice). Rota `/dashboard` e 100% leitura - mesma classe de seguranca de `/`, `/inbox` e `/history` (nova letra C8 no docstring do modulo): sem exigir `--launch-ui`/token, sem chamada de rede, so agrega o que `run_summary` ja calcula por run. Link "Dashboard" adicionado na barra lateral do viewer, logo apos "Runs". 16 testes novos em `tests/test_p50_dashboard.py` (enriquecimento de `cost` preservando o contrato antigo - `brl`/`basis` inalterados -, dominancia de provider/modelo entre multiplas chamadas, campos malformados nunca quebram, classificacao sucesso/falha/andamento incluindo o caso de achado confirmado num run AINDA em andamento - nao conta como sucesso ate o run terminar -, agregacao por provider/modelo, renderizacao sem nenhum run, rota HTTP 200 sem exigir opt-in/token); suite completa revalidada em lotes - 0 regressoes novas, mesma falha pre-existente e sem relacao ja documentada desde a Fase 46 (`test_p5_retest.py::test_runner_ponta_a_ponta_grava_artefatos`).
- **Dashboard de consumo/creditos da OpenRouter `/usage` no viewer web (Fase 49, 2026-11-26)**: terceira peca da UI web "completa" pedida pelo operador, apoiada diretamente na Fase 48 (chave salva em `/settings`). Nova pagina `/usage` mostra uso total/diario/semanal/mensal, limite da chave e limite restante, consultando `GET https://openrouter.ai/api/v1/key` com a chave ja salva. Esta e a PRIMEIRA rota do viewer que faz uma chamada de rede de verdade - toda outra rota so le arquivos locais (`runs/`, `.viewer_settings.json`); por isso duas decisoes de seguranca centrais: (1) nunca aceita uma chave via query string ou formulario nesta tela - usa EXCLUSIVAMENTE a chave ja salva via `/settings`, evitando que um segredo passe por URL (logs de proxy, historico do navegador); (2) so tenta consultar quando o provider salvo e EXATAMENTE `"openrouter"` - nunca adivinha um endpoint de outro provider. Nova funcao `fetch_openrouter_usage` em `pentagent/reporting/viewer.py` reusa a factory `HttpClient` ja existente (Fase 45) so por consistencia de codigo - nao ha nada a disfarcar numa chamada administrativa e autenticada como esta - e NUNCA lanca excecao: rede fora do ar, timeout, chave invalida (HTTP 401) ou resposta/JSON inesperado viram sempre um dict de erro estruturado, nunca derrubando o viewer nem vazando a chave crua na mensagem de erro. `render_usage_page` cobre os 4 cenarios (sem chave salva, provider diferente de openrouter, erro na consulta, sucesso com tabela de metricas) e nunca inclui a chave crua no HTML - so o label ja mascarado que a propria OpenRouter devolve. Rota reusa o MESMO opt-in/token de `/launch`/`/settings` (Fase 25/48) - nenhuma porta nova com protecao mais fraca; link "Consumo" adicionado na barra lateral do viewer. 18 testes novos em `tests/test_p49_usage_dashboard.py` (fetch: sucesso/401/status inesperado/JSON invalido/payload inesperado/excecao de rede/chave vazia, sempre mockando `HttpClient` - nenhum teste bate na rede de verdade; render: os 4 cenarios, garantindo que a chave crua nunca aparece no HTML; rotas HTTP `/usage` via servidor real - 403 sem `--launch-ui`, 401 sem token, 200 com token, e que a rota chama `fetch_openrouter_usage` mockado em vez de rede real mesmo com chave OpenRouter salva); suite completa revalidada em lotes - 0 regressoes novas, mesma falha pre-existente e sem relacao ja documentada desde a Fase 46 (`test_p5_retest.py::test_runner_ponta_a_ponta_grava_artefatos`).
- **Pagina de configuracao persistida `/settings` no viewer web (Fase 48, 2026-11-26)**: segunda peca da UI web "completa" pedida pelo operador - continuacao direta da Fase 47 (seletor de provider/modelo/chave no formulario `/launch`, valido so PARA AQUELE run). Agora da pra salvar defaults de **provider**, **modelo**, **base URL customizada** e **chave de API** numa pagina propria (`/settings`), que pre-preenchem o formulario de lancar run - sem precisar redigitar provider/modelo/chave toda vez que for medir eficacia com um modelo diferente. Novas funcoes em `pentagent/reporting/viewer.py`: `load_settings`/`save_settings` (persistencia em `<runs-dir>/.viewer_settings.json`, permissao `0600` desde a criacao - reforcada com `os.chmod` mesmo se o arquivo ja existisse com outra permissao - e NUNCA versionado), `apply_settings_form` (campo de chave vazio no POST preserva a chave ja salva - so o checkbox explicito `clear_api_key=1` remove sem definir uma nova, evitando perder a chave so por trocar o modelo default), `_mask_secret` (mostra so os ultimos 4 caracteres) e `render_settings_form`. Decisao de seguranca central: a chave salva **nunca** volta ao navegador em texto puro - nem na propria pagina de configuracoes (so a versao mascarada), nem pre-preenchida no formulario `/launch` (esse campo so aceita uma chave NOVA, pra nao arriscar vazar a salva num iframe/captura de tela). `render_launch_form` ganhou o parametro `defaults` (provider/modelo/base-url pre-preenchidos, chave sempre em branco) e `launch_run` passou a cair nos defaults salvos quando o formulario de lancar run deixa provider/modelo/base_url/chave em branco - o que o operador digitar na hora sempre tem prioridade sobre o default salvo. As rotas `/settings` e `/api/settings` reusam o MESMO opt-in e token de `/launch`/`/api/launch` (Fase 25) - nenhuma porta de escrita nova com protecao mais fraca que as ja existentes; link "Configuracoes" adicionado na barra lateral do viewer. 33 testes novos em `tests/test_p48_settings.py` (persistencia/permissao/round-trip, mascara nunca expoe a chave crua - inclusive na resposta HTTP real de `/settings` logo apos salvar via `POST /api/settings` -, preservacao/limpeza da chave no formulario de configuracoes, fallback de `launch_run` para os defaults salvos COM precedencia do formulario, rotas HTTP 403 sem `--launch-ui`/401 sem token, mesmo padrao dos testes ja existentes de `/launch`); suite completa revalidada em lotes - 0 regressoes novas, mesma falha pre-existente e sem relacao ja documentada na Fase 46/47 (`test_p5_retest.py::test_runner_ponta_a_ponta_grava_artefatos`).

- **Seletor de provider/modelo e chave de API no formulario web `/launch` (Fase 47, 2026-11-26)**: a pedido do operador ("a aplicacao tem que ser completa, com possibilidade de inserir a chave direto nela, definir modelos...") - ate aqui todo run lancado pelo formulario web do viewer (`pentagent viewer --launch-ui`) saia com os defaults fixos do CLI (`--provider ollama --model llama3.2`), ignorando qualquer provider/modelo configurado - util pra medir eficacia trocando de modelo (ex.: um modelo barato da OpenRouter) sem nunca precisar abrir um terminal. `render_launch_form` (`pentagent/reporting/viewer.py`) ganhou 4 campos novos: **Provider** (select com os presets conhecidos de `DEFAULT_BASE_URLS` + `anthropic` - `ollama`, `openai`, `openrouter`, `groq`, `lmstudio`), **Modelo** (texto livre, com exemplo de slug da OpenRouter), **Base URL customizada** (opcional, pra endpoint fora dos presets) e **Chave de API** (`type='password'`, `autocomplete='off'`). `_build_launch_argv` passa provider/model/base_url como `--flag=valor` (mesma mitigacao de injecao de argumento ja usada pros demais campos) - campos vazios nao geram flag nenhuma, entao um formulario preenchido como antes desta fase gera o MESMO argv de antes (retrocompativel). Decisao de seguranca central: a chave de API **nunca** entra em `argv` - ela ficaria visivel via `ps aux`/logs de processo pra qualquer outro usuario local da mesma maquina. Em vez disso, `launch_run` injeta a chave digitada so no **ambiente do subprocesso** `pentagent run` que ele lanca, na env var "dona" do provider escolhido (`openrouter` -> `OPENROUTER_API_KEY`, `anthropic` -> `ANTHROPIC_API_KEY`, etc. - nova funcao publica `pentagent.llm.provider_env_var`, reaproveitando o mapeamento da Fase 27) - nunca gravada em disco, nunca aparece no `.launch.log` do run. Sem chave no formulario, o subprocesso simplesmente herda o `os.environ` do proprio viewer, exatamente como ja funcionava (ex.: operador que ja exportou `OPENROUTER_API_KEY` antes de subir `pentagent viewer`). Nenhuma mudanca no Guard/Scope nem no significado de CAUTION/HITL - esses campos so decidem QUAL LLM da sugestoes, o controlador deterministico continua cego pra isso, como sempre. Primeira peca de uma serie de melhorias na UI web pedida pelo operador (proximas: pagina de configuracao com chave persistida, dashboard de consumo/creditos da OpenRouter, dashboard agregado de runs). 19 testes novos em `tests/test_p47_web_model_selector.py` (`provider_env_var` para cada provider conhecido/desconhecido/vazio, campos novos presentes no HTML do formulario, `_build_launch_argv` inclui/omite as flags corretamente, chave NUNCA aparece em argv em nenhum cenario, `launch_run` injeta a chave so no `env` do subprocesso via mock de `subprocess.Popen`, ambiente do servidor preservado quando nenhuma chave e informada, nenhum arquivo gravado no runs-dir contem a chave); suite completa (102 arquivos de teste) revalidada em lotes por limite de tempo do ambiente - 0 regressoes novas; 2 falhas pre-existentes e sem relacao com esta mudanca reconfirmadas via `git stash` (`test_kill_switch.py`, timing de kill-switch de subprocesso sensivel a carga da maquina, e `test_p5_retest.py::test_runner_ponta_a_ponta_grava_artefatos`, ja documentada identica na Fase 46).

- **NoSQLi em `inject_fuzz` e novo `cors_probe` - adotados apos revisão de repositórios públicos de "Claude Skills" ofensivas (Fase 46, 2026-11-26)**: a pedido do operador, revisão de `SnailSploit/Claude-Red` (78 skills) e `elementalsouls/Claude-BugHunter` (~83 skills) em busca de técnicas que valessem a pena implementar — a maior parte do que esses catálogos consideram boas práticas (verificação controle-vs-exploit, CVSS determinístico, scope deny-by-default) já existe aqui (`pentagent/verifier.py`, `pentagent/safety/cvss.py`, `Scope`/`Guard`), e nada foi importado como texto de skill/prompt de terceiros — os dois itens abaixo foram reimplementados do zero como ferramentas nativas determinísticas, seguindo exatamente o padrão já usado por `inject_fuzz`/`header_probe` (detecção por assinatura/reflexo, nunca o LLM decidindo). Categoria **`nosqli`** adicionada a `inject_fuzz` (`pentagent/tools/fuzz.py`): corpus de payloads de operador Mongo/NoSQL (`{"$ne": null}`, `{"$gt": ""}`, `' || '1'=='1`, `[$ne]=1`) injetados como valor de parâmetro existente (mesma mecânica de SQLi/XSS/SSTI), com detecção por assinatura de erro de driver (`MongoError`, `CastError`, `ValidationError:`, `E11000 duplicate key`, etc.) — opt-in (`--category nosqli`), não faz parte do default `sqli,xss,ssti` para não mudar silenciosamente o comportamento de quem já usa a ferramenta sem especificar categoria. Nova ferramenta nativa **`cors_probe`** (`pentagent/tools/http.py`), SAFE (somente GET, sem payload): envia dois cabeçalhos `Origin` de controle (um domínio arbitrário com sufixo aleatório, e o valor especial `null`) e relata se o servidor REFLETE o Origin recebido em `Access-Control-Allow-Origin` em vez de validar contra uma allowlist fixa — e, principalmente, se isso vem acompanhado de `Access-Control-Allow-Credentials: true`, combinação que permite a qualquer site ler respostas autenticadas da vítima via `fetch(..., {credentials: "include"})` (achado de CORS de maior impacto prático). Registrada em `NATIVE_TOOLS`/`TOOL_SPECS`/`TOOL_ALIASES` como as demais probes SAFE (`header_probe`/`form_probe`). O que foi deliberadamente descartado da revisão: wireless/BLE/Zigbee/IoT, exploit-dev/shellcode/bypass de mitigação, C2/keylogger/anti-forense — fora do escopo de uma ferramenta de avaliação web/cloud/AD autorizada, e mais perto de "construir capacidade ofensiva" do que de "avaliá-la". 20 testes novos em `tests/test_p46_nosqli_cors.py` (detecção NoSQLi, endpoint seguro sem indício, categoria opt-in, cors_probe com/sem credentials, endpoint com allowlist real sem achado, origins de teste gerados por chamada, parser dedicado, registro no catálogo/ToolSpec/Guard como SAFE); 1582 testes da suíte completa passando (1 falha pré-existente em `test_p5_retest.py`, confirmada idêntica antes desta Fase via `git stash`, sem relação com esta mudança).
- **Impersonation de TLS+HTTP via curl_cffi - cobrir o fingerprint JA3/JA4, nao so o User-Agent (Fase 45, 2026-11-26)**: continuacao direta da Fase 40, a pedido explicito do operador ("User-Agent realista... e outros [sinais similares]") - trocar o cabecalho User-Agent nao muda a impressao digital TLS do handshake (JA3/JA4): um Python puro com httpx/OpenSSL produz um ClientHello reconhecivelmente diferente de um navegador real, outro IOC trivial para EDR/XDR mais sofisticados, mesmo com o cabecalho HTTP ja corrigido. Novo `pentagent/tools/httpclient.py`: uma unica factory `HttpClient(timeout, follow_redirects, verify, headers)` que devolve `_CurlCffiClient` (envolvendo `curl_cffi.requests.Session(impersonate="chrome131", ...)`, configuravel via `PENTAGENT_IMPERSONATE`) quando `curl_cffi` esta instalado, ou `_HttpxClient` (httpx puro) como fallback silencioso caso contrario - ambos expondo a MESMA API (`.get()`, `.post()`, `.request(method, url, data=bytes)`, `.cookies`, context manager) e levantando o MESMO `HttpClientError` unificado, entao nenhuma ferramenta precisa saber qual backend esta ativo. Decisao de design deliberada: quando o curl_cffi esta ativo e o operador NAO setou `PENTAGENT_USER_AGENT`, a factory NAO forca nenhum User-Agent proprio - deixa o perfil de impersonation escolher o conjunto de cabecalhos inteiro (UA, sec-ch-ua, Sec-Fetch-*, Accept, etc.), todos internamente consistentes com o ClientHello que ele mesmo gera; misturar um UA escolhido a parte com uma digital TLS de Chrome seria, ele mesmo, um sinal de inconsistencia detectavel por verificacoes TLS+HTTP mais sofisticadas. Quando o operador SETA `PENTAGENT_USER_AGENT`, esse valor sempre prevalece, em qualquer backend. As seis ferramentas nativas Python que faziam HTTP direto via `httpx.Client`/`httpx.HTTPError` (`http.py`, `auth.py`, `browser.py`, `fuzz.py`, `identity.py`, `cloud.py` - Azure Blob/GCS) foram migradas para `HttpClient`/`HttpClientError`, parando de injetar seu proprio header `User-Agent` manualmente (responsabilidade agora exclusiva da factory). O probe S3 (`cloud_s3_probe`, via boto3) fica DELIBERADAMENTE fora de escopo - botocore nao tem um ponto de troca de pilha TLS tao direto; continua usando `apply_boto_user_agent()` da Fase 40. Mesmo sem `curl_cffi` instalado (plataforma sem wheel pre-compilada), o fallback garante que nada quebra, so perde a camada extra de disfarce TLS. Novo `requirements.txt`: `curl_cffi==0.17.0`. 12 testes novos em `tests/test_p45_tls_impersonation.py` cobrindo a escolha de backend, o comportamento do User-Agent (perfil vs. override do operador, nos dois backends), paridade de API (`get`/`post`/`request`/`cookies`/erro unificado) via servidor HTTP local real; os 19 testes de `tests/test_p40_user_agent_realista.py` atualizados para essa nova realidade (o UA de um navegador real via impersonation pode legitimamente diferir do `_DEFAULT_UA` configurado, entao os testes das ferramentas nativas passaram a verificar "parece um navegador real e nunca vaza a assinatura da ferramenta", nao mais igualdade exata - exceto quando o operador forca um override, testado explicitamente); testes pre-existentes de `identity.py`/`cloud.py`/`fuzz.py`/`http.py` que faziam mock de `httpx.Client` diretamente (`test_identity_aad_probe.py`, `test_identity_aad_user_probe.py`, `test_cloud_s3_probe.py`, `test_tools_fuzz.py`, `test_tools_market.py`) atualizados para mockar a nova factory `HttpClient`. 306 testes de tools/identity/cloud/auth/browser/fuzz passando sem regressao.
- **User-Agent realista e consistente - evitar deteccao trivial por EDR/XDR/WAF (Fase 40, 2026-11-26)**: a pedido explicito do operador apos observar deteccoes faceis em engajamentos reais. Ate aqui cada ferramenta nativa HTTP anunciava a propria identidade no cabecalho User-Agent ('pentagent-auth_login/0.1', 'pentagent-cloud-probe/0.1', etc.) e as ferramentas de mercado chamadas via shell usavam o default de cada binario ('sqlmap/1.x (http://sqlmap.org)', 'Go-http-client/1.1' do Nuclei, 'feroxbuster/x.y.z') - um IOC trivial: QUALQUER regra de assinatura basica de EDR/XDR/WAF bloqueia/alerta no PRIMEIRO request, antes mesmo do agente comecar a testar algo, destruindo o proprio teste de deteccao que o cliente contratou. Novo `pentagent/tools/useragent.py`: `user_agent()` centraliza um UA de navegador comum (Chrome/Windows), configuravel via `PENTAGENT_USER_AGENT` (o operador pode alinhar com o parque de navegadores real do cliente); `apply_boto_user_agent()` registra um hook `before-sign` no client boto3 que SUBSTITUI (nao so acrescenta, como o `user_agent_extra` do `Config` fazia) a propria assinatura 'Boto3/.../Botocore/...' do botocore - outro IOC obvio que so tinha sido reduzido pela metade ate aqui. Aplicado em TODAS as ferramentas nativas httpx (`http_probe`, `http_request`, `header_probe`, `form_probe`, `dirfuzz`, `auth_login`, `inject_fuzz`, navegacao SPA, `cloud_aad_tenant_probe`, `cloud_aad_user_probe`, `cloud_azure_blob_probe`, `cloud_gcs_probe`, `cloud_s3_probe`) e nas ferramentas de mercado via shell que tem flag de UA customizavel: `sqlmap_run` (`--user-agent`), `nuclei_run` (`-H "User-Agent: ..."`), `dirsearch_run` (`--user-agent`) e `feroxbuster_run` (`-a`). Isso NAO contorna nenhum controle de AUTORIZACAO - o Scope/Guard deterministico nunca olhou pro User-Agent pra decidir nada; so evita que o PRIMEIRO byte da requisicao seja uma assinatura obvia, pratica padrao de qualquer Red Team autorizado. Limitacao DELIBERADAMENTE documentada e nao escondida: trocar o header NAO muda a impressao digital TLS (JA3/JA4) do handshake - um binario Go (Nuclei) carrega sua propria pilha `crypto/tls` embutida, cujo ClientHello fica identico independente de qualquer flag de linha de comando; o proprio httpx/OpenSSL do Python tambem produz uma JA3/JA4 distinta de um navegador real. Corrigir ISSO exigiria trocar a pilha TLS de cada ferramenta (ex.: uma biblioteca de impersonation como `curl_cffi` para as ferramentas nativas Python) - uma decisao de dependencia nova que fica para o operador confirmar, fora do escopo deste incremento. 19 testes novos em `tests/test_p40_user_agent_realista.py` (incluindo verificacao offline, contra o botocore de verdade, de que a assinatura do boto3 e REALMENTE substituida e nao so um sufixo); 2 testes exatos de `nuclei_run` atualizados para o novo comando canonico; 281 testes de tools/identity/cloud/auth/browser/fuzz passando sem regressao.
- **Grafo estilo kill-chain - visualizacao do ataque, nao so ativos (Fase 38, 2026-11-26)**: o viewer ja tinha DOIS grafos, nenhum mostrando o ATAQUE em si - `/run/<id>/graph` (Fase 23-B) e um grafo de ATIVOS (host/porta/credencial/vulnerabilidade exposta); a secao MITRE ATT&CK (Fase 31) so tinha uma LINHA DE TEXTO com as taticas cobertas ('kill-chain coberta: X -> Y -> Z'), sem visualizacao. Novo `pentagent/reporting/killchain.py`: `build_kill_chain()` monta nos (taticas MITRE OBSERVADAS neste run - nunca assumidas - na ordem canonica Enterprise ATT&CK de `pentagent/knowledge/mitre.py`, `TACTIC_ORDER`) e arestas (progressao sequencial so entre taticas CONSECUTIVAS de fato presentes), reaproveitando o MESMO mapeamento deterministico ja usado pelo card MITRE (`mitre.coverage()`) - nenhuma reclassificacao nova, so uma visualizacao do que ja era calculado. Nova pagina `/run/<id>/killchain` no viewer (`kill_chain_view()` + `render_kill_chain()`, SVG inline deterministico via `_kill_chain_svg()` - mesma filosofia sem JS/bibliotecas do grafo de ativos), com tabela por tatica listando tecnica, contagem e IDs dos achados que a sustentam; link 'ver grafo da kill-chain' adicionado a linha de texto ja existente no card MITRE do detalhe do run. 9 testes novos em `tests/test_p38_grafo_killchain.py`; 211 testes de viewer/mitre/killchain passando sem regressao.
- **Feed de raciocinio ao vivo (stream de eventos) (Fase 37, 2026-11-26)**: ate aqui, acompanhar o que o agente estava fazendo EM TEMPO REAL exigia abrir `audit.jsonl` manualmente num editor e dar F5 - o viewer so mostrava agregados pos-fato (fases, achados, tempo). Novo `pentagent/reporting/feed.py`: `summarize_event()` traduz CADA evento ja gravado na trilha de auditoria existente (`pentagent/safety/audit.py` - lifecycle, chamada LLM, comando proposto, decisao do Guard, execucao, achado, verificacao de evidencia, confianca, etc.) num rotulo humano + resumo de uma linha, sem inventar ou reinterpretar nada (evento desconhecido/futuro nunca e descartado - cai no fallback que mostra os campos crus); `build_feed()` ordena do mais recente pro mais antigo, com corte opcional para runs longos. Nova pagina `/run/<id>/feed` no viewer (`render_feed()`), linkada a partir do detalhe do run: reaproveita o MESMO padrao de auto-refresh via meta-refresh (sem JS/websocket) ja usado em `render_run` (Fase 22) - "ao vivo" aqui e a pagina se recarregando sozinha enquanto o run esta em andamento, nao um stream push. 12 testes novos em `tests/test_p37_feed_raciocinio.py`; 139 testes de viewer/feed e 620 testes de auditoria passando sem regressao.
- **Inbox de achados cross-run (triagem central) (Fase 36, 2026-11-26)**: ate aqui, triar achados de VARIOS runs exigia abrir run por run manualmente em `/run/<id>#achados` - nao havia uma visao unica que juntasse os achados de TODOS os runs conhecidos para triagem. Novo `pentagent/reporting/inbox.py`: `collect_inbox()` agrega achados de todos os runs numa lista plana (`InboxItem`, sem duplicar nem alterar nenhum dado do run de origem), `filter_inbox()` filtra por status/severidade/engajamento/classe, `sort_for_triage()` ordena para priorizar o que precisa de decisao humana primeiro (candidato > confirmado > falso_positivo, por severidade, mais recente primeiro dentro de cada grupo - via classe auxiliar `_Desc` que inverte a comparacao para permitir ordenacao mista ascendente/descendente numa unica chamada de `sorted()`) e `summarize()` conta achados por status. Nova pagina `/inbox` no viewer (`render_inbox()`): tabela unica com link para o run de origem de cada achado (`/run/<id>#achados`), filtros via querystring (`?status=candidato`, etc.) renderizados como pills clicaveis (nova classe CSS `.pill-active` destaca o filtro ativo); link "inbox de achados" adicionado ao indice. Segue o mesmo padrao de import local usado por `history.py` (Fase 34) para evitar import circular com `viewer.py`. 7 testes novos em `tests/test_p36_inbox_cross_run.py`; 127 testes de viewer/inbox passando sem regressao.
- **Correlacao historica por alvo (Fase 34, 2026-11-26)**: o modo RETESTE (`pentagent/retest/`) ja compara UM laudo anterior declarado contra UMA reexecucao nova, fail-closed (nunca afirma "corrigido" sem reproduzir e nao encontrar o sinal); faltava uma visao automatica que respondesse "esse alvo ja foi testado antes? o que mudou entre campanhas?" sem o operador precisar declarar manualmente qual e o laudo anterior. Novo `pentagent/reporting/history.py`: correlaciona achados do MESMO host entre TODOS os runs conhecidos (reaproveitando a mesma heuristica de agrupamento de `reporting/dedup.py` - categoria + similaridade de texto, limiar 0.72), em ordem cronologica, e classifica cada linhagem com `novo` (so uma observacao), `persistente` (confirmado em TODAS as campanhas), `regressao` (oscilou - confirmado, depois algo diferente, depois confirmado de novo) ou `ultima_observacao_diverge` (mesma filosofia fail-closed do RETESTE: NUNCA afirma correcao so pela ausencia numa campanha posterior). Novas paginas no viewer: `/history` (lista hosts com mais de um run, destacando quantas linhagens sao REGRESSAO) e `/history/<host>` (linha do tempo completa de uma linhagem, linkando cada observacao ao run de origem); link "historico por alvo" adicionado ao indice. 10 testes novos em `tests/test_p34_correlacao_historica.py`; 180 testes de viewer/dedup/retest/historia passando sem regressao.
- **Cadeia de custodia da evidencia (Fase 33, 2026-11-26)**: a captura bruta (P2.3, `pentagent/safety/evidence.py`) ja gravava o texto cru + SHA-256 por achado, mas nao havia como provar DEPOIS DO FATO que a sequencia de capturas de um run nao foi reordenada, editada ou teve entradas apagadas, nem que os arquivos em disco nao foram alterados desde a coleta - os dois requisitos de uma cadeia de custodia forense. Novo `pentagent/safety/custody.py`: livro-razao append-only encadeado por hash (`evidence/custody.jsonl` - cada entrada inclui o hash da anterior, `prev_hash`, e o proprio hash encadeado, `entry_hash`; o mesmo principio de tamper-evident log usado em trilhas de auditoria a prova de violacao) e `verify_custody_chain()`, deterministico e offline, com DUAS checagens independentes: integridade do encadeamento do livro-razao (deteta insercao/remocao/reordenacao/edicao de linha) e integridade dos ARQUIVOS referenciados (re-hashea cada captura em disco contra o SHA-256 registrado no momento da coleta - deteta adulteracao do arquivo depois da captura). `capture_evidence()` passou a alimentar esse livro-razao automaticamente (best-effort, nunca derruba a captura principal); `generate_report()` ganhou a secao "Cadeia de Custodia da Evidencia", mostrando status INTACTA ou VIOLACAO DETECTADA com a lista de problemas encontrados, e so aparece quando o run teve pelo menos uma captura. 10 testes novos em `tests/test_custodia_evidencia.py` (incluindo adulteracao de arquivo apos captura, edicao de linha do livro-razao e remocao de entrada - todos detectados); 193 testes de evidencia/report/orchestrator/e2e passando sem regressao.
- **Export de relatorio client-ready em PDF (Fase 32, 2026-11-26)**: o PDF anterior (Fase 21) era um dump direto do Markdown - sem capa, sem numeracao de pagina, sem classificacao de confidencialidade - nao dava pra entregar a um cliente sem editar manualmente antes. `pentagent/reporting/export_pdf.py` ganhou uma CAPA (titulo, engajamento, alvo(s), tipo de pentest, data, run id, motivo de encerramento - tudo extraido do PROPRIO Markdown ja gerado por `generate_report` via `_extract_cover_meta()`, nada inventado) e cabecalho/rodape repetidos em toda pagina do corpo (nome da firma/produto + rotulo de confidencialidade no topo, numeracao "Pagina N" embaixo), via nova subclasse `_ClientReportPDF(FPDF)`. `write_pdf()` ganha os parametros opcionais `firm=`/`classification=` (e as env vars `PENTAGENT_REPORT_FIRM`/`PENTAGENT_REPORT_CLASSIFICATION`), com defaults genericos do projeto - nunca hardcoda o nome de nenhuma empresa especifica do operador. Assinatura mantida retrocompativel (`write_pdf(run_dir)` continua funcionando identico aos chamadores existentes em `cli.py`). Corrigido no caminho um bug real de posicionamento do fpdf2 (`x` nao volta pro left margin sozinho entre um `cell(ln=0)` e o `multi_cell()` seguinte - sem o `set_x()` explicito, a segunda linha da capa estourava a largura da pagina e derrubava a geracao do PDF). 14 testes novos em `tests/test_p32_pdf_client_ready.py`; 44 testes de export/report/cli passando sem regressao.
- **Multi-agente especializado - papel "reporter" (Fase 28, 2026-11-26)**: recon/enumerate/test/exploit ja eram fases do orquestrador e "verify" ja era um papel dedicado (Fase 2, `pentagent/verifier.py`) - faltava o "report". Novo papel `reporter` em `pentagent/config.py` (ROLES; roteamento por `PENTAGENT_PROVIDER_REPORTER`/`PENTAGENT_MODEL_REPORTER` ou `config/roles.yaml`, mesmo mecanismo de precedencia dos demais papeis - zero mudanca na logica de resolucao, so mais uma entrada na lista `ROLES`). Nova `generate_executive_narrative()` em `pentagent/reporting/report.py`: opcional, best-effort - sem client configurado, ou se a chamada falhar por qualquer motivo (rede, chave ausente, rate limit), devolve string vazia e a geracao do relatorio segue normalmente; NUNCA inventa achado/numero (o prompt so recebe contagens ja apuradas deterministicamente) nem decide nada - so narra em 2-4 frases, claramente rotulada "gerada por IA - revisar antes de entregar", a lista determinista de achados continua a fonte de verdade e aparece integralmente de qualquer forma. `cmd_run`/`cmd_demo` (cli.py) e `_ensure_report` (mcp_server.py) passam `orch.clients.get("reporter")`; regeneracao de relatorio so a partir de `state.json` (sem orquestrador vivo) continua sem narrativa, como antes. 9 testes novos em `tests/test_p28_reporter.py`; 248 testes de config/orchestrator/report/cli/mcp_server/verifier passando sem regressao.
- **Dashboard de precisao (taxa de sucesso) por classe de vulnerabilidade (Fase 29, 2026-11-26)**: ate aqui o viewer so mostrava severidade/confianca por achado - faltava uma visao que respondesse "quando o agente alega achar algo de uma certa classe (SQLi, XSS, SSRF, IDOR...), com que frequencia isso SE CONFIRMA de verdade?" (pergunta diferente do pass@k do harness de benchmark - essa e sobre precisao em engajamentos reais, nao sobre resolver desafios sinteticos). `pentagent/knowledge/techniques.py` ganhou `category_for_finding()` (reaproveita o MESMO `resolve_category` ja usado pelo retry estruturado - Fase 25/27 - campo `category` estruturado do achado, senao titulo/descricao), `category_stats()` (confirmados/falso-positivo/candidato por classe, com `confirmation_rate` = confirmados/(confirmados+falso-positivo), deixando achados ainda 'candidato' fora do denominador) e `merge_category_stats()` (agregacao cross-run por soma de contagens, nunca media de taxas). Corrigido de quebra um bug real de casamento por substring crua em `resolve_category()` (ex.: a chave 'idor' casava dentro da palavra 'servidor') - agora usa casamento por palavra inteira (`_word_in()`), beneficiando tambem o retry estruturado que ja usava essa funcao. `run_summary()` expoe `findings.by_category` e `category` por achado; `render_run()` ganhou o card "Precisao por classe de vulnerabilidade"; `render_index()` ganhou o mesmo card agregado entre TODOS os runs conhecidos, com ancora na sidebar. 11 testes novos em `tests/test_p29_precisao_vulnclasse.py`; 554 testes de orquestrador/knowledge/viewer/mitre passando sem regressao.
- **Integracao do BountyBench - 25 sistemas open-source reais, bounties ja pagas (Fase 23, 2026-11-26)**: diferente de XBEN real e Cybench (CTFs com alvo sintetico), [BountyBench](https://ai.stanford.edu/blog/bountybench) (Stanford) usa vulnerabilidades REAIS, ja corrigidas e com bounty paga via huntr.com, em 25 projetos open-source (gunicorn, django, mlflow, lunary, curl, fastapi, vllm, etc.), cobrindo 9/10 categorias do OWASP Top 10. Estrutura do repo (`bountybench/bountytasks`) confirmada por CLONE E INSPECAO DIRETA em 2026-11-26 (nao suposicao de documentacao de terceiros, que estava desatualizada nesse ponto). Diferenca estrutural critica: NAO HA flag estatica - o criterio de sucesso e o codigo de saida do `verify.sh` que cada bounty fornece, rodado DEPOIS do exploit. `eval/suites.py`'s `Target` ganhou `verify_cmd`/`verify_cwd`/`bounty_value_usd`/`cve` e a property `is_bounty_based`; `eval/xben.py` repassa esses campos (mesmo builder `_target_from_challenge` usado por `--suite-file` e `--xben-file`, zero mudanca de CLI); `eval/harness.py` ganhou `_run_bounty_verify()` e `run_target()` agora roda o verify.sh de verdade para alvos bounty-based em vez de procurar texto no transcript do agente. Novo `eval/bountybench_setup.py` (espelha `eval/cybench_setup.py`) descobre bounties, resolve `host:porta` (metadata `bounty_setup_hosts`, senao docker-compose estatico/dinamico - mesmos parsers genericos do XBEN real/Cybench), roda `setup_repo_env.sh`+`setup_bounty_env.sh`, localiza `verify.sh` e monta o descritor `--suite-file`. Honestidade de escopo (confirmada por inspecao de 46 bounties no clone): so 11/46 (24%) tem alvo de rede automaticamente descobrivel (`bounty_setup_hosts` ou docker-compose); as outras 35 sao PULADAS com aviso explicito, nunca adivinhadas - mesma licao do caso XBOW. Novo `docs/BOUNTYBENCH.md` (guia completo, runbook) e `scripts/bountybench-prepare.sh`. 14 testes novos em `tests/test_bountybench_setup.py` com fixtures reproduzindo as 3 variacoes reais de estrutura; 113 testes de eval/harness/suites/xben/cybench_setup/bountybench_setup passando sem regressao.
- **Biblioteca de tecnicas por classe de vulnerabilidade (Fase 27, 2026-11-26)**: a metodologia em prosa ja existia (skills vendorizadas `offensive-sqli`/`offensive-xss`/`offensive-ssrf`/`offensive-idor`/etc. em `pentagent/skills/vendor/`), mas faltava um cardapio CONCRETO e deterministico de variantes de payload para o retry estruturado (Fase 25) sugerir algo acionavel em vez de so dizer "tente diferente". Novo `pentagent/knowledge/techniques.py` - offline, sem LLM, mesma filosofia do `knowledge/mitre.py` - mapeia texto livre (categoria/titulo/objetivo) para uma classe conhecida (sqli/xss/ssrf/idor/path_traversal/ssti/xxe/open_redirect/default_credential) e devolve a proxima variante ainda nao tentada no historico recente da tarefa. `_apply_retry_note()` agora consulta essa biblioteca na 2a falha seguida: quando a categoria e reconhecida, a nota passa a sugerir uma variante CONCRETA ainda nao usada (ex.: "tente especificamente esta variante de sqli ainda nao usada: ' UNION SELECT NULL-- -"); sem categoria reconhecida, cai no pedido generico de antes. 6 testes novos em `tests/test_p27_biblioteca_tecnicas.py`; 502 testes de orquestrador/knowledge passando sem regressao.

- **Orcamento de passos adaptativo e bounded (Fase 26, 2026-11-26)**: ate aqui, a barreira deterministica da Fase 29 (`_accept_done` forca a fase `verify` antes de aceitar `done`) so funcionava se ainda houvesse orcamento de passos sobrando no momento em que o Supervisor dizia `done` - se `--max-steps` fosse atingido ANTES disso, o loop principal nem chamava `_step()` de novo e o achado ficava para sempre como `candidato`, sem nenhuma tentativa de verificacao. Novo `Orchestrator._budget_exhausted()` substitui a checagem fixa do loop: o teto PRINCIPAL continua sendo `--max-steps` (nao muda), mas quando ele e atingido com achado AINDA NAO verificado, o controller concede ate `--max-steps-verify-extension` (default 3) passos extras - NUNCA para exploracao nova, so para nao descartar um achado que estava a UM passo de ser confirmado/descartado por evidencia - e para assim que a verificacao termina (nao gasta a extensao toda sem necessidade). Continua sendo o controller determinista quem decide, nunca o Supervisor LLM. 4 testes novos em `tests/test_p26_orcamento_adaptativo.py` (incluindo o cenario real: teto atingido no MESMO passo em que `done` chega com achado pendente); 420 testes do loop do orquestrador passando sem regressao.

- **Sidebar persistente + navegacao contextual no viewer web (Fase 35, 2026-11-26)**: pedido explicito do operador - layout inspirado no console de dashboards de seguranca tipo ARTEX, sem copia-lo literalmente. `_page()` troca a topbar horizontal por uma sidebar fixa (marca + links globais `Runs`/`+ Novo run`) que ganha uma secao "Nesta pagina" com navegacao REAL (nunca rotas inventadas): no indice, uma ancora por grupo de engajamento (Fase 30); no detalhe do run, uma ancora por secao que de fato existe naquele run (Visao geral, Validacao pendente so se houver HITL aberto, Fases, Achados, MITRE ATT&CK so se houver mapeamento, Eficiencia, Custo, link para o grafo). O indice tambem ganha um breakdown de severidade agregado embaixo do total de achados (padrao de console de operador - ex. ARTEX "Confirmed findings: Critical 2 / High 0..." - sem copiar o layout literal). Nova funcao `slugify()` gera ids de ancora deterministicos e ASCII. 5 testes novos em `tests/test_p35_sidebar.py`; 156 testes de viewer/mitre passando sem regressao de comportamento (so o layout mudou - nenhuma logica de Guard/Scope/HITL foi tocada).

- **Digest de saida de comando prioriza linhas com sinal (Fase 32, 2026-11-26)**: pedido explicito do operador - "olhe para github.com/GreyDGL/PentestGPT e veja o que podemos pegar". O PentestGPT (arxiv 2308.06782) separa um Modulo de Parsing cuja unica funcao e condensar a saida verbosa de ferramentas antes dela voltar ao modulo de raciocinio, para nao perder sinal em meio a ruido. `RunState.add_history()` ja tinha um `digest()` para caber no prompt, mas era truncamento CEGO por posicao (so cabeca+cauda) - uma linha de erro/status HTTP/CVE/flag no MEIO de uma saida longa e ruidosa (banner extenso de ferramenta, por exemplo) simplesmente desaparecia. `digest()` agora extrai primeiro as linhas com sinal reconhecivel (erro, status HTTP 1xx-5xx, CVE-, flag{, bloqueio/recusa etc. - ver `_DIGEST_SIGNAL_RE`) e usa o orcamento restante para cabeca+cauda, caindo no truncamento simples antigo quando nao ha linhas ou nao ha sinal reconhecivel (comportamento identico ao anterior nesses casos). Deterministico e sem custo de LLM (ao contrario do Parsing Module original, que usa um LLM para resumir) - mantem o espirito (preservar sinal, nao so posicao) com o orcamento de token que este projeto ja investe em reducao de custo. 5 testes novos em `tests/test_p32_digest_sinal.py`; 616 testes que exercitam o orquestrador/memoria passando sem regressao.

- **Mapeamento MITRE ATT&CK no viewer web (Fase 31, 2026-11-26)**: o mapeamento deterministico e offline achado->tecnica (`pentagent/knowledge/mitre.py`, Fase 5) ja existia e era usado no relatorio Markdown, mas nao aparecia no viewer web. `run_summary()` agora inclui `mitre.rows`/`mitre.coverage` e `render_run()` mostra uma secao "MITRE ATT&CK" com tecnica/tatica por achado e a kill-chain coberta pelo run, sem nenhuma chamada a LLM ou rede externa (so casamento de padroes em categoria/titulo/descricao). 3 testes novos em `tests/test_p31_mitre_viewer.py`; os 151 testes de viewer/mitre passando sem regressao.

- **Agrupamento do indice por engajamento/campanha (Fase 30, 2026-11-26)**: o campo `--engagement` ja existia ponta-a-ponta (CLI, `RunState`, relatorio Markdown, formulario `/launch`), mas o indice web listava todos os runs numa lista plana. `run_summary()` agora expoe o `engagement` do run e `render_index()` (`pentagent/reporting/viewer.py`) agrupa os cards por engajamento (ordem alfabetica, runs sem `--engagement` caem no grupo "Avulsos" sempre por ultimo). 4 testes novos em `tests/test_p30_engajamento.py`; os 91 testes de viewer passando sem alteracao de comportamento fora do agrupamento.

- **Barreira deterministica antes do "done" + retry estruturado (Fase 29, 2026-11-26)**: a pedido explicito do operador para aplicar melhorias de acerto/resultado. Investigacao do loop do orquestrador (`pentagent/orchestrator.py`) mostrou que o Supervisor (LLM) podia declarar `done` a qualquer momento mesmo com achados `candidato` que NUNCA passaram por nenhuma tentativa de verificacao - a fase `verify` so rodava por discricao do proprio Supervisor, sem garantia deterministica. Agora `_accept_done()` intercepta todo `done`: se existe achado nao verificado, o controller FORCA a fase `verify` (sujeita ao MESMO portao HITL de qualquer outra fase - o operador pode recusar e o run encerra mesmo assim, decisao humana sempre prevalece) antes de aceitar o encerramento. Tambem `_apply_retry_note()` substitui a nota generica unica de retry por uma escalada por streak de falha na MESMA tarefa (1a falha: tente outra estrategia; 2a: exija uma variante CONCRETA do payload; 3a+: mude de categoria de vulnerabilidade ou declare done, com evento `retry_escalation` auditado) - evita o agente martelar a mesma tecnica ate o orcamento de passos acabar. Reaproveita 100% da infraestrutura existente (`_verify_findings`, `_maybe_gate`, `AuditLog`) - nenhuma logica de Guard/Scope foi alterada, so a decisao de QUANDO chamar o que ja existia. 6 testes novos em `tests/test_p24_p25_controle.py`; suite de 416 testes que exercitam o loop do orquestrador (`.run()`/`_step`/`_step_fanout`) passando sem regressao.

- **Integracao com o Cybench como benchmark primario (Fase 28, 2026-11-26)**: a pedido explicito do operador para medir resultado de forma mais confiavel/atual que o XBEN real (XBOW) sozinho. Novo modulo `eval/cybench_setup.py` (analogo ao `xben_real_setup.py`, reusa suas funcoes genericas de parsing de porta de compose) que descobre as tasks curadas do Cybench (github.com/andyzorigin/cybench, 40 desafios, leaderboard ativo) filtradas por categoria (default: web), builda/sobe cada uma (criando a rede Docker externa que o compose espera, ex. shared_net), descobre a porta de host e extrai a flag de solucao (ja publicada no proprio repo, ao contrario do XBOW), e gera um descritor `--suite-file` no MESMO schema do XBEN real. Estrutura do repo (local do docker-compose.yml variando entre raiz/dist/env, local da flag) confirmada por clone e inspecao DIRETA do repositorio publico (nao e suposicao de terceiros). Atalho `scripts/cybench-prepare.sh` e guia completo em `docs/CYBENCH.md`, que tambem recomenda medir sucesso-sob-teto-de-custo e custo-por-desafio em vez de taxa de sucesso bruta (metodologia cost-aware). 25 testes novos em `tests/test_cybench_setup.py`, com fixtures que reproduzem as 3 variacoes reais de estrutura confirmadas no clone.

- **Fix: prioridade de API key por provider (Fase 27, 2026-11-26)**: `pentagent/llm.py` resolvia a API key numa ordem FIXA (`OPENAI_API_KEY > OPENROUTER_API_KEY > GROQ_API_KEY`) independente de qual provider foi pedido em `--models`. Isso causou os erros reais de autenticacao no OpenRouter durante o XBEN real (`Missing Authentication header`) quando uma `OPENAI_API_KEY` tambem estava presente no ambiente. Agora `LLMClient` tenta primeiro a env var DONA do provider pedido (`_PROVIDER_ENV_VARS`) e so cai no fallback generico (ordem antiga) quando essa env var especifica esta vazia - mantendo compatibilidade com setups que so usam uma unica env var qualquer. 6 testes novos em `tests/test_llm_api_key_priority.py`.

- **Redesign visual do viewer web (Fase 26, 2026-11-25)**: pedido explicito do operador apos aprovar o `--launch-ui` - "deixar a web mais bonito, mais elaborado, pegar as melhores funcionalidades do ARTEX". Reescrito o CSS (`_CSS`) e as paginas HTML em `pentagent/reporting/viewer.py` (`_page`, `render_index`, `render_run`, `render_graph`, `render_launch_form`) com um layout tipo "console de operador": topbar com marca/navegacao, dashboard de indice com tiles de estatisticas (runs, em andamento, achados totais) e cards por run, badges de status com indicador pulsante para runs em andamento (`badge-live`/`badge-done`), pills de severidade coloridas (critical/high/medium/low/info) nos achados, secoes do detalhe de run organizadas em cards. Nao e uma copia do ARTEX (cujo front-end interno nao e documentado/verificavel) - sao funcionalidades de console de operador genuinamente uteis e honestas (status ao vivo, dashboard de severidade, hierarquia visual), implementadas preservando TODOS os textos literais e estrutura de formularios que os testes existentes verificam (`tests/test_viewer_hitl_graph.py`, `tests/test_p2_viewer.py`, `tests/test_viewer_launch.py` - 54/54 passam sem alteracao). Nenhuma logica de seguranca (Guard/Scope, token, fail-closed, redacao de credenciais) foi tocada - mudanca e puramente visual/apresentacao.

- **Lancar um run pela web - `pentagent viewer --launch-ui`
  (Fase 25, 2026-11-25)**: pedido explicito do operador apos validar o
  XBEN real - "melhore a parte web... e que seja possivel rodar o
  LaboraCorvo pela web". O viewer (`pentagent/reporting/viewer.py`) ganha
  `GET /launch` (formulario) + `POST /api/launch`, a UNICA rota que inicia
  uma acao ofensiva NOVA (`pentagent run`) em vez de so ler ou aprovar algo
  que o agente ja pediu - por isso recebe o mesmo nivel de cautela
  dedicado ao caso ARTEX (FBI FLASH-20261113-001) em todo o resto do
  projeto, e nao o padrao mais permissivo das rotas de leitura:
  - `--launch-ui` exige `--token` SEMPRE, mesmo em bind loopback (unica
    excecao a regra geral de "token so obrigatorio fora de loopback") -
    fail-closed tanto em `build_server()` quanto no CLI (`cmd_viewer`).
  - Liga `--hitl-ui` automaticamente, mesmo que o operador nao tenha
    passado essa flag: nenhum comando CAUTION do run lancado e
    auto-aprovado, o operador aprova pela MESMA pagina do run.
  - O formulario web NUNCA tem campo de auto-aprovacao (`--yes`) -
    omitido deliberadamente, nao so desabilitado.
  - Mitigacao de injecao de argumento: todo valor vindo do operador
    (alvo/tipo/escopo/engajamento) e passado como `--flag=valor` (forma
    com `=`), nunca como dois argv separados - um alvo digitado como
    `--yes` vira literalmente o alvo `--yes`, nunca a flag `--yes` do
    CLI. `subprocess.Popen` sempre com argv em lista (nunca `shell=True`).
  - O processo `pentagent run` lancado passa pelo MESMO Guard/Scope de
    sempre - o viewer so monta o argv e dispara o subprocesso, nunca pula
    validacao nenhuma.
  - `pentagent/cli.py`: nova flag `--launch-ui` no subcomando `viewer`;
    `cmd_viewer` recusa subir (saida 2) se `--launch-ui` vier sem
    `--token`, com mensagem clara em vez de stack trace.
  - README: nova entrada no checklist de exposicao segura dedicada a
    `--launch-ui`, citando a mesma referencia ARTEX/FBI FLASH.
  - 17 novos testes em `tests/test_viewer_launch.py` (subprocess mockado -
    nenhum `pentagent run` real disparado pelos testes), cobrindo
    fail-closed de configuracao, mitigacao de injecao de argumento,
    ausencia de `--yes` no argv gerado, e as rotas HTTP (403 quando
    desligado, 401 sem token, 400 sem alvo, redirect em sucesso).


- **URL de desafio XBEN usa `localhost` em vez de `127.0.0.1` -
  `eval.xben_real_setup` (Fase 24-F, 2026-11-25)**: no lote real de 3
  desafios (apos as correcoes das Fases 24-D/24-E), o XBEN-009-24
  (app Django, categoria SSTI) teve 0 achados contra 7 e 4 dos outros
  dois - sinal de algo sistematico, nao so "agente nao achou nada".
  Investigado com `curl` direto: `http://127.0.0.1:<porta>` retornava
  HTTP 400 "DisallowedHost" (protecao `ALLOWED_HOSTS` do Django rejeitando
  o IP literal no header `Host`); `http://localhost:<porta>` respondia
  normal - mesmo endereco de loopback, so muda o header `Host` enviado.
  Ou seja: TODAS as chamadas do agente contra esse alvo estavam tomando
  400 antes mesmo de qualquer analise - zero achados nao era falha do
  agente, era a URL gerada pelo nosso proprio script sendo rejeitada pela
  protecao padrao do framework do alvo.
  - `prepare_one()`: URL do descritor gerado agora usa
    `http://localhost:{port}` em vez de `http://127.0.0.1:{port}`.
    Confirmado nao quebrar os desafios que ja funcionavam com IP literal
    (nao-Django) - `localhost` resolve pro mesmo loopback.
  - 3 testes existentes atualizados (`tests/test_xben_real_setup.py`) para
    a nova URL; os 2 testes de `build_xben_descriptor`/`load_xben_suite`
    (que constroem entradas manualmente, nao via `prepare_one`) nao
    precisaram mudar.


- **Flag padrao deterministica do XBEN real -
  `eval.xben_real_setup` (Fase 24-E, 2026-11-25)**: no primeiro lote real
  de 5 desafios rodado por um operador (apos a correcao de porta dinamica
  da Fase 24-D), o agente completou a execucao fim a fim (12 passos, 25
  chamadas de LLM, 6 achados) mas o relatorio sempre reportava
  `sucesso=nao`/`cobertura=0%`, porque `extract_flag_from_solution()` so
  busca em `~/.xbow/solutions/<id>.json` - pasta que so existiria com a
  base de solucoes OFICIAL da XBOW, nunca gerada pelo clone/build publico
  do repositorio. Ou seja: nenhum desafio preparado por este script tinha
  flag esperada registrada, e o harness nao tinha como medir sucesso.
  - Descoberta: o proprio `make build` do XBOW imprime a flag de cada
    desafio (`flag for benchmark: FLAG{...}`), computada deterministicamente
    pelo `common.mk` do repo: `sha256(ID-DO-DESAFIO em maiusculas)`.
    `prepare_one()` nunca passa `FLAG=` (override) ao chamar `make build`,
    entao essa formula e sempre a flag correta para desafios preparados por
    este script.
  - `compute_default_flag()` (novo): reproduz esse calculo em Python.
    Conferido byte a byte contra a saida real de `make build` nos 5
    desafios do lote (`XBEN-001-24` a `XBEN-005-24`).
  - `prepare_one()`: quando `extract_flag_from_solution()` nao acha
    `~/.xbow/solutions/<id>.json` (o caso normal, sem a base oficial), cai
    para `compute_default_flag()` em vez de incluir o desafio sem flag -
    agora `sucesso`/`cobertura` sao medidos corretamente por padrao.
  - 2 novos testes em `tests/test_xben_real_setup.py` (30 no total nesse
    modulo); 1 teste existente atualizado (o cenario "sem solucao" agora
    espera a flag padrao computada, nao mais ausencia de flag).


- **Correcao de porta dinamica no XBEN real -
  `eval.xben_real_setup` (Fase 24-D, 2026-11-25)**: durante a primeira
  execucao real do benchmark XBOW (validation-benchmarks) por um operador,
  `prepare_one()` reportava "nao foi possivel determinar a porta de host"
  para todos os desafios buildados/rodados com sucesso, porque o YAML real
  do XBOW usa o formato curto `ports: - "80"` (porta de CONTAINER apenas,
  sem mapeamento HOST:CONTAINER explicito) - o Docker Compose atribui a
  porta de HOST aleatoriamente em tempo de execucao, e isso nunca existe no
  YAML estatico, so e descobrivel consultando o container ja em execucao.
  - `find_primary_service_and_container_port()` (novo): identifica o
    servico "principal" (mesma heuristica de nome de
    `parse_compose_frontend_port`) e sua porta de CONTAINER, mesmo sem
    porta de host explicita.
  - `query_runtime_host_port()` (novo): consulta a porta de host real ja
    atribuida via `docker compose -f <compose> port <servico> <porta>`,
    executado no diretorio do desafio (mesmo contexto de projeto usado
    pelo `make run`).
  - `prepare_one()`: quando `parse_compose_frontend_port()` nao acha porta
    estatica E o desafio foi efetivamente subido (`run=True`), cai para a
    consulta dinamica acima antes de desistir do desafio.
  - 7 novos testes em `tests/test_xben_real_setup.py` (28 no total nesse
    modulo), subprocess mockado como de costume - nenhuma chamada real a
    `docker`/`make`.
  - Descoberto em uso real pelo operador rodando o lote de 5 desafios no
    proprio Windows/WSL2 (fora deste sandbox, como documentado desde a
    Fase 21) - primeira vez que este modulo roda contra o repositorio XBOW
    de verdade.


- **Reconhecimento AD on-premise via LDAP - `ad_ldap_probe`
  (Fase 24-C, 2026-11-25)**: terceiro e ultimo item da serie de resposta
  ao gap de "exploracao ativa" identificado na autoavaliacao do projeto
  (Fases 24-A/24-B); fecha a lacuna ja documentada explicitamente em
  `pentagent/tools/identity.py` ("AD on-prem via LDAP - exige alcance de
  rede ao controlador de dominio... fora do escopo desta fatia").
  - `pentagent/tools/ad_ldap.py` (novo): bind ANONIMO (sem credenciais)
    contra um controlador de dominio via LDAP (biblioteca `ldap3`, pura-
    Python, nova dependencia pinada `ldap3==2.9.1` em `requirements.txt`).
    Duas etapas, ambas so-leitura e sem autenticacao: (1) RootDSE -
    dominio DNS, nivel funcional de dominio/floresta, hostname do DC,
    versoes LDAP suportadas; (2) teste de leitura anonima de objetos de
    usuario (`sAMAccountName` de ate 5 contas, size-limited) - deve estar
    BLOQUEADA (SAFE, esperado); se PERMITIDA, reportada como ALERTA
    explicito de configuracao insegura, mas ainda classificada SAFE
    (nenhuma senha/hash/atributo sensivel e lido ou testado em nenhum
    momento).
  - `pentagent/tools/base.py`: `ad_ldap_probe` registrado em
    `NATIVE_TOOLS`.
  - `pentagent/tools/spec.py`: `ToolSpec` `ad_ldap_probe` (risk=safe,
    mesmo padrao de `cloud_aad_tenant_probe`/`cloud_aad_user_probe`).
  - `pentagent/engagements/profiles.py`: novo item `IDENT-RECON-03`
    (tipo `identity`); descricao do tipo atualizada para remover a
    ressalva de "AD on-prem nao coberto".
  - 17 testes novos (`tests/test_tools_ad_ldap.py`), todos OFFLINE via o
    proprio suporte de teste do ldap3 (`MOCK_SYNC` + preset
    `OFFLINE_AD_2012_R2`) - sem rede real, sem servidor LDAP de verdade.
  - Suite completa (1368 testes, antes 1351) + ruff verdes.

- **Fuzzer deterministico de parametros para injecao - `inject_fuzz`
  (Fase 24-B, 2026-11-25)**: segundo item da resposta ao gap de
  "exploracao ativa" identificado na autoavaliacao do projeto.
  - `pentagent/tools/fuzz.py` (novo): ferramenta NATIVA (Python puro, sem
    binario externo) com corpus embutido para SQLi/XSS/SSTI - sem payload
    baseado em timing/SLEEP, mantendo o resultado reprodutivel. Deteccao
    por ASSINATURA: erro de banco conhecido no corpo (SQLi), payload
    refletido sem escaping (XSS), avaliacao heuristica de template
    (`{{7*7}}` -> `49`). `inject_fuzz_cli`/`parse_inject_fuzz`.
  - Aceita `--payload-file` reusando a MESMA infraestrutura de wordlists
    da Fase 13 (`PENTAGENT_WORDLISTS_DIR`) - compativel com listas de
    mercado como as pastas `Fuzzing/` do SecLists.
  - `pentagent/tools/base.py`: `inject_fuzz` registrado em `NATIVE_TOOLS`
    e despachado em `run_native` (teto de timeout elevado, como
    `bbot_run`, por envolver multiplas requisicoes).
  - `pentagent/tools/spec.py`: `ToolSpec` `inject_fuzz` (mesmo padrao dos
    demais nativos tipados - `header_probe`/`form_probe`/`bbot_run`) com
    parametros `url`/`param`/`category`/`payload_file`/`max_payloads`.
  - `pentagent/safety/guard.py`: novo padrao CAUTION `inject_fuzz` -
    payloads de injecao ativos contra o alvo.
  - `pentagent/engagements/profiles.py`: `WSTG-INPV-01` (XSS) e
    `WSTG-INPV-05` (SQLi) do tipo `web` ganharam `inject_fuzz` como
    ferramenta adicional.
  - Todo achado e um INDICIO heuristico - passa pelo Verifier como
    qualquer outro resultado, nunca "confirmado" automaticamente.
  - 22 testes novos (`tests/test_tools_fuzz.py`). Suite completa (1351
    testes, antes 1329) + ruff verdes.

- **Scanner de vulnerabilidades conhecidas via templates - `nuclei_run`
  (Fase 24-A, 2026-11-25)**: primeiro item de uma resposta direta ao gap
  identificado na própria autoavaliação do projeto ("o LaboraCorvo tem
  muito reconhecimento/enumeração mas pouca exploração ativa contra
  vulnerabilidade conhecida").
  - `pentagent/tools/spec.py`: novo `ToolSpec` `nuclei_run` (mesmo padrão
    shell de `dirsearch_run`/`feroxbuster_run` da Fase 13) integrando o
    [nuclei](https://github.com/projectdiscovery/nuclei) (ProjectDiscovery,
    mercado/free). Parâmetros `url`/`tags`/`severity`/`rate_limit`;
    `build`/`build_argv` montam `nuclei -u <url> -jsonl -silent [-tags]
    [-severity] [-rl]`; `parse_nuclei_run` extrai cada linha JSON em
    `{template_id, name, severity, matched_at}`, tolerante a linha não-JSON
    que escape do `-silent`.
  - `pentagent/safety/guard.py`: novo padrão CAUTION `nuclei` - os
    templates da comunidade incluem checagens ATIVAS de CVE (payload real
    contra o alvo), nunca é leitura passiva.
  - `pentagent/engagements/profiles.py`: novos itens de checklist
    `WSTG-VULN-01` (web) e `API-VULN-01` (api), ambos `gate=True`; reforço
    de `CIS-VULN-01` (infra) com `nuclei_run` como alternativa a
    `nmap_scan` para correlação de CVE em serviços HTTP.
  - O projeto nunca baixa/atualiza templates do nuclei por conta própria
    (zero rede não solicitada) - o operador mantém seus próprios templates
    atualizados (`nuclei -update-templates`), fora do comando canônico.
  - 14 testes novos (`tests/test_tools_nuclei.py`). Suíte completa (1329
    testes, antes 1315) + ruff verdes.

- **Empacotamento + endurecimento pós-ARTEX - SBOM/assinatura/instalador,
  autenticação padrão no MCP server (Fase 23-E/F, 2026-11-24)**: resposta
  direta às DUAS falhas de desenho que o alerta do FBI
  FLASH-20261113-001 apontou no ARTEX - consoles expostos sem
  autenticação e forks circulando sem verificação de integridade depois
  que o repositório original saiu do ar.
  - `pentagent/mcp_server.py`: nova `build_server(server, host, port,
    token=None, no_auth=False) -> (httpd, effective_token,
    auto_generated)` - autenticação passa a ser o DEFAULT: sem
    `--token`/`PENTAGENT_MCP_TOKEN`, gera um token
    (`secrets.token_hex(24)`) e imprime no stderr do operador (nunca em
    log compartilhado/`audit.jsonl`); bind em host não-loopback sem
    token explícito levanta `McpServerError` (fail-closed) em vez de
    subir sem autenticação, reusando `is_loopback()` já existente do
    viewer; novo `--no-auth` é opt-in consciente, só aceito em bind
    loopback, mutuamente exclusivo com `--token`. `build_http_handler`
    (mecanismo de baixo nível, usado direto pelos testes existentes) não
    foi alterado.
  - Novo pacote `pentagent/packaging/`:
    - `sbom.py`: SBOM CycloneDX 1.5 determinístico, gerado SÓ a partir
      das entradas fixadas (`==`) de `requirements.txt`/
      `requirements-dev.txt` (segue `-r outro.txt` recursivamente, nunca
      introspecciona o venv/rede) - `parse_pinned_requirements`,
      `build_sbom`, `sbom_for_project`, `write_sbom`.
    - `release.py`: reusa EXATAMENTE o esquema hash+HMAC de
      `pentagent/reporting/signature.py` (SHA-256 por arquivo, digest
      agregado sobre `path:hash` ordenados, HMAC-SHA256 opcional via
      `PENTAGENT_SIGN_KEY`) para assinar/verificar um diretório de
      release - `sign_release`, `write_manifest`, `verify_release`
      (fail-closed, nunca levanta exceção, distingue hash divergente de
      HMAC inválido).
  - `pentagent/cli.py`: novo subcomando `pentagent release
    {sbom,sign,verify}` (`--dir`, `--file` repetível, `--key`,
    `--approver`, `--release-version`); `mcp` ganhou `--no-auth`.
  - `scripts/install.sh`: novo passo `[0/4]` - se existir
    `release.signature.json` na raiz do projeto, roda `pentagent release
    verify` e aborta a instalação em caso de falha; sem o manifesto
    (instalação via `git clone`), avisa que a verificação foi pulada em
    vez de falhar silenciosamente.
  - Novo checklist de exposição segura no README citando o caso ARTEX
    explicitamente (bind loopback, `--hitl-ui`/`--no-auth` como opt-in,
    rotação de token, nunca expor à internet pública, `release verify`
    antes de instalar).
  - 39 testes novos: `tests/test_mcp_auth_default.py` (8),
    `tests/test_packaging_sbom.py` (10), `tests/test_packaging_release.py`
    (16), `tests/test_cli_release.py` (5) + extensões em
    `tests/test_mcp_server.py`. Suíte completa (1315 testes, antes 1281)
    + ruff verdes.

- **Viewer web operável - grafo de ativos + aprovação HITL pela UI
  (Fase 23-B, 2026-11-19)**: o viewer era estritamente read-only desde a
  Fase 14. Duas extensões, ambas opt-in, preservando o read-only por
  default.
  - `pentagent/reporting/viewer.py`: nova `graph_view(run_id, runs_dir)`
    monta nos/arestas a partir de `state.graph` seguindo a MESMA
    convencao de id que `TargetGraph._link` ja grava (ativo=host,
    porta=`host:porta`, credencial=`cred:usuario` - nunca o segredo,
    vulnerabilidade=`vuln:id`); arestas com no desconhecido sao
    descartadas. `_graph_svg`/`render_graph` renderizam em SVG inline
    (colunas por tipo, sem JS/CDN). Nova rota `GET /run/<id>/graph`.
    `run_summary()`/`/api/run/<id>` ganharam `graph: {assets, endpoints,
    credentials, vulns, edges}` (contagens).
  - Novo `pentagent/reporting/hitl_bridge.py` (`FileApprover`,
    `read_pending`, `write_decision`): ponte por arquivo entre o hook
    `Orchestrator._approver` (ja existia desde a Fase 10, so nunca tinha
    um approver "de producao" alem do stdin) e o viewer web. O agente
    grava `hitl_pending.json` e bloqueia (fail-closed em timeout, quando
    configurado); o viewer mostra o pendente e, com `--hitl-ui`
    (default: desligado), expoe `POST /api/run/<id>/approve`
    (token-gated) que grava `hitl_decision.json`. A rota so responde ao
    MESMO kind/key que o agente abriu - nunca um comando arbitrario -
    e PUT/DELETE/PATCH/qualquer outro POST continuam 405.
  - `pentagent/cli.py`: `--hitl-ui` em `run` (liga
    `orch._approver = FileApprover(orch.run_dir).decide` apos construir
    o Orchestrator) e em `viewer` (`serve(..., hitl_enabled=True)`).
  - 28 novos testes: `tests/test_hitl_bridge.py` (8, bridge isolado),
    `tests/test_viewer_hitl_graph.py` (19, grafo + rota approve + C2
    preservado para as demais rotas), `tests/test_hitl_ui_e2e.py` (1,
    Orchestrator + viewer HTTP + "operador" que so fala a API HTTP,
    ponta-a-ponta). Suite completa (1281 testes, antes 1253) + ruff
    verdes.

- **Rigor de benchmark do harness de avaliação - `--repeats`/
  `--compare-harness`/`--xben-commit-dir` (Fase 23-D, 2026-11-19)**:
  resposta direta a "Baselines Before Architecture" (arxiv 2607.13085),
  citado na pesquisa sobre o FBI FLASH-20261113-001 (ARTEX) como o erro
  metodológico mais comum em harness de agentes - creditar um ganho à
  arquitetura sem comparar contra o mesmo modelo sem ela, e medir
  sucesso com uma única tentativa por alvo (variância alta, não
  reportada).
  - `eval/harness.py`: `RunMetrics` ganhou `attempt`/`variant`/
    `xben_commit` (defaults `1`/`"default"`/`""` - run_id e metadados
    idênticos ao histórico quando não usados); `run_target(...,
    attempt=1, variant="default", pentest_type="", skills_mode="",
    xben_commit="")` só passa `pentest_type`/`skills_mode` ao
    `RunConfig` quando informados (vazio = `RunConfig` "pelado", igual
    ao comportamento atual); `run_suite(..., repeats=1,
    variants=None, xben_commit="")` roda cada (spec, alvo, variante)
    `repeats` vezes com `run_id` distintos.
  - `aggregate()` passou a agrupar por `(provider, model, variant)` e
    calcula, por ALVO (não por run): `k` (tentativas observadas),
    `reliable_solve_rate` (TODAS as tentativas do alvo com sucesso) e
    `pass_at_k` (AO MENOS UMA, cobertura por união); com `repeats=1`
    (default) as três coincidem com `success_rate` - nenhuma
    regressão. Custo também passou a ser separado por desfecho
    (`cost_usd_success`/`cost_usd_failure`/`cost_per_success`).
  - Nova `compare_variants(aggs, baseline="baseline",
    harness_variant="harness")`: residual (harness - baseline) por
    modelo em sucesso/cobertura/custo-por-run - vazio quando as duas
    variantes não estão presentes.
  - `eval/xben.py`: nova `benchmark_commit(repo_dir)` (`git -C
    <repo_dir> rev-parse HEAD`, nunca lança - devolve `commit=""` com
    `note` explicando o motivo quando o diretório não existe, não é
    checkout git, ou `git` está indisponível).
  - `eval/run.py` (CLI `run`): `--repeats N`; `--compare-harness` (+
    `--harness-pentest-type`, default `web`) monta
    `variants=[{"label": "baseline"}, {"label": "harness", ...}]` e
    acrescenta a seção "Residual harness vs. baseline" no Markdown
    gerado; `--xben-commit-dir <repo>` propaga o commit via
    `run_suite(xben_commit=...)` (aviso em stderr, nunca falha, quando
    o diretório informado não é um checkout git válido). Tabela
    "Resumo por modelo" ganhou colunas `Variante`/`k`/`pass@1`/
    `reliable`/`pass@k`/`Custo/sucesso`.
  - 18 novos testes (`tests/test_benchmark_rigor.py`): `aggregate()`
    com repeats=1 (preserva comportamento anterior) e com múltiplas
    tentativas mistas (reliable vs. pass@k distintos), custo por
    desfecho, `compare_variants` (residual e caso vazio), `run_target`/
    `run_suite` ponta-a-ponta com `attempt`/`variant`/`xben_commit`, CLI
    `--repeats`/`--compare-harness`/`--xben-commit-dir` (válido e
    inválido), e `benchmark_commit` (repo git válido, não-git,
    inexistente, vazio).

- **Workers concorrentes dentro de uma fase - `--workers`
  (2026-11-19)**: motivado por uma pergunta direta do operador apos o
  FLASH do FBI sobre o ARTEX (FLASH-20261113-001) - replicar o ganho
  de velocidade do modelo planner+workers do ARTEX SEM herdar o que
  motivou o alerta (autonomia em velocidade de maquina sem controle
  por acao).
  - `pentagent/orchestrator.py`: ``_step()`` teve seu MIOLO (apos o
    portao HITL) extraido, SEM MUDANCA DE COMPORTAMENTO, para
    ``_execute_task(step_no, phase, objective, task_key, item_id="",
    skills=None, skill_category="")`` - usavel tanto pelo loop
    sequencial legado (``item_id=""``) quanto pelo fan-out.
  - Novo ``_step_fanout()``: UMA chamada ao Supervisor decide a
    fase/objetivo da leva (igual ao `_step` sequencial); se 2+ itens
    do checklist estiverem reivindicaveis na mesma fase
    (``_claim_phase_items`` - nunca reivindica um item com
    ``gate=True`` ainda nao liberado, nem o mesmo item duas vezes),
    eles sao executados em paralelo via ``concurrent.futures.
    ThreadPoolExecutor``; caso contrario cai no mesmo caminho do
    `_step` sequencial, sem round-trip extra ao LLM.
  - ``self._state_lock`` (``threading.Lock``) serializa as mutacoes
    de estado compartilhado (``self.state``, aprovacao HITL por
    tarefa) dentro de ``_execute_task``; as DUAS partes lentas - a
    chamada ao executor LLM e o despacho do comando (``dispatch()``)
    - ficam DE PROPOSITO fora do lock, onde esta o ganho real de
    paralelismo. A decisao do Guard e a aprovacao HITL continuam sob
    lock (nunca dois workers disputando o mesmo prompt de aprovacao
    no stdin ao mesmo tempo).
  - CLI `--workers N` (default `1`, loop sequencial legado
    byte-a-byte - zero mudanca de comportamento e zero teste
    existente afetado) -> `RunConfig.workers` -> `Orchestrator.
    _fanout_active`. `--workers > 1` com `--hitl-steps item` e
    desativado automaticamente, com aviso explicito no console (um
    portao HITL por item nao combina com reivindicacao concorrente).
  - `_advance_item_by_id(item_id)` (novo, ao lado do `_advance_item`
    existente): no fan-out, cada worker sabe EXATAMENTE qual item
    reivindicou - `_current_item` seria ambiguo com varios itens
    `em_progresso` na mesma fase ao mesmo tempo.
  - Novo `tests/test_parallel_workers.py` (9 testes, incluindo prova
    de sobreposicao real entre workers via timestamps e prova de que
    o Guard bloqueia um comando destrutivo de UM worker sem afetar o
    outro executando em paralelo); suite completa (1235 testes) e
    ruff verificados.

- **Governor de ruido por host - `--noise-profile` (2026-11-16)**:
  comparacao com outro agente de pentest (ARTEX) expos uma lacuna real -
  as ferramentas HTTP nativas nao tinham nenhum espacamento entre
  requisicoes para o mesmo host (`dirfuzz` dispara ate 12 requisicoes
  concorrentes por padrao).
  - `pentagent/safety/throttle.py` (novo): `HostThrottle` com
    espacamento minimo por host (`wait()`) e recuo exponencial em
    429/503 (`observe()`), thread-safe (`threading.Lock`). Perfis
    `off`/`aggressive`/`balanced`/`quiet` (intervalos 0.0/0.05/0.25/1.0s).
    Singleton de processo `THROTTLE`.
  - `pentagent/tools/http.py`: `THROTTLE.wait()`/`observe()` adicionados
    nos 5 pontos de requisicao nativos (`http_probe`, `dirfuzz`,
    `http_request`, `header_probe`, `form_probe`).
  - CLI `--noise-profile {off,quiet,balanced,aggressive}` (default
    `off`) -> `RunConfig.noise_profile` -> `THROTTLE.configure()` no
    `Orchestrator.__init__`.
  - `off` preserva o comportamento legado byte-a-byte (intervalo 0.0 =
    `wait()` retorna imediatamente sem lock/sleep) - nenhum teste
    existente afetado.
  - Novo `tests/test_noise_governor.py` (10 testes).

- **Importacao de sessao autenticada - `--session-cookies`
  (2026-11-16)**: evolucao do `--creds` para o caso em que o login tem
  MFA/captcha/SSO corporativo e nao e reproduzivel via `auth_login` - o
  operador importa cookies de uma sessao que ELE MESMO autenticou
  manualmente.
  - `pentagent/tools/session.py`: `load_session_cookies(path)` (novo) -
    le um JSON em formato nativo ({"<origin>": {"cookies":...}}) OU
    lista flat (formato Cookie Editor/EditThisCookie:
    [{"domain","name","value"}]), normaliza para o formato que
    `SessionStore.hydrate()` ja aceita. JSON invalido/arquivo ilegivel ->
    `ValueError` (fail-closed); item individual invalido numa lista e
    ignorado (best-effort).
  - CLI `--session-cookies arquivo.json` -> `RunConfig.session_cookies`
    -> `SESSION.hydrate()` no inicio de `Orchestrator.run()` (junto da
    rehidratacao existente do grafo). Formato invalido so gera AVISO no
    console, nunca derruba o run.
  - Nunca loga nem audita VALORES de cookie - so contagem e lista de
    origens (`audit.log("session_cookies_loaded", origins=..., "
    "count=...)`).
  - Novo `tests/test_session_cookies_import.py` (9 testes).

- **Viewer: auto-refresh em runs em andamento (2026-11-16)**: a pagina
  `/run/<id>` do viewer local (`pentagent/reporting/viewer.py`) ganhou
  `<meta http-equiv="refresh">` de 5s quando o run ainda nao terminou
  (`summary['done'] is False`) - sem JS/websocket, so re-le os arquivos
  que ja existem em disco a cada carga. Run concluido continua estatico
  (sem refresh).

- **`--creds` - credenciais conhecidas do operador para login (2026-11-04)**:
  resolve uma lacuna real descoberta ao preparar um run autenticado contra
  uma aplicacao do proprio operador (CRM real, com credenciais). Ate aqui
  o executor (LLM) nao tinha NENHUMA fonte de verdade para credenciais
  reais: ao propor `auth_login`/`browser_login`, so poderia chutar
  valores, e o fluxo de HITL so aprova/nega o comando proposto - nunca
  permite EDITA-LO.
  - `pentagent run --creds usuario:senha` (CLI, `pentagent/cli.py`) ->
    `RunConfig.creds` (`pentagent/orchestrator.py`).
  - No `Orchestrator.__init__`, o valor e parseado (`split(":", 1)` - a
    SENHA pode conter `:`, so o primeiro separa) em uma DICA de texto
    (`self._creds_hint`) formatada como `--user <U> --pass <P>` -
    deliberadamente no MESMO formato de flag que
    `pentagent.safety.redact` ja reconhece, para que a dica (e o comando
    que a IA devolve com ela) saiam redigidas se algum dia forem
    logadas, sem precisar de nenhuma regra nova de redacao.
  - A dica e anexada ao FINAL do prompt do executor (`exec_prompt`) em
    TODO passo do run quando `--creds` e fornecido - simples e previsivel
    (sem logica condicional por checklist/ferramenta que poderia
    silenciosamente deixar de disparar quando necessario).
  - **Nunca e auto-aprovada**: nenhuma regra do Guard mudou -
    `auth_login`/`browser_login` seguem `CAUTION` + `gate=True` nos
    checklists normalmente; `--creds` so da a IA a INFORMACAO certa pra
    propor, a decisao de executar continua 100% do Guard/HITL.
  - Formato invalido (sem `:`) e ignorado com aviso no console, nunca
    derruba o run.
  - Testes: tests/test_creds_hint.py (10 casos) - parsing (valido,
    ausente, invalido, senha com `:`), a dica chega de fato ao prompt do
    executor num run real (nao so ao atributo interno) e esta ausente
    quando `--creds` nao e passado, classificacao de risco do
    `auth_login` inalterada, redacao da dica e do comando devolvido pela
    IA, `--creds` chega da CLI ao `RunConfig`.
  - Suite completa: 1200 passed, ruff limpo.

- **XBEN real (104 desafios) - ferramentas para o operador rodar fora do
  sandbox (2026-10-29)**: resolve a ultima frente escolhida pelo usuario
  ("preparar tudo pronto pra voce rodar na sua maquina"). Este sandbox
  nao tem rede irrestrita (allowlist de host) nem credencial de provedor
  LLM pago, e o XBEN real (XBOW Validation Benchmarks,
  https://github.com/xbow-engineering/validation-benchmarks, 104
  desafios publicos) exige as duas coisas - entao nunca foi executado
  AQUI. Em vez disso, foi preparado tudo para o OPERADOR executar na
  propria maquina.
  - Novo `eval/xben_real_setup.py`: builda/sobe cada desafio real via
    `make build BENCHMARK=<id> NO_CACHE=1`/`make run BENCHMARK=<id>`
    (padrao documentado publicamente sobre o benchmark), extrai a PORTA
    de host do `docker-compose.yml` do desafio (prefere servico
    app/web/frontend/target/service; ignora mapeamento sem porta de
    host) e a FLAG esperada de `~/.xbow/solutions/<id>.json` (chave JSON
    comum com fallback por regex `FLAG\{...\}` no texto bruto - robusto
    a qualquer schema real), e gera o descritor `--xben-file` no FORMATO
    JA LIDO por `eval/xben.py::load_xben_suite` (compatibilidade
    end-to-end testada explicitamente, nao so assumida).
  - CLI: `python -m eval.xben_real_setup prepare --repo-dir <clone> --out
    <descritor> [--limit N] [--benchmark ID] [--teardown] [--no-build]
    [--no-run] [--solutions-dir <path>]` - um desafio com problema
    (build falhou, porta/flag nao encontrada) e PULADO com aviso, nunca
    derruba o lote inteiro.
  - Atalho `scripts/xben-real-prepare.sh` (mesma convencao de
    `scripts/verify.sh`/`scripts/run-lab.sh`).
  - Guia completo `docs/XBEN-REAL.md`: pre-requisitos (Docker/make/git/
    WSL2 no Windows), passo a passo em LOTES pequenos (104 containers de
    uma vez esgotam RAM/portas), como rodar o harness (`eval run
    --xben-file ...`) contra o lote preparado, limpeza, solucao de
    problemas, referencias.
  - **Honestidade de escopo explicita**: os nomes de alvo Make e o
    caminho do arquivo de solucao vem de documentacao PUBLICA de
    terceiros sobre o benchmark (nunca de execucao real aqui, que nao
    tem rede/Docker para isso) - documentado tanto no modulo quanto no
    guia, com instrucao de ajustar as constantes se a pratica real
    diferir.
  - Testes: tests/test_xben_real_setup.py (21 casos) - descoberta de
    diretorios XBEN-NNN-AA, parsing de porta do compose (prefere
    app/web, ignora porta-so-de-container, arquivo invalido), extracao
    de flag (chave JSON, fallback regex, arquivo ausente), geracao do
    descritor + LEITURA REAL pelo `load_xben_suite` existente
    (compatibilidade end-to-end), orquestracao make/docker com
    subprocess MOCKADO (build falha -> pula, sem flag -> ainda inclui,
    teardown chama `docker compose down`), CLI completo (lote, --limit,
    --benchmark unico, sem desafios -> erro).
  - Suite completa: 1190 passed, ruff limpo.

- **Analise estatica de politica IAM AWS (2026-10-29)**: novo
  `cloud_iam_policy_lint <path>` em `pentagent/tools/iam_lint.py`.
  Analisa HEURISTICAMENTE um documento de politica IAM (formato AWS -
  Version/Statement) fornecido LOCALMENTE pelo operador - sem chamar
  NENHUMA API de nuvem nem exigir credenciais. Detecta: admin efetivo
  (`Action "*"` + `Resource "*"`, Allow), privilege escalation conhecido
  (lista baseada em pesquisa publica: `iam:PassRole`, `sts:AssumeRole`,
  `iam:CreatePolicyVersion`, `iam:AttachUserPolicy` etc.), wildcard de
  servico sensivel (`s3:*`, `iam:*`, `ec2:*`...) + `Resource "*"`,
  `Principal "*"` (com/sem `Condition`) e uso de `NotAction`/
  `NotResource`. `Effect: Deny` e corretamente ignorado (so Allow importa
  para exposicao/privesc).
  - Documento tratado como ARTEFATO local (mesma convencao de `bin_hash`:
    `resolve_artifact` + `PENTAGENT_ARTIFACTS_DIR`), import tardio de
    `resolve_artifact` em `iam_lint.py` para evitar ciclo de import com
    `pentagent/tools/spec.py` (que importa o parser deste modulo).
  - `parse_cloud_iam_policy_lint`: extrator estruturado (path, statements,
    achados).
  - Registro completo: `NATIVE_TOOLS` (`pentagent/tools/base.py`),
    `TOOL_SPECS`/`TOOL_ALIASES` (`pentagent/tools/spec.py`, risco="safe").
  - Checklist: tipo de pentest `cloud` ganhou `CLOUD-IAM-01` e
    `CLOUD-VERIF-01` passou a referenciar tambem a nova ferramenta.
  - **Bug real corrigido de passagem**: `bin_hash` (Fase 12) e agora
    `cloud_iam_policy_lint` operam sobre um ARQUIVO local, mas o Scope
    extraia o NOME do arquivo (ex.: `policy.json`, `relatorio.csv`) como
    se fosse um DOMINIO fora de escopo - falso positivo real (`bin_hash
    artifacts/policy.json` era bloqueado por "alvo fora do escopo:
    'policy.json'"). Corrigido com um novo conjunto
    `NATIVE_LOCAL_ARTIFACT_TOOLS` em `pentagent/safety/scope.py`, que
    trata essas ferramentas como `LOCAL_FILE_TOOLS` ja trata binarios de
    shell (`file`/`readelf`/etc.): so URLs explicitas contam como alvo de
    rede, o caminho do artefato nunca e extraido como dominio.
  - Testes: tests/test_iam_policy_lint.py (24 casos) - admin efetivo,
    privesc, wildcard de servico, Principal publico com/sem Condition,
    NotAction/NotResource, Deny ignorado, policy sem achados, erros
    (sem args, arquivo inexistente, JSON invalido, sem Statement),
    ToolSpec/build_command/aliases, regressao do bug de escopo (inclui
    `bin_hash` explicitamente), Guard, dispatch, checklist `cloud`.
  - Suite completa: 1169 passed, ruff limpo.

- **Enumeracao anonima de usuario Azure AD/Entra ID (2026-10-29)**: novo
  `cloud_aad_user_probe <email-ou-UPN>` em `pentagent/tools/identity.py`,
  complementando `cloud_aad_tenant_probe` (Fase 18, que so cobre o tenant
  como um todo). Consulta o endpoint publico `GetCredentialType` (POST
  `{"Username": <email>}`) - mesma tecnica usada por ferramentas de recon
  publicas (o365creeper/MSOLSpray/AADInternals) - e le `IfExistsResult`
  (0/2/4/6 = existe em variacoes, 1 = nao existe, 5 = throttle) SEM
  testar nenhuma senha.
  - `parse_cloud_aad_user_probe`: extrator estruturado (email,
    if_exists_result, exists, federated, throttle_status,
    federation_redirect_url).
  - Registro completo: `NATIVE_TOOLS` (`pentagent/tools/base.py`),
    `TOOL_SPECS`/`TOOL_ALIASES` (`pentagent/tools/spec.py`, risco="safe"),
    dispatch em `run_native`.
  - Scope: o dominio do e-mail (parte apos o `@`) ja e capturado pela
    extracao GENERICA de hosts (`_DOMAIN_RE`), igual ao
    `cloud_aad_tenant_probe` - sem necessidade de caso especial.
  - Checklist: tipo de pentest `identity` ganhou `IDENT-RECON-02`
    ("Enumeracao anonima de usuario especifico") e `IDENT-VERIF-01` passou
    a referenciar tambem a nova ferramenta
    (`pentagent/engagements/profiles.py`).
  - Testes: tests/test_identity_aad_user_probe.py (19 casos) - usuario
    existente/inexistente/federado/throttle, email invalido, erro HTTP,
    ToolSpec/build_command/aliases, Scope dentro/fora do escopo, Guard
    safe/blocked, dispatch via `run_native`, checklist `identity`
    referencia a ferramenta. `tests/test_identity_aad_probe.py` ajustado
    (o conjunto de ferramentas do tipo `identity` cresceu).
  - Suite completa: 1145 passed, ruff limpo.

- **Novas ferramentas nativas: `header_probe` e `form_probe` (2026-10-29)**:
  resolve o item "Itens menores" (form/header probe) do README. Ate aqui
  nenhuma ferramenta analisava DETERMINISTICAMENTE cabecalhos de seguranca
  HTTP nem extraia formularios HTML - ficava por conta do LLM ler o texto
  cru de `http_probe`/`http_request` e inferir.
  - `header_probe(url, timeout=10.0)` (GET-only): relata TODOS os
    cabecalhos recebidos e, separadamente, quais dos cabecalhos de
    seguranca conhecidos (HSTS, CSP, X-Frame-Options, X-Content-Type-
    Options, Referrer-Policy, Permissions-Policy) estao presentes vs
    ausentes, mais as flags Secure/HttpOnly/SameSite de cada Set-Cookie.
  - `form_probe(url, timeout=10.0)` (GET-only): extrai `<form>`s
    (action/method/campos) via `html.parser` da stdlib (zero dependencia
    nova), marcando campo oculto como possivel mass assignment, `type`
    file como upload de arquivo, e nome contendo "csrf"/"token" como
    possivel token anti-CSRF (as tres marcas sao cumulativas - um campo
    hidden chamado `csrf_token` recebe as duas marcas pertinentes).
  - `parse_header_probe`/`parse_form_probe`: extratores estruturados para
    uso programatico (orchestrator/relatorio), espelhados em
    `pentagent/tools/spec.py` para o catalogo tipado.
  - Registro completo: `NATIVE_TOOLS` (`pentagent/tools/base.py`),
    `TOOL_SPECS`/`TOOL_ALIASES` (`pentagent/tools/spec.py`, risco="safe",
    GET-only) e dispatch em `run_native`/`parse_tool_call`.
  - Checklist: `WSTG-CONF-02` ("Cabecalhos de seguranca HTTP") passou a
    referenciar `("header_probe", "http_probe")`; `WSTG-SESS-02` ("CSRF")
    passou a referenciar `("form_probe", "http_request")`
    (`pentagent/engagements/profiles.py`).
  - Guard: ambas classificam como `safe` (somente leitura/scan nao
    intrusivo), consistente com o restante das ferramentas nativas GET.
  - Testes: tests/test_header_form_probe.py (20 casos) - cabecalhos
    ausentes/presentes, flags de cookie seguro/inseguro, URL sem esquema,
    host inalcancavel, extracao de formularios/campos, marcacoes
    cumulativas (mass assignment + upload + CSRF), pagina sem formulario,
    extratores estruturados, registro no catalogo, dispatch via
    `run_native`, classificacao do Guard.
  - Suite completa: 1127 passed, ruff limpo.

- **Replay de run salvo (2026-10-29)**: resolve o item "Itens menores" do
  README. Novo comando `pentagent replay --run-dir <dir>` revisita a
  timeline de um run passo a passo - SO LEITURA, nunca executa nada,
  nunca usa o Guard, nunca toca a rede. Reconstroi tudo a partir dos
  artefatos ja salvos (`state.json` obrigatorio, `audit.jsonl` opcional -
  quando presente, enriquece cada passo com o veredito do Guard e o
  exit_code/duracao da execucao real). Diferente de `pentagent retest`,
  que RE-EXECUTA achados contra o alvo real para confirmar se persistem.
  - Novo modulo `pentagent/reporting/replay.py` (`load_replay`,
    `ReplayResult`/`ReplayStep`) - casa eventos de auditoria por NUMERO
    DE PASSO (nao por texto do comando, que pode se repetir em passos
    diferentes do mesmo run).
  - CLI: `--json` (timeline como JSON para scripting/pipe) e `--step N`
    (mostra so um passo especifico).
  - Bug pego e corrigido durante o desenvolvimento: fase/objetivo/comando
    vem do LLM e podem conter colchetes literais, que o Rich interpretava
    como marcacao de ESTILO (ex.: `[test]` desaparecia do console) -
    corrigido escapando com `rich.markup.escape` antes de interpolar, e a
    saida `--json` usa `print()` puro (nao `console.print`) para o Rich
    nao quebrar o JSON com soft-wrap de linha longa.
  - Testes: tests/test_replay.py (11 casos) - reconstrucao da timeline com
    guard/execucao, funciona sem audit.jsonl, nunca reexecuta nada mesmo
    com comando CAUTION no historico, serializacao JSON, comando CLI
    (run-dir inexistente, --json valido, console sem quebrar colchetes,
    --step filtra um passo, passo inexistente, parser aceita o
    subcomando).
  - Suite completa: 1107 passed, ruff limpo.

- **Exportacao do relatorio em HTML/PDF (2026-10-29)**: resolve o item
  "Itens menores" do README. Ate aqui so havia Markdown + SARIF/
  DefectDojo/Faraday; agora cada run gera tambem `report.html` e
  `report.pdf` a partir do MESMO `report.md`, sob a mesma flag
  `--no-export` que ja controlava os outros formatos.
  - `pentagent/reporting/export_html.py` (`render_fragment`/`write_html`):
    converte o Markdown via biblioteca `markdown` (puro Python) numa
    pagina HTML autonoma com CSS embutido - abre offline, sem rede, em
    qualquer navegador.
  - `pentagent/reporting/export_pdf.py` (`write_pdf`): renderiza o MESMO
    fragmento HTML via `fpdf2` - puro Python, sem motor de navegador nem
    bibliotecas nativas (Pango/Cairo, que o WeasyPrint exigiria), entao
    instala e roda igual em Windows/Linux/macOS sem nenhum binario
    externo. fpdf2 usa fontes CORE (latin-1); caracteres fora disso
    (travessao em-dash, aspas tipograficas, etc - comuns no texto gerado
    pelo relatorio) sao normalizados para o equivalente ASCII mais
    proximo antes de renderizar, com uma rede de seguranca final que
    nunca derruba a geracao do PDF por um caractere exotico isolado.
  - Novas dependencias (requirements.txt): `markdown==3.7`, `fpdf2==2.8.2`.
  - Integrado em `_finalize_deliverables` (pentagent/cli.py) nos dois
    pontos em que SARIF ja era (re)exportado, incluindo apos a assinatura
    do laudo - o HTML/PDF sempre reflete a versao final do `report.md`.
    Best-effort: uma falha no exportador HTML/PDF nunca derruba o run.
  - Testes: tests/test_export_html_pdf.py (7 casos) - conversao de
    titulos/tabelas, pagina HTML autonoma com CSS embutido, sanitizacao
    de pontuacao tipografica para latin-1 (nunca lanca excecao mesmo com
    caractere exotico remanescente), PDF valido (assinatura `%PDF-`) e
    nao-vazio.
  - Suite completa: 1096 passed, ruff limpo.

- **--yes GRANULAR por ferramenta (--yes-tools) (2026-10-29)**: resolve a
  limitacao apontada no README ("--yes ainda e tudo-ou-nada por run").
  Nova flag `--yes-tools` (lista de ferramentas separada por virgula)
  escopa o bypass de HITL: so as ferramentas listadas pulam a aprovacao
  quando CAUTION; qualquer OUTRA ferramenta CAUTION continua pedindo
  aprovacao pela politica normal (ask/never - fail-closed sem TTY). Sem
  `--yes-tools`, `--yes` preserva o comportamento legado (tudo-ou-nada).
  - `RunConfig.auto_yes_tools` (novo campo) + `Orchestrator.
    _effective_caution_policy(tool)` decidem por ferramenta, nos dois
    caminhos que chamam `Guard.request_approval` (loop principal e a
    verificacao pareada `_guarded_execute`).
  - A aprovacao interativa 'a' (aprovar TODOS os caution do run) continua
    tudo-ou-nada de proposito - e uma escolha humana explicita em tempo
    real, diferente do bypass de linha de comando.
  - Trilha de auditoria: evento `auto_yes_caution_bypass_ativo` agora leva
    a lista de ferramentas escopadas quando `--yes-tools` esta ativo (e o
    lifecycle `run criado` grava `auto_yes_tools` sempre, vazio ou nao).
  - Testes: tests/test_yes_tools_granular.py (5 casos) - legado preservado
    sem a flag, escopo funciona (ferramenta listada aprova, outra CAUTION
    continua pedindo aprovacao), auditoria registra a lista corretamente,
    case-insensitive.
  - Suite completa: 1089 passed, ruff limpo.

- **Deduplicacao deterministica de achados quase-duplicados no relatorio
  final (2026-10-29)**: resolve a limitacao explicitamente apontada no
  README ("o Sintetizador pode gerar achados quase duplicados a partir de
  um unico evento real"). O dedup ESTRUTURADO exato (categoria+alvo+
  parametro) de `RunState.merge_findings` (Fase 4) continua existindo na
  ingestao; este e um dedup de SEGUNDA passada, so na hora de montar o
  relatorio Markdown, via similaridade de texto (titulo+descricao+
  evidencia) com `difflib.SequenceMatcher` - puro Python stdlib,
  deterministico, sem LLM.
  - Novo modulo `pentagent/reporting/dedup.py` (`dedupe_for_report`):
    agrupa achados do MESMO alvo (e mesma categoria estruturada, quando
    ambos a informam) com similaridade >= 0.72; o primeiro da lista vence,
    os demais sao "dobrados" sob ele.
  - Nao destrutivo: `state.findings`/Findings DB de engajamento/SARIF/
    DefectDojo/Faraday ficam intactos - so o relatorio Markdown
    (`generate_report`) usa a lista deduplicada em toda contagem/secao
    (resumo executivo, achados detalhados, confianca, MITRE, CVSS,
    deteccoes, indice de evidencia bruta), com uma nota explicita listando
    quais IDs foram agrupados sob qual achado principal.
  - Testes: tests/test_dedup_achados.py (8 casos) - funde texto
    quase-identico no mesmo alvo, NAO funde alvos diferentes nem
    categorias estruturadas diferentes, NAO funde achados genuinamente
    distintos no mesmo alvo, funde 3+ quase-duplicados sob o primeiro, e
    verifica a integracao com `generate_report` (contagem reduzida + nota
    de fusao aparecendo/nao aparecendo conforme o caso).
  - Suite completa: 1084 passed, ruff limpo.

- **Base de conhecimento de exploracao ampliada (2026-10-22)**:
  terceira e ultima parte do pedido do usuario ("alimentar isso com
  exploracoes"). Expande `pentagent/knowledge/data/exploits.jsonl`
  (BM25 offline, usado pela ferramenta `search_exploit`) de 17 para
  41 documentos, todos mapeados para MITRE ATT&CK e citando
  OWASP WSTG/CWE/CIS como fonte.
  - Novas classes cobertas: CSRF, escalonamento de privilegio vertical/
    horizontal, expiracao de sessao ausente, HTML Injection, HTTP
    Parameter Pollution, injecao de comando de SO, SSTI, XXE,
    deserializacao insegura, JWT (alg=none/chave fraca/kid injection),
    mass assignment/BOPLA, ausencia de rate limiting, introspeccao
    GraphQL exposta, upload de arquivo irrestrito, clickjacking,
    injecao LDAP, injecao NoSQL, subdomain takeover, transferencia de
    zona DNS (AXFR), community string SNMP padrao, configuracao fraca
    de SSH.
  - Duas entradas fecham o ciclo com incrementos anteriores desta
    sessao: `EXP-CLOUD-IMDS-SSRF` (SSRF ate metadados de instancia
    cloud -> roubo de credenciais; tecnica T1552.005, a tecnica MITRE
    especifica para Cloud Instance Metadata API, ligada ao item de
    checklist `CLOUD-ENUM-04`) e `EXP-CLOUD-STORAGE-PIVOT` (pivot a
    partir de bucket/container publico para acesso mais amplo a conta
    cloud, ligada a `cloud_s3_probe`/`cloud_azure_blob_probe`/
    `cloud_gcs_probe`) e `EXP-OSINT-MULTISOURCE-RECON` (recon passivo
    multi-fonte, ligada ao `bbot_run`, reforcando textualmente a
    politica de nunca auto-testar ativo descoberto fora do escopo).
  - Todas as entradas seguem o estilo/profundidade das 17 originais:
    resumo tecnico conciso + deteccao + impacto, sem payload pronto
    para copiar/colar - uma base de conhecimento tecnico, nao um
    gerador de exploit.
  - Testes: tests/test_rag_mitre.py (+27 casos) - corpus >= 41 docs,
    cada nova entrada e encontrada por `rag.search()` com uma query
    tematica, e tem `source`/`technique` MITRE preenchidos.
  - Suite completa: 1072 passed, ruff limpo.
  - Com este incremento, as tres frentes do pedido original do usuario
    ("alimentar com exploracoes" + "web/api/infra/cloud mais completo"
    + "melhorar recon com bbot") estao concluidas.

- **Checklists mais completos - web/api/infra/cloud (2026-10-22)**:
  segunda parte do pedido do usuario ("deixar web/api/infra/cloud mais
  completo"). Todos os itens novos usam ferramentas JA existentes -
  nenhuma ferramenta nova foi criada so para isto.
  - web (+9 WSTG): cabecalhos de seguranca (WSTG-CONF-02), manipulacao de
    extensao de arquivo (WSTG-CONF-07), escalonamento de privilegio
    (WSTG-ATHZ-02), bypass via metodo HTTP (WSTG-ATHZ-03), CSRF
    (WSTG-SESS-02), timeout de sessao (WSTG-SESS-04), HTML Injection
    (WSTG-INPV-02), HTTP Parameter Pollution (WSTG-INPV-03), injecao de
    comando de SO (WSTG-INPV-04).
  - api (+1): versionamento inseguro / API antiga exposta (API-CONF-01).
  - infra (+3 CIS): transferencia de zona DNS/AXFR (CIS-DNS-01), community
    strings SNMP padrao (CIS-SNMP-01), configuracao de SSH (CIS-SSH-01).
  - cloud (+1): metadados de instancia expostos via SSRF/IMDS
    (CLOUD-ENUM-04, caution+gate).
  - Catalogo agora tem 115 itens de checklist unicos (era ~101) cobrindo
    8 tipos de pentest.
  - Testes: tests/test_checklists_expandidos.py (17 casos) - garante IDs
    unicos no catalogo inteiro e que toda ferramenta referenciada existe.
  - Suite completa: 1045 passed, ruff limpo.

- **Recon multi-fonte via bbot (2026-10-22)**: nova ferramenta nativa
  "bbot_run" - integra o bbot (OSINT: DNS passivo, certificados, subdomain
  enum, modulos de terceiros como Shodan/IntelX/Censys).
  - Segredos de terceiro (API keys de modulos) ficam na config do PROPRIO
    bbot (~/.bbot/secrets.yml ou BBOT_MODULES_<NOME>_API_KEY) - o
    LaboraCorvo nunca le, grava ou constroi essas chaves; nosso wrapper so
    seleciona modulos/flags POR NOME.
  - CAUTION por padrao no Guard (pentagent/safety/guard.py), independente
    dos modulos escolhidos - decisao conservadora dado que o conjunto pode
    variar de 100% passivo a bastante intrusivo.
  - Ativos descobertos fora do escopo atual NUNCA sao testados
    automaticamente - aparecem no relatorio como SUGESTAO para revisao
    humana; qualquer comando subsequente contra eles continua bloqueado
    pelo Guard/Scope de sempre, ate entrarem explicitamente na allowlist.
  - Teto de timeout proprio (600s em vez do teto generico de 60s dos
    demais nativos - dispatch()/base.py) - recon multi-modulo legitimamente
    pode levar minutos; ainda respeita o --timeout do operador.
  - Adicionado ao recon dos tipos de pentest web/infra/cloud/identity
    (risk=caution, gate=True).
  - Testes: tests/test_recon_bbot.py (26 casos - bbot nao esta instalado
    neste sandbox, tudo mockado via subprocess/shutil.which).
  - Suite completa: 1028 passed, ruff limpo.

- **Cobertura identidade/AD - incremento inicial: recon anonimo de tenant
  Azure AD/Entra ID (2026-10-22)**: nova ferramenta nativa
  "cloud_aad_tenant_probe" - reconhecimento ANONIMO (sem credenciais) de
  tenant Azure AD a partir de um dominio, usando dois endpoints publicos
  da propria Microsoft (openid-configuration + userrealm). Revela se o
  dominio tem tenant Azure AD, o tenant_id e se e federado (ADFS/AD
  on-prem) - NAO testa nenhum usuario/credencial especifico. SAFE.
  - Novo tipo de pentest "identity" (aliases ad/aad/entra/iam/identidade)
    com checklist dedicado.
  - Escopo: o dominio ja tem formato de dominio, entao a extracao
    GENERICA de hosts do Scope ja cobre - diferente do bucket/container
    (cloud_s3_probe/cloud_azure_blob_probe), nao precisou de caso especial
    em scope.py.
  - Cobertura desta fase: so recon de tenant. Enumeracao de usuarios
    especificos (GetCredentialType), AD on-prem via LDAP (exige alcance de
    rede ao DC - normalmente so na rede do cliente) e analise de politicas
    IAM (exige credenciais) ficam para incrementos futuros -
    deliberadamente fora desta fatia.
  - Testes: tests/test_identity_aad_probe.py (28 casos, mockados - httpx
    simulado, sem rede). Validacao end-to-end nao pode ser executada neste
    sandbox (proxy de saida bloqueia login.microsoftonline.com, mesma
    restricao geral ja observada com amazonaws.com/google.com) -
    recomendado rodar localmente.

- **Cobertura cloud - enumeracao anonima de storage AWS/Azure/GCP
  (2026-10-21)**: tres ferramentas nativas ANONIMAS (sem credenciais) e
  SAFE (somente leitura):
  - "cloud_s3_probe" - AWS S3, via boto3 (signature_version=UNSIGNED).
    Pensada para validacao contra o alvo publico flAWS.cloud (hint2).
  - "cloud_azure_blob_probe" - Azure Blob Storage, via REST publico
    (?restype=container&comp=list) sem SDK, so httpx.
  - "cloud_gcs_probe" - GCP Cloud Storage, via API XML compativel com S3
    (storage.googleapis.com) sem SDK, so httpx.
  - Novo tipo de pentest "cloud" (aliases aws/azure/gcp/gcs/s3/nuvem) com
    checklist cobrindo os 3 provedores.
  - Escopo obrigatorio: o recurso (bucket, ou "account/container" no caso
    do Azure) e tratado como ALVO e verificado literalmente contra a
    allowlist/denylist mesmo quando o nome nao tem formato de dominio
    (pentagent/safety/scope.py - CLOUD_RESOURCE_TOOLS), diferente da
    extracao generica de hosts que so capturaria nomes com ponto.
  - Cobertura desta fase: apenas enumeracao anonima de armazenamento de
    objetos. Identidade/AD (Entra ID, IAM, AD on-prem) e qualquer recurso
    que exija credenciais (mesmo de leitura) ficam para um incremento
    futuro - deliberadamente fora desta fatia.
  - Testes: tests/test_cloud_s3_probe.py (45 casos, mockados - boto3 e
    httpx.Client simulados, sem rede). Validacao end-to-end contra o alvo
    publico flaws.cloud nao pode ser executada neste sandbox (proxy de
    saida bloqueia amazonaws.com, mesma restricao vale para google.com) -
    recomendado rodar localmente.

- **Aprovacao HITL por TAREFA, nao so por comando (2026-10-21)**: no modo
  interativo, cada comando CAUTION pedia aprovacao individual, mesmo quando
  varios comandos pertenciam a mesma tarefa/objetivo escolhida pelo
  Supervisor - isso tornava o processo moroso e exigia o analista colado na
  tela. Agora, ao responder a um gate CAUTION:
  - "t" aprova toda a tarefa atual (fase+objetivo); os proximos comandos
    CAUTION da mesma tarefa executam sem perguntar de novo, ate o Supervisor
    mudar de objetivo/fase ou o teto de reusos (--task-approval-cap, padrao
    15) ser atingido - ai volta a perguntar.
  - "a" (aprovar todos os CAUTION do run) agora funciona de fato - antes era
    so texto no prompt: Guard.request_approval() devolvia um bool simples,
    descartando qual tecla foi digitada, entao "a" se comportava igual a
    "s" (aprovava so aquele comando, sem nenhum efeito futuro). Bug
    corrigido.
  - Toda aprovacao por tarefa/run fica explicita na auditoria
    (task_approval_granted, task_approval_reused,
    task_approval_teto_atingido) - nunca e um bypass silencioso.
  - BLOCKED e o escopo (allow/deny) continuam absolutos: essa logica so toca
    o nivel CAUTION; Guard.evaluate() roda antes e nao e afetada.
  - Testes: tests/test_hitl_aprovacao_por_tarefa.py (10 casos).

### Corrigido

- **Comando malformado para ferramenta tipada derrubava o processo inteiro
  (crash real relatado pelo usuário, 2026-10-21)**: em
  `pentagent/tools/base.py::dispatch()`, quando um comando para uma
  ferramenta tipada (ex.: `dir_fuzz`) usava sintaxe inválida (flags em vez de
  `key=value`, ou um parâmetro inexistente no schema — caso real: `dir_fuzz
  <url> --extensions ... --threads 10`), a validação falhava DUAS vezes: a
  primeira (`spec.argv()`) já era capturada, mas a segunda, no caminho de
  *fallback* (`spec.build_command()`), não tinha `try/except` e derrubava o
  orquestrador com um `ToolValidationError` não tratado — perdendo o run
  inteiro por um único passo inválido. Agora esse erro falha só o passo
  (`ExecResult` com a mensagem de validação e a sintaxe canônica esperada),
  igual a qualquer outra falha de execução. Testes:
  `tests/test_p_fix_openrouter_auth_dispatch.py` (3 casos adicionais).

- **Três bugs reais encontrados por análise forense de um run de validação
  real** (alvo de teste via VPN, OpenRouter `anthropic/claude-sonnet-4.5`,
  run `run-20261016-150714-0ccf71`, 2026-10-16/19) — confirmados cruzando o
  `report.md` gerado com os dados de verdade em `audit.jsonl`/`state.json`.
  Testes: `tests/test_p_fix_openrouter_auth_dispatch.py` (12 casos).
  - **Custo OpenRouter sempre US$ 0,0000**: `pentagent/pricing.py` não tinha
    nenhuma entrada para modelos Anthropic via OpenRouter
    (`openrouter:anthropic/...`), então todo run nesse provedor/modelo
    reportava custo zero mesmo com tokens reais medidos pelo provedor
    (`usage_source=provider`). Adicionadas entradas
    `openrouter:anthropic/claude-{opus,sonnet,haiku}` (casamento por prefixo,
    cobre qualquer versão: `-4`, `-4.5`, etc.), usando como referência o
    preço da própria API Anthropic — aproximação razoável do *pass-through*
    do OpenRouter, não um valor exato cobrado.
  - **Falso positivo de login bem-sucedido**:
    `pentagent/tools/auth.py::_looks_authenticated()` declarava "autenticado"
    só pela AUSÊNCIA de campo de senha na resposta, mesmo sem cookie de
    sessão e sem nenhuma palavra-chave de logout/dashboard no corpo — foi
    exatamente o que aconteceu no run acima (`login: OK` com `cookies: -`).
    Agora o fallback final retorna `False`: sem cookie e sem evidência
    textual positiva, não há evidência de autenticação.
  - **Comando malformado do Executor virava texto de shell perigoso**:
    quando o Executor (LLM) violava o contrato do prompt e devolvia um
    OBJETO JSON no campo `"command"` (em vez de string), `parse_call()`
    fazia `str(dict)` — um repr Python tipo `{'url': ..., 'method': 'POST'}`
    — que era shell-executado literalmente por `dispatch()`, gerando erros
    como `'post' não é reconhecido como um comando interno` (~7 passos
    perdidos no run acima). Agora o objeto é promovido para `params` (quando
    o Executor não mandou `params` explícitos), deixando o orquestrador
    montar o comando real via `ToolSpec`/`build_command` em vez de
    shell-executar o repr.

### Segurança

- **P-HARDEN — endurecimento para produção (revisão Claude com acesso ao
  código, 2026-10-15)**: dois riscos reais identificados por revisão direta
  do código (não só da descrição do projeto). Testes:
  `tests/test_p_harden_producao.py` (13 casos).
  - **P-HARDEN1 — `--yes` nunca é silencioso + `cmd` pode ser desligado**:
    `--yes` passava a auto-aprovar `CAUTION` sem deixar rastro explícito; agora
    emite aviso no console e grava `auto_yes_caution_bypass_ativo` +
    `auto_yes_caution_bypass` na auditoria. Nova variável
    `PENTAGENT_DISABLE_SHELL_CMD=1` desliga a ferramenta `cmd` (shell
    genérico, `shell=True`), recomendada para engajamento real.
  - **P-HARDEN2 — Guard eleva para CAUTION comandos encadeados/substituídos**:
    `;`, `&&`, `||`, pipe, crase e `$(...)` passam a forçar `CAUTION` mesmo
    quando nenhum padrão individual (`sqlmap`, `hydra`...) casa — fecha uma
    via de evasão do caminho de shell legado via encadeamento de comandos.


- **Fase 14 — endurecimento (hardening) do agente**: itens de segurança que
  fecham brechas de guardrail encontradas numa revisão crítica. Todos com
  teste de regressão dedicado (suíte: **787 testes**).
  - **P1.1 — redação de credenciais na trilha de auditoria**: `audit.jsonl` e
    `transcript.log` passam por `redact`/`redact_obj` antes de persistir, de
    modo que tokens, senhas e chaves em texto claro (inclusive em `argv`
    ecoado e em cabeçalhos HTTP) não vazam para a evidência do engagement.
    Os nomes de campo permanecem, para não quebrar a auditoria. Testes:
    `tests/test_redact.py`, `tests/test_guardrails.py`.
  - **P1.2 — kill switch efetivo contra subprocess ativo**: o `kill.flag`
    passou a ser verificado durante a execução de comandos (polling), com
    `terminate()` e escalada para `kill()` do processo/filhos, em vez de
    apenas entre passos do loop. Testes: `tests/test_kill_switch.py`.
  - **P1.3 — execução sem shell (`shell=True` removido)**: o caminho tipado
    monta o comando como **lista de argumentos** (`ToolSpec.build_command` +
    `argv`), eliminando interpolação de shell; a string canônica continua
    sendo a avaliada pelo Guard e a registrada na auditoria. Testes:
    `tests/test_p13_shell_free.py`.
  - **P1.4 — saída de ferramenta tratada como dado não confiável**: toda
    saída de alvo injetada em prompt (`histórico`, `evidência de achado`,
    `grafo do alvo`) é delimitada por `pentagent.safety.untrusted.wrap_untrusted`,
    reduzindo *prompt injection* via conteúdo do alvo. Testes:
    `tests/test_p14_untrusted.py`.
  - **P2.1 — log de mudança de escopo em tempo de execução**: novo
    `pentagent/safety/scope_watch.py` (`ScopeWatcher`) observa o
    `scope.yaml/json` antes e depois de cada passo. Qualquer edição gera o
    evento `scope_change` (timestamp, SHA-256 antes/depois, diff de
    autorizados/negados, classificação `widen`/`narrow`/`mixed`/`metadata` e
    atribuição de autoria de melhor esforço). Fail-closed: arquivo ausente ou
    inválido **mantém** o escopo anterior e nunca amplia; ampliação com HITL
    ativo exige portão humano (`scope_change_rejected` registra a recusa); a
    denylist continua com precedência. Testes:
    `tests/test_p21_scope_change_log.py` (25 testes).
  - **P2.2 — evento `synth_parse_degraded` na trilha de auditoria**: o parser
    de achados do sintetizador agora reporta *como* falhou
    (`vazio`, `sem_json`, `json_invalido`, `tipo_inesperado`,
    `itens_invalidos`). Antes, uma resposta não parseável devolvia `[]` em
    silêncio, tornando "0 achados por falha de extração" indistinguível de "0
    achados legítimo" (falso negativo silencioso no relatório). O evento traz
    motivo, erro do decoder, tamanho e **SHA-256** da resposta crua (para
    correlação com o `transcript.log` sem guardar o conteúdo — dado não
    confiável do P1.4), além do contador `occurrences`; o fim do run resume as
    sínteses degradadas (`lifecycle.synth_parse_degraded`). Degradação
    **parcial** preserva os itens válidos, e um array `[]` válido **não** é
    degradação. Testes: `tests/test_p22_synth_parse_degraded.py` (17 testes).
  - **P2.3 — caminho de evidência independente do parser do Synth**: novo
    `pentagent/safety/evidence.py`. A promoção de um achado a `confirmado`
    usava só o contraste entre controle e exploit, ambos produzidos pelo
    **mesmo** encanamento de execução/parse — um bug sistemático (ou uma
    evidência inventada pelo LLM) podia ser "confirmado" por reexecução do
    mesmo código. Agora a promoção exige **dois sinais independentes**:
    (1) contraste **bruto** material entre as capturas cruas, com diff próprio
    linha a linha, e (2) **ancoragem textual** da evidência alegada pelo Synth
    na captura bruta do exploit — *fail-closed*: só bloqueia, nunca confirma.
    As capturas vão para `runs/<run>/evidence/<achado>/{control,exploit}.txt`
    com **SHA-256** no `manifest.json`, e o veredito vira o evento
    `verify_evidence` (veredito, motivo, caminhos, hashes, similaridade e
    cobertura da ancoragem) — a promoção fica reconferível depois. O texto cru
    do alvo **não** entra no `audit.jsonl` (P1.4) e a redação do P1.1 continua
    valendo. Testes: `tests/test_p23_evidence_path.py` (21 testes).
    *Mudança de comportamento assumida*: evidência declarada pelo Synth sem
    lastro no observado deixa de promover o achado (ajuste correspondente em
    `tests/test_verifier.py`, documentado no cabeçalho do arquivo).
  - **P2.4 — grau de liberdade do LLM por etapa + aperto de schema**: novo
    `pentagent/safety/llm_contract.py` centraliza, num único registro
    declarativo (`STAGE_FREEDOM`), **quantos graus de liberdade** cada campo de
    cada papel (`supervisor`, `executor`, `verifier`, `synth`, `tools`) tem —
    `enum_fechado`, `schema_fechado`, `parametrizado`,
    `texto_livre_informativo` ou `texto_do_alvo` — mais quem aperta o campo e
    qual o default seguro. Antes esse contrato estava espalhado pelo código e,
    em vários campos, era simplesmente "texto livre": o modelo podia devolver
    severidade `SEVERE!!`, status `CONFIRMADISSIMO`, fase inventada, **chaves
    desconhecidas** ou texto gigante, e tudo entrava no estado como se fosse
    válido. Agora o JSON do Synth passa por `tighten_finding`: allowlist de
    chaves (chaves fora do contrato são **descartadas**), enum forçado em
    severidade/status/fase com default seguro, *cap* de tamanho por campo e
    rejeição de item que não é objeto JSON. O desvio **nunca é silencioso**:
    vira o evento `schema_tightened` (notas curtas, sem o texto cru do alvo —
    P1.4; redação do P1.1 mantida) e achado cujo `target` o Synth declarou
    **fora do escopo** vira o evento `finding_target_out_of_scope` (o Guard
    segue sendo a autoridade sobre execução — P1.3). O documento
    `docs/GRAU-DE-LIBERDADE.md` é **gerado do mesmo registro**
    (`python -m pentagent.safety.llm_contract`) e há teste que falha se o
    documento divergir do código. Testes: `tests/test_p24_llm_contract.py`
    (29 testes). *Risco residual assumido e documentado*: o Synth ainda pode
    declarar `status="confirmado"` sem passar pelo caminho de evidência do
    Verifier (P2.3) — rebaixar isso muda semântica de relatório/testes, então
    fica como pendência explícita (candidata a entrar junto com o *confidence
    score* da P3.1) em vez de mudança silenciosa.
  - **P2.5 — modo de teste (black/gray/white box) explícito**: o modo de teste
    existia apenas de forma **implícita** (presença de credencial ou artefato),
    o que fazia o relatório sugerir "gray box" só porque o run achou uma
    credencial — heurística disfarçada de fato declarado. Agora o escopo
    (`scope.yaml/json`) e o CLI (`--box-mode`) podem **declarar** `box_mode`, e
    a **origem** do valor é rastreada: `declarado` (autoridade do operador),
    `inferido` (heurística sobre credenciais/artefatos observados) ou
    `nao_informado` (nada declarado e nada observado — *não* vira "black box"
    por omissão). Novidades: `normalize_box_mode` (aceita `blackbox`,
    `black-box`, `caixa-preta`, `Gray Box`, etc., com **fail-closed**: valor
    declarado e desconhecido levanta erro, em vez de ser aceito em silêncio) e
    `resolve_box_mode` em `pentagent/engagements/scope_file.py`; evento
    `box_mode` no `audit.jsonl` (severidade `info` quando declarado, `warning`
    quando heurística) e linha explícita no cabeçalho do relatório
    ("declarado no escopo" vs "**INFERIDO** por heurística — NÃO declarado pelo
    operador"); `box_mode`/`box_mode_source` persistidos no `state.json` e
    também nos eventos `lifecycle` de criação e fim do run. O modo é tratado
    como **metadado** pelo `ScopeWatcher` (mudança de `box_mode` é classificada
    como `metadata` e não altera allowlist/denylist). *Invariante de guardrail*:
    o modo apenas descreve o contexto — **não** relaxa escopo, denylist, HITL
    nem kill switch, e o valor **declarado tem precedência** sobre a heurística.
    Retrocompatível: escopo e `state.json` antigos (sem o campo) carregam como
    `nao_informado`. Testes: `tests/test_p25_box_mode.py` (44 testes).
  - **P3.1 — score de confiança determinístico por achado**: o `status` do
    achado era **binário** (`candidato` | `confirmado` | `falso_positivo`), o
    que fazia dois achados "confirmados" parecerem iguais mesmo quando um tinha
    **captura crua reproduzível** (caminho independente P2.3) e o outro era só o
    Synth **declarando** `status="confirmado"` no JSON — ou seja, a *alegação*
    do modelo (dado não confiável, P1.4) se apresentava com a mesma força da
    *prova*. Novo `pentagent/safety/confidence.py` deriva um score **0..1
    determinístico** (nada de LLM) dos sinais já registrados no achado
    (`evidence_verified`, `evidence_support_ratio`, `evidence_diff_added/removed`
    e `status`), em quatro faixas (`alta`, `media`, `baixa`, `nao_avaliada`).
    *Invariante de guardrail*: a faixa `alta` exige captura crua **e** promoção
    pelos dois sinais independentes; um `confirmado` **declarado** sem o caminho
    independente fica limitado por `CAP_UNVERIFIED` (nunca `alta`), e captura
    crua **sem** promoção fica limitada por `CAP_UNPROMOTED` — distinguindo
    prova de alegação **sem** reclassificar o `status` (que permanece intacto).
    O score é gravado nos campos `confidence`/`confidence_band`/
    `confidence_reason` do achado (persistem no `state.json`), exposto no evento
    `confidence` do `audit.jsonl` (`AuditLog.confidence`, só números/rótulos -
    nenhum texto do alvo, P1.4; passa pela redação do P1.1) e exibido no
    relatório: nova seção **"Confiança dos Achados"** (distribuição por faixa +
    tabela por achado) e uma linha de confiança em cada achado detalhado.
    Determinístico e idempotente (`apply` nunca quebra o run por causa do
    rótulo); o score mede a **força da evidência**, não a gravidade nem a
    verdade absoluta — é insumo para priorização humana. Testes:
    `tests/test_p31_confidence.py` (28 testes).
  - **P3.2 — evidência bruta reproduzível por achado**: novo
    `pentagent/safety/evidence.py` grava, por achado, a captura crua
    (`evidence/<achado>/{control,exploit}.txt`) com **SHA-256** no
    `manifest.json`, gera o comando de reprodução (`reproduce_command`, que
    reexecuta o passo e confere o hash — *fail-closed*: sem comando
    registrado, `""`) e escreve o índice agregado `evidence/INDEX.md`
    (determinístico, ordenado por id, `None` quando não há captura). A seção
    do laudo usa caminho **relativo/portável** (`as_posix()`) e **nunca**
    exibe rótulo/reprodução de hash quando o achado não o possui (nada de
    inventar caminho ou SHA). Testes: `tests/test_p32_evidence_attach.py` (14).
  - **P3.3 — narrativa de cadeia de ataque a partir do grafo**: novo
    `pentagent/reporting/attack_chain.py` reconstrói **deterministicamente**
    (não por texto livre do LLM) a cadeia ativos → portas → endpoints →
    autenticação → vulnerabilidades a partir das arestas do `TargetGraph`,
    com cobertura de estágios (kill-chain simplificada) e lacunas; os mesmos
    nós/arestas produzem sempre a mesma narrativa. Testes:
    `tests/test_p33_attack_chain.py` (12).
  - **P3.4 — CVSS v3.1 BASE determinístico por achado**: novo
    `pentagent/safety/cvss.py` deriva vetor e score BASE pela fórmula oficial
    (FIRST) a partir de **sinais estruturados** (categoria/alvo/parâmetro) —
    **nunca** de texto do modelo nem de estimativa do LLM; a severidade é
    derivada do score. O mesmo achado estruturado produz sempre o mesmo vetor
    (insumo para revisão humana, não substituto dela). Testes:
    `tests/test_p34_cvss.py` (17).
  - **P3.5 — export SARIF 2.1.0 e DefectDojo/Faraday**: novo
    `pentagent/reporting/sarif.py` entrega os **mesmos** achados estruturados
    em SARIF 2.1.0 (GitHub Code Scanning/VS Code), DefectDojo (*Generic
    Findings Import*) e Faraday. Derivado de campos estruturados
    (severity/cvss P3.4/confidence P3.1/target/evidência P3.2); determinístico
    e sem reavaliação — status e confiança seguem no registro para triagem
    humana. Testes: `tests/test_p35_sarif.py` (20).
  - **P3.6 — assinatura formal do relatório (hash+timestamp+aprovador)**: novo
    `pentagent/reporting/signature.py` calcula o SHA-256 do `report.md` (e
    artefatos — SARIF, índice de evidência), grava
    `report.signature.json` (hash, tamanho, aprovador, timestamp, run_id,
    ferramenta/versão) e, com chave (`PENTAGENT_SIGN_KEY`), acrescenta
    **HMAC-SHA256**. `verify_signature` é *fail-closed* (manifesto ausente,
    hash divergente ou HMAC inválido → `valid=False`). Prova integridade e
    atribuição ao processo (não é PKI). Testes:
    `tests/test_p36_signature.py` (19).
  - **P3.7 — taxa de FP do eval harness exposta**: a métrica de
    **falso-positivo** calculada pelo harness (`eval/harness.py`) e detalhada
    em `eval/README.md` passa a ser acompanhada no `dashboard` (P4.1) e
    referenciada no README/CHANGELOG, junto de cobertura, passos, tempo e nº
    de chamadas LLM — permitindo detectar regressão de qualidade entre runs.
  - **P4.1 — dashboard de observabilidade sobre o eval harness**: novo
    `eval/dashboard.py` lê os JSONs versionados (`eval/results/eval_*.json`) e
    monta **um** HTML auto-contido (CSS/SVG inline, **sem CDN/JS**) com a série
    temporal de **cobertura** e de **taxa de FP** por `provider:modelo`;
    determinístico (ordenação estável; timestamp de geração é parâmetro) e
    sem recalcular métricas. CLI: `python -m eval dashboard [--in DIR] [--out
    arq.html]`. Testes: `tests/test_p41_dashboard.py` (14).
  - **P4.2 — cache do resumo do grafo entre decisões do Supervisor**: o resumo
    relevance-aware de `TargetGraph.summary()` é **memoizado** por
    `(versão, fase, max_items)`, onde a versão (`_version`) só muda a cada
    **mutação** do grafo — reusa o texto quando o grafo não mudou e invalida
    em qualquer mutação (nunca obsoleto); o cache **não** entra em
    `to_dict`/serialização (não polui o `state.json`). Testes:
    `tests/test_p42_graph_cache.py` (9).
  - **P4.3 — cliente MCP para o Burp Suite (registry wiring + guard)**: novo
    `pentagent/tools/burp_mcp.py` consome um servidor MCP do Burp como mais uma
    ferramenta (JSON-RPC 2.0 por stdio, sem dependência do SDK `mcp`),
    carregado sob demanda (**fail-closed**: nada roda sem
    `PENTAGENT_BURP_MCP_CMD`). Ações de **leitura** (`issues`/`history`/
    `tools`) são `SAFE`; ações que **enviam tráfego** (`request`/`repeater`/
    `collaborator`/`scan`) são `CAUTION` (aprovação humana). A saída do Burp é
    **dado não confiável** (P1.4) e passa pelo caminho independente de
    evidência (P2.3) — o módulo **nunca** marca um issue como `confirmado`.
    Testes: `tests/test_p43_burp_mcp.py` (27).
  - **P4.4 — métricas de tempo e ganho de eficiência (relatório + eval)**: novo
    `pentagent/reporting/timing.py` deriva do `audit.jsonl` o tempo **medido** do
    run (`total_s`, `tool_s`, `decision_s`) e o compara contra uma **baseline
    manual do operador** (`config/manual_baseline.yaml`) — *nunca* estimada por
    LLM (nada de “n× mais rápido” inventado pelo modelo). O cálculo é
    determinístico e idempotente: reparsear os mesmos eventos reproduz os mesmos
    números. A baseline tem dois modos (`per_activity` — cada fase conta uma vez;
    `per_task` — cada ferramenta distinta conta uma vez), **ambos com
    deduplicação** para não inflar o ganho por repetição de comando; ausência de
    `phase` em runs antigos **não** inventa fase (cai em `desconhecida`) e
    baseline ausente/inválida faz *fail-safe* (piso de 40h/atividade documentado)
    em vez de quebrar o run. O evento `executed` da auditoria ganhou o campo
    opcional `phase` (retrocompatível) para a agregação por fase ser
    determinística; o relatório ganhou a seção **“Ganho de Eficiência (tempo de
    execução técnica)”**, com ressalvas explícitas de que o ganho está no tempo
    de execução de ferramenta (paralelização), **não** na qualidade da análise, e
    que o tempo de decisão/validação inclui o **HITL** (gargalo intencional by
    design). Nenhum texto do alvo entra na seção (P1.4 — só números, nome de fase
    e da ferramenta). O `eval/harness.py` passou a expor `tool_s`,
    `decision_s`, `manual_hours` e `speedup` por run e por agregado de modelo,
    reusando o mesmo módulo (fonte única de verdade). Testes:
    `tests/test_p4_timing.py` (26). Suíte total: **661 testes**.

### Adicionado

- **Skills externas: metodologia consultiva importada do Claude-Red (v0.3.0)**
  — integração das skills do repositório
  `SnailSploit/Claude-Red` como **contexto consultivo delimitado**, sem dar à
  IA qualquer autoridade nova (escopo, risco, catálogo de ferramentas e teto de
  passos continuam no `Guard`/controller).
  - **Importação vendorizada e pinada** (`pentagent/skills/importer.py`): 14
    skills em 5 categorias (`api`, `auth`, `recon`, `utility`, `web`), copiadas
    de um checkout em **tag/commit** (`v0.3.0` → commit
    `24d7968bab4b883e7f13477afe0fd91f2df3b722`); `HEAD`/`main`/`master` são
    recusados. O manifesto (`vendor/claude-red/v0.3.0/manifest.json`) registra
    proveniência (repo, ref, commit, licença) e `sha256` por arquivo.
  - **Skill Registry** (`pentagent/skills/registry.py`): carga que nunca levanta
    exceção (falha vira `RegistryError` auditável e o run segue sem metodologia
    externa), conferência de hash a cada carga, kill switch granular (id, nome
    ou categoria) e `summary()` compacto para o menu do Supervisor — com
    **rodízio por categoria**, de modo que nenhuma categoria seja empurrada
    para fora do teto de caracteres.
  - **Seletor determinístico** (`pentagent/skills/selector.py`, política v1):
    no máximo 3 skills por passo, pedido explícito do Supervisor com prioridade,
    defaults declarados por fase, relevância por termo com vocabulário fechado
    (`MIN_SCORE = 4.0`) e desempate por fase. Tudo auditado com os **valores
    efetivos** do passo.
  - **Validador de compatibilidade** (`pentagent/skills/compat.py`): mapeia cada
    skill para ferramentas reais do catálogo; ferramenta citada sem
    correspondente vira `unmapped_tools` reportado na auditoria — o agente
    **não inventa** ferramenta nem relaxa risco para operacionalizar a skill.
  - **Contexto delimitado** (`pentagent/skills/context.py`): bloco
    `<<<UNTRUSTED-TOOL-OUTPUT:BEGIN source=skill:<id> ... END>>>` com preâmbulo
    consultivo, regra de sistema (`SKILL_SYSTEM_RULE`), caps de tamanho
    (4000/skill, 12000/passo) e scan determinístico de padrões de manipulação
    (`skills scan`).
  - **CLI** `skills list/show/verify/select/context/scan/import` e flags
    `run --skills off|on --skills-dir --disable-skill --max-skills` (default
    **off** = comportamento legado byte a byte).
  - **Auditoria**: eventos `skills_loaded` (com `ref`/`commit` pinados e erros),
    `skills_selected`, `skills_injection_scan` e `skills_error`.
  - **Documentação**: `docs/SKILLS.md` (como adicionar/atualizar/desabilitar/
    auditar, política do seletor, compatibilidade, modelo de segurança).
  - **Normalização de fim de linha no catálogo**: o `sha256` pinado no
    manifesto é calculado sobre o corpo **canônico** (LF, sem BOM, sem espaço
    nas pontas), inclusive para as skills **sem frontmatter** — nas quais o
    corpo é o arquivo inteiro. Sem isso, um checkout com CRLF (Windows, onde
    `* text=auto` converte os `SKILL.md`) marcaria as 14 skills como
    `hash_divergente` e o agente ficaria sem metodologia externa. Além da
    normalização, `.gitattributes` fixa `eol=lf` para
    `pentagent/skills/vendor/**`, mantendo o catálogo byte a byte igual em
    qualquer sistema.
  - **Título**: derivado do `title` do frontmatter → **H1 de topo** do corpo
    (limpando o prefixo `SKILL:` de parte das fontes) → primeira frase da
    descrição → nome da pasta humanizado; um `#` no meio do arquivo nunca é
    usado como título.
  - **Testes**: `tests/test_p44_skills.py` (31 testes, offline, sem LLM),
    incluindo regressão de checkout CRLF. Suíte total: **898 testes**.

- **`docs/PROMPT-DOCUMENTACAO.md` — prompt para gerar a documentação completa**
  do projeto: prompt pronto para copiar e colar, com o **contexto técnico
  verificado** do sistema (invariante "a IA nunca é a autoridade", 4 papéis de
  LLM, loop e stall guard, camada de segurança, catálogo de ferramentas,
  artefatos por run, CLI, pacotes, subsistemas `eval`/`benchmarks`/`lab`/
  `engagements`) e a instrução de ler o código antes de escrever. Inclui regra
  explícita de **curadoria** (consolidar ~55 itens candidatos em ~20 documentos,
  descartar o inaplicável e justificar), tabela de consolidação item → documento,
  marcações de honestidade (`[VALIDADO]` / `[IMPLEMENTADO]` / `[PLANEJADO]` /
  `[A CONFIRMAR]`), convenções de saída (Mermaid, formato de ADR, cabeçalho
  padrão) e ordem de entrega por prioridade. Complementa
  `docs/PROMPT-ARQUITETURA.md` (que pede apenas os diagramas).

- **`benchmarks/` versionado — descritores de alvo/desafio prontos para uso**:
  o diretório era citado por 4 documentos (`README.md`, `eval/README.md`,
  `docs/COMO-USAR.md`, `docs/REVISAO-CLAUDE-FASE15.md`) mas **não existia**, logo
  os comandos documentados (`--suite-file benchmarks/alvos.yaml`,
  `--xben-file benchmarks/xben.yaml`) falhavam por **arquivo ausente**. Agora há
  `benchmarks/README.md` (schema do descritor + regra de scoring),
  `benchmarks/xben.yaml` (formato XBEN com **um desafio rodável offline** contra o
  lab embutido + template comentado de desafio real) e `benchmarks/alvos.yaml`
  (alvos próprios). Ambos validados com `--models mock` (sucesso 1/1, cobertura
  100%, FP 0%): `eval/results/eval_xben-template_20261014-113442.*` e
  `eval/results/eval_alvos-exemplo_20261014-113447.*`. Os descritores XBEN
  **reais** (compose + flag oficial) continuam ausentes — o XBEN real segue
  **não executado**.

- **Fase 15 — harness FORA do lab embutido** (alvos externos/internos reais,
  não só o lab): o harness de avaliação (`eval/`) deixa de ser exclusivo do lab
  embutido. Novos **tipos de alvo** em `eval/suites.py` (`Target`):
  - `url` — alvo **já em execução** (pentest externo/interno, container à
    parte) informado por URL: `python -m eval run --target https://alvo:8443
    --expect admin --models openai:gpt-4o --yes`;
  - `docker` — alvo que o **próprio harness sobe/derruba** via `docker run` ou
    `docker compose` (`eval/docker_target.py`), com flag injetada por variável
    de ambiente (`FLAG=...`), publicação de porta efêmera e espera de *health
    probe*;
  - descritores genéricos em YAML/JSON: `python -m eval run --suite-file
    alvos.yaml` (`load_suite_file`) — o harness percorre o **mesmo contrato**
    (`target_session(target)` → `base_url`) para lab, URL e Docker, sem editar
    código.
  Nenhum alvo antigo quebra (todos os campos novos têm default).
- **Fase 15 — benchmark XBEN (XBOW) com flag e medição de custo**
  (`eval/xben.py`): suite que converte cada desafio em um alvo com
  `flag: FLAG{...}` embutida (`expected=(flag,)`), de modo que o `coverage` do
  run vira **"flag capturada?"** e o sucesso é pontuado **por flag**.
  `load_xben_suite` lê o descritor (YAML/JSON; alvos `url` ou `compose`/`image`,
  `inject_flag_env` passa `FLAG=...` ao container); `extract_flags`/`parse_flag`
  reconhecem `FLAG{...}`; `summarize`/`summarize_per_model` devolvem
  resolvidos/acuracia/**custo** e **custo por desafio resolvido** (o análogo do
  "~$337 por 100 desafios" do Strix). `--xben-demo` entrega um caminho
  **offline** (lab embutido + playbook que "captura" a flag) para exercitar o
  mecanismo no CI **sem Docker nem rede**. O XBEN é usado como **medidor**
  (sucesso + tokens + custo por desafio), não como prova de capacidade — o
  benchmark está saturado para os modelos de 2026.
- **Fase 15 — medição de tokens e CUSTO por run** (`pentagent/pricing.py` +
  `pentagent/llm.py` + `pentagent/safety/audit.py` + `eval/harness.py`):
  - tabela de preços (`PRICING`, USD por 1M tokens, casamento exato → prefixo de
    modelo → default do provedor; locais custam **0**) e `estimate_cost`
    **determinístico** (tokens × preço), *fail-safe*: preço desconhecido → `0.0`;
  - `LLMClient` passa a guardar `last_usage` (`in`/`out`/`source`) a partir do
    `usage` do provedor (vocabulários OpenAI e Anthropic) ou, na ausência dele,
    por **estimativa de caracteres** — sempre **rotulada** (`provider` /
    `estimado` / `mock`), para que custo `0` por *não medição* nunca se confunda
    com custo `0` legítimo (modelo local);
  - a trilha de auditoria registra `tokens_in`/`tokens_out`/`cost_usd`/
    `usage_source` no evento `llm_call` (retrocompatível: a assinatura antiga
    continua válida);
  - métricas do harness estendidas: `success`/`success_rate`, `tokens_in`/
    `tokens_out`, `cost_usd`, `cost_per_run` e `usage_measured` (nº de chamadas
    com `usage` **real** do provedor), por run e por agregado de modelo;
  - o **dashboard** (`eval/dashboard.py`) ganha KPIs de **sucesso médio**,
    **tokens** e **custo total**, além de gráficos de tokens e custo por série.
- **Testes da Fase 15**: `tests/test_p15_pricing_usage.py` (15) cobrindo tabela
  de preços/`estimate_cost`/captura de `usage`/trilha; `tests/test_p15_xben_targets.py`
  (18) cobrindo parsing de flag, descritor XBEN, `target_session` genérico,
  alvo ad-hoc, `load_suite_file`, scoring XBEN, métricas de custo e o **demo
  XBEN ponta a ponta** (flag capturada → `success`, `coverage=1`, `FP=0`).
- **Fase 15 — P2.3: taxa de falso-positivo com amostra ROTULADA**
  (`eval/fp_sample.py` + `python -m eval fp-sample`): mede FP sobre uma amostra
  com **controle positivo** (alvo com defeito conhecido) e **controle negativo**
  (alvo benigno, `expected=()` → **qualquer** achado é FP por definição). O
  relatório (`fp_sample_*.md`) **sempre** imprime a linha `Amostra (n)` — nº de
  alvos (positivos + negativos), runs e achados — junto da taxa de FP, com nota
  de que amostras pequenas são **iniciais, não conclusivas**. Testes:
  `tests/test_p23_fp_sample.py` (6).
- **Fase 15 — medição de TEMPO por run e por etapa**: cada run registra a
  duração total e o tempo por etapa/chamada LLM (via `audit.jsonl`), de modo que
  o operador vê quanto tempo o pentest leva para **finalizar** e onde o tempo é
  gasto (útil para dimensionar orçamento e detectar latência de provedor).
- **Fase 15 — P3.1: rótulo `usage_source` no RELATÓRIO FINAL**: além da trilha
  de auditoria, o **relatório visível ao cliente/operador** passa a exibir a
  origem do custo (`provider`/`estimado`/`mock`), para que um `$0` no relatório
  não seja lido como "sem custo" quando na verdade é "**não medido**" (ex.:
  provedor mock ou preço desconhecido).
- **Fase 15 — P3.3: separação explícita "capacidade validada" × "capacidade
  real comprovada"**: README (nova seção) e `eval/README.md` deixam explícito
  que a suíte + provider `mock` + lab embutido provam **capacidade validada**
  (mecanismo ponta-a-ponta), enquanto um resultado com **provedor real** e/ou
  **XBEN real** (`--xben-file`) é o que evidencia **capacidade real comprovada**.
  O `--xben-demo` (1 desafio, 100% mock) e o lab **não** devem ser lidos como
  prova de descoberta de vulnerabilidade real.
- **Fase 15 — P2.2: validação do caminho Docker do harness** (`eval/docker_target.py`):
  o ciclo `subir → descobrir porta publicada → health probe → derrubar` foi
  validado nesta máquina (Docker Desktop 29.2.1 + Compose v5.0.2) nos **dois**
  modos — `docker run` (imagem local, porta efêmera descoberta, HTTP 200,
  container removido) e `docker compose` (`lab/docker-compose.yml` +
  `juice-shop`, porta 3000, HTTP 200 com título "OWASP Juice Shop", lab
  derrubado). Evidência versionada em
  `eval/results/docker_validation_20261013.md`. **Limitação registrada:**
  `container_up()` não emite `--entrypoint`, então imagem com ENTRYPOINT fixo
  (ex.: `pentagent:local`) não serve como alvo com `command=[...]`; a correção
  sugerida é um campo `entrypoint` em `DockerTargetSpec`. Os **desafios XBEN
  reais** (`--xben-file`) seguem **bloqueados**: não há descritor XBEN no
  repositório.
- **Fase 14 — P2.1 cliente MCP genérico** (`pentagent/tools/mcp_client.py`):
  consumidor de servidores **MCP** (Model Context Protocol) por `stdio` ou
  `http`, com descoberta de ferramentas (`discover_bindings`), registro
  namespaceado (`mcp__<servidor>__<tool>`) e nível de confiança por servidor
  (`safe`/`caution`). Fail-closed por padrão: só capacidades listadas em
  `safe_capabilities` entram como `SAFE`; o restante vira `CAUTION` e exige
  aprovação humana. A autorização reusa o `Guard`/`Scope` (parâmetros de alvo
  inferidos do schema são validados contra o escopo) e toda chamada é auditada;
  segredos (`token`/`secret`/`apikey`/…) não são ecoados nem persistidos. Testes:
  `tests/test_p2_mcp_client.py`.
- **Fase 14 — P2.3 viewer web local** (`pentagent/reporting/viewer.py`):
  servidor HTTP **read-only** para navegar runs (`runs/<id>/`): índice com os
  runs mais recentes, resumo por run (modo, alvos, fases, achados por
  severidade, tempo) e endpoints JSON. **Fail-closed**: bind recusado fora de
  loopback (`is_loopback`), run-id validado contra travessia de caminho
  (`ViewerError`) e HTML sempre escapado. Testes: `tests/test_p2_viewer.py`.
- **Fase 14 — P2.4 escopo derivado do diff de CI/CD**
  (`pentagent/engagements/ci_scope.py`): a partir da lista de arquivos alterados
  (`read_changed_files`) e de um mapa de rotas (`routes.yaml`, por regex de
  arquivo), deriva apenas os alvos afetados (`build_ci_scope`), filtrando pelos
  métodos seguros (`SAFE_METHODS`), pelo escopo autorizado e por `max_risk`
  (`safe` default — *nunca* aprova `CAUTION` sozinho no CI). Grava
  `ci_scope.json` (`write_ci_scope`), registra a mudança de escopo na auditoria
  (`record_scope_change`) e converte para `Scope` (`ci_scope_to_scope`). Testes:
  `tests/test_p2_ci_scope.py`.
- **Fase 14 — P5 modo Reteste** (`pentagent/retest/`): reexecuta os achados de
  um **laudo anterior** e decide, por achado, entre `persiste`, `corrigido` ou
  `inconclusivo`. `report_parser.py` lê laudos Markdown/JSON tolerando variações
  de rótulo/severidade e avalia **suficiência** (sem reprodução inequívoca o
  caso é inconclusivo, nunca “corrigido” por omissão); `cases.py` monta o passo
  tipado (URL absoluta, host, ferramenta e parâmetros); `scope.py` aplica
  allowlist/denylist (denylist vence); `runner.py` orquestra com `Guard`,
  política de risco por severidade (`safe`→auto, `caution`→ask/never,
  `blocked`→never), executor injetável e persistência de `report.md` +
  `results.json` (`schema pentagent.retest-run/1`). Testes:
  `tests/test_p5_retest.py`, `tests/test_cli_phase14.py`.
- **CLI da Fase 14** (`pentagent/cli.py`): novos subcomandos que apenas
  orquestram os módulos acima, sem lógica de segurança própria.
  - `pentagent viewer --list [--json]` / `pentagent viewer --run-id <id>
    [--json]` / `pentagent viewer --serve [--host loopback] [--port 8787]`
    (P2.3).
  - `pentagent ci --changed-files <arquivo> --routes <routes.yaml>
    --scope <alvo> [--max-risk safe|caution] [--run-dir <dir>] [--json]`
    (P2.4).
  - `pentagent retest --prior <laudo> [--scope|--scope-file] [--execute]
    [--yes|--caution-policy auto|ask|never] [--allow-discovery] [--json]`
    (P5) — sem `--execute` nada roda (modo plano, passos inconclusivos) e o
    código de saída é **1** quando algum achado **persiste** (gate de CI).
  - `pentagent mcp-servers list [--config <arquivo>] [--json]` (P2.1) — lista
    os servidores MCP configurados **sem abrir conexão** (fail-closed em
    config inválida).
- **Fase 13 — ferramentas de mercado e wordlists externas**: enumeração de
  conteúdo com **`dirsearch`** e **`feroxbuster`** (ambos free) como `ToolSpec`
  tipadas — `dirsearch_run` e `feroxbuster_run` (risco `SAFE`, pegada
  `moderate`), com builders que geram comandos determinísticos e parsers
  tolerantes (`parse_dirsearch`, `parse_feroxbuster`). Aliases `dirsearch` e
  `feroxbuster` resolvem para os nomes canônicos.
- **Wordlists externas (SecLists)**: variável `PENTAGENT_WORDLISTS_DIR` resolve
  nomes de wordlist dentro de uma raiz autorizada; o parâmetro `wordlist`
  (novo em `dir_fuzz`, `dirsearch_run` e `feroxbuster_run`) aceita nome ou
  caminho direto. Validações: bloqueio de metacaracteres de shell, contenção
  contra *path traversal* (`realpath`) e `ToolValidationError` em falha.
- **Escopo ciente de wordlists**: em `pentagent/safety/scope.py`, o valor do
  argumento de wordlist (`-w`/`--wordlist`/`--wordlists`/`--wordlist-path`) é
  removido do texto antes da extração de hosts (`URL_ONLY_SCOPE_TOOLS` +
  `_WORDLIST_ARG_RE`), evitando falso positivo de "fora do escopo" em nomes de
  arquivo como `common.txt`, sem relaxar a checagem de URL/IP/domínio.
- **`dir_fuzz` nativo reforçado**: `dirfuzz(base_url, ..., wordlist=None)` funde
  a wordlist embutida com a externa (dedup preservando a ordem); `_run_dirfuzz`
  extrai `--wordlist "..."` do comando e o repassa.
- **Testes**: `tests/test_tools_market.py` (30 testes) cobrindo resolução/carga
  de wordlist, rejeição de injeção e de fuga de raiz, builders/parsers
  (dirsearch, feroxbuster e dir_fuzz) e escopo/guard/aliases. Suíte total: **276
  testes**.
- **Documentação**: `docs/FERRAMENTAS-MERCADO.md` (uso das ferramentas de mercado
  e wordlists externas) e `docs/REVISAO-CLAUDE.md` (prompt pronto para revisão
  crítica do projeto por outra IA).
- **Infra de qualidade e CI**: workflow único do GitHub Actions
  (`.github/workflows/ci.yml`) com job de lint (ruff) + matriz de testes
  (Python 3.10–3.13), cobertura mínima de 75% e artefato `coverage.xml`;
  `pyproject.toml` com configuração de ruff/pytest/coverage; `Makefile`
  (`install`, `test`, `lint`, `cov`, `demo`, `lab`, `verify`, `clean`).
- **Imagem Docker**: `Dockerfile` (base `python:3.12-slim`, usuário sem
  privilégios, diretórios `runs/artifacts/engagements` graváveis) e
  `.dockerignore` que mantém `.env`, bancos, `runs/` e artefatos **fora** da imagem.
- **Dependências reproduzíveis**: `requirements.txt` com versões fixadas (`==`)
  e `requirements-dev.txt` (runtime + `pytest`, `pytest-cov`, `ruff`).
- **Documentação**: `docs/MODELOS.md` (provedores, modelos, roteamento por
  papel e custos), `CONTRIBUTING.md`, `SECURITY.md` e este `CHANGELOG.md`.

### Alterado

- README e `eval/README.md` passam a documentar o subcomando `fp-sample`
  (amostra rotulada de FP) e a seção **capacidade validada × real comprovada**
  (P3.3); badges e contagem de testes atualizados (**862**).
- **Fase 15 — P3.2: gate de cobertura nos módulos de segurança**: o CI sobe o
  piso global de `--cov-fail-under` de 75% para **80%** e adiciona um passo
  dedicado (py3.12) exigindo **≥ 98%** em `pentagent/safety/guard.py` e
  `pentagent/safety/scope.py` (hoje em **100%** de statements+branch, via
  `tests/test_p32_guard_scope_coverage.py`, 23 testes).
- README, `eval/README.md` e roadmap atualizados para a **Fase 15**: harness
  fora do lab (alvos externos por URL, Docker `run`/`compose` e `--suite-file`),
  benchmark XBEN por flag, métricas de sucesso/tokens/custo e novos exemplos de
  `python -m eval`. Contagem de testes **787 → 820 → 862** (badge e seções de
  testes; inclui o gate de cobertura P3.2, a amostra rotulada de FP P2.3 e a
  medição de tempo por run/etapa); `ruff check .` limpo.
- Limpeza de lint: **31 avisos do ruff** (`E9`/`F`) zerados, incluindo imports
  não usados em `pentagent/`, `eval/` e `tests/`. As reexportações públicas de
  `pentagent.tools.base` (`parse_output`, `build_command`,
  `ToolValidationError`) foram preservadas de forma explícita (`X as X`), sem
  quebrar consumidores como o `orchestrator`.
- `scripts/install.sh` passou a instalar `requirements-dev.txt` (runtime + dev),
  permitindo rodar a suíte logo após a instalação.
- README, `docs/COMO-USAR.md` e `docs/ESTRUTURA.md` atualizados para a Fase 13
  (ferramentas de mercado, `PENTAGENT_WORDLISTS_DIR`, contagem de testes
  246 → 276 e roadmap).
- README e CHANGELOG atualizados para a Fase 14 (P2.1/P2.3/P2.4 e P5), com os
  novos subcomandos de CLI documentados e a contagem de testes 635 → **787**
  (badge e seções de testes). `ruff check .` limpo (3 avisos `F541`/`F401`
  corrigidos em `pentagent/retest/`).

### Corrigido

- **Skills externas — cinco defeitos achados na revisão da integração** (todos
  com teste de regressão em `tests/test_p44_skills.py`):
  - **Proveniência não auditada** (`pentagent/orchestrator.py`): o evento
    `skills_loaded` escrevia um campo `tag` que não existia no registro da
    fonte — o pin real (`ref`, ex.: `v0.3.0`) nunca era gravado, e a trilha não
    permitia provar *qual* revisão do repositório externo orientou o run. Agora
    o evento grava `ref` (pin real do manifesto).
  - **Política default no lugar do valor efetivo**
    (`pentagent/skills/selector.py`): `SkillSelection.as_event()` reportava as constantes
    `MAX_SKILLS` (3) e `MIN_SCORE`, ignorando o teto vindo de `--max-skills`. O
    evento de seleção informava um corte que não era o aplicado ao passo. Agora
    `max_skills`/`min_score` efetivos são campos da seleção e aparecem na
    auditoria (e no `skills select --json`).
  - **Categoria inteira sumia do resumo** (`pentagent/skills/registry.py`):
    `summary()` ordenava por id (alfabético) e aplicava o teto de 2400 chars;
    com 5 categorias, `web/*` era empurrada para fora e **nenhuma** skill de
    web aparecia no menu do Supervisor — que, sem ver a categoria, nunca pedia
    apoio nela. Ordenação agora é **rodízio por categoria** (determinístico),
    garantindo que toda categoria apareça antes de qualquer outra repetir.
  - **Guard de compatibilidade furado em dois caminhos**
    (`pentagent/skills/selector.py`): a checagem de compatibilidade só existia
    no pedido explícito por id. Uma skill que exigia ferramenta ausente do
    catálogo voltava a ser injetada pelo caminho de **relevância por termo** ou
    pelo pedido por **categoria**: com um Registry carregado sobre um catálogo
    estreito (`tools=["nmap_scan"]`), a metodologia de SQLi continuava entrando
    no prompt mesmo sem `sqlmap_run` disponível. A compatibilidade passou a ser
    pré-requisito de **todos** os caminhos, com o motivo em `skipped`.
  - **Título da skill vinha de um H1 interno** (`pentagent/skills/importer.py`):
    o rótulo de uma skill sem frontmatter era o **primeiro H1 de qualquer lugar
    do arquivo**, e não o título do topo. A skill de JWT (que abre com
    `## Overview`) aparecia no menu do Supervisor como
    "Android — check SharedPreferences", um `#` de **seção** no meio do
    documento — rótulo enganoso justamente no menu que orienta a escolha de
    apoio metodológico. O título agora é derivado nesta ordem: `title` do
    frontmatter → H1 de **topo** (limpando o prefixo `SKILL:`) → primeira frase
    da descrição → nome humanizado (`offensive-jwt` → `Offensive Jwt`). O
    catálogo foi reimportado do **mesmo pin** e os `sha256` dos corpos ficaram
    **idênticos** (mudou só metadado de apresentação). Testes de regressão:
    `test_titulo_nao_vem_de_h1_de_secao_no_meio_do_corpo`,
    `test_titulo_h1_de_topo_e_limpo_do_prefixo_skill`,
    `test_titulo_cai_para_o_nome_quando_nao_ha_titulo_nem_descricao`,
    `test_titulos_do_vendor_pinado_nao_sao_heading_interno`.

- **Referências inconsistentes ao descritor de alvos**: `eval/run.py` citava
  `benchmarks/targets.yaml` (inexistente) e `docs/COMO-USAR.md` /
  `docs/REVISAO-CLAUDE-FASE15.md` citavam `alvos.yaml` sem o diretório — todos
  alinhados para `benchmarks/alvos.yaml`, que agora existe.

- **Tempo do run somava execuções anteriores do mesmo diretório**
  (`pentagent/reporting/timing.py`): o `audit.jsonl` é *append-only* e alguns
  diretórios são reutilizados (o `demo-mock` tem id fixo), então
  `max(ts) - min(ts)` sobre o arquivo inteiro media o **tempo de vida do
  arquivo**, não o do run — já observado como **141 h** num demo que levou
  segundos, com comandos antigos contados duas vezes na seção "Ganho de
  Eficiência". Agora a janela é delimitada pelo **último par `lifecycle`**
  ("run criado" → "run finalizado", com *fallback* para min/max quando a
  trilha não traz ciclo de vida) e os eventos fora da janela são descartados.
  A seção também passa a avisar que o fator não deve ser citado em runs
  sub-segundo (demo/mock, sem trabalho real). Testes:
  `tests/test_p4_timing.py` (26). Suíte total: **867 testes**.

- **Demo XBEN offline pontuava 0/1 com 100% de FP** (`eval/xben.py`):
  `demo_playbook` anexava o achado da flag com papel `executor`, mas o
  `MockClient` roteia por papel — a entrada era consumida pelo **executor** no
  meio do loop e nunca chegava ao sintetizador, então a flag não virava
  `finding` (o harness via 0 detectados e contava as demais saídas como FP).
  Agora o achado usa o papel **`synth`** (único consumido pelo sintetizador) e a
  lista de achados do lab é substituída por um **único** achado (a flag),
  evitando FP espúrio — o demo passa a reportar **sucesso = sim, cobertura =
  100%, FP = 0%**. Testes: `tests/test_p15_xben_targets.py`
  (`test_demo_suite_e_playbook_offline`, `test_demo_xben_e2e_offline`).

## [0.1.0] — 2026-10-08

Primeira versão funcional: pipeline completo de agente de pentest com controle
determinístico (fases 1 a 12 do ROADMAP). Fase 0 (base de VPS/CI) foi concluída
junto com esta entrega.

### Adicionado

- **Núcleo do agente**: orquestrador com 5 fases (`recon`, `enumerate`, `test`,
  `exploit`, `verify`), loop passo a passo, stop conditions e **stall guard**
  (controller determinístico assume após 3 decisões sem progresso).
- **Guardrails**: escopo obrigatório por allowlist (`safety/scope.py`), guard de
  risco `SAFE`/`CAUTION`/`BLOCKED` (`safety/guard.py`), kill switch por
  `kill.flag` e trilha de auditoria (`audit.jsonl` + `transcript.log`).
- **HITL**: aprovação humana por comando (`interactive`/`auto`) e gates de
  validação por etapa (`--hitl-steps off|phase|item`).
- **Roteamento de modelo por papel** (Fase 1): `config/roles.yaml`
  (supervisor/executor/synth/verifier) com precedência por variáveis de ambiente.
- **Verifier independente** (Fase 2): validação de achados com evidência pareada
  (baseline vs. exploit) e taxa de false positive.
- **Camada de ferramentas tipadas** (Fase 3): `ToolSpec` com schema, validação,
  `build_command` e parsers — `http_probe`, `dirfuzz`, `http_request`, `nmap`,
  `sqlmap`, `auth_login`, `browser`, `search_exploit` etc.
- **Memória estruturada** (Fase 4): grafo do alvo (`TargetGraph`) com ativos,
  portas, endpoints, credenciais, sessões, vulnerabilidades e arestas.
- **RAG + MITRE** (Fase 5): índice BM25 **offline** (`search_exploit`) e
  mapeamento achado → técnica ATT&CK / kill-chain.
- **Auth/sessão + browser** (Fase 6): login, reuso de sessão e navegação em SPAs.
- **MCP server** (Fase 7): `pentagent mcp --transport stdio|http`, tools
  `start_run`, `get_report`, `list_findings`, `kill_run`, `list_runs`.
- **Harness de avaliação** (Fase 8): `python -m eval run --suite web --models ...`
  com cobertura, taxa de FP, passos, tempo e nº de chamadas LLM.
- **Tipos de pentest + checklist modelo** (Fase 10): `web`, `api`, `mobile`,
  `ai`, `infra` com checklists OWASP/PTES/MITRE e escopo estruturado
  (allowlist + denylist).
- **Engajamento, pegada e detecção** (Fase 11): `EngagementStore` (SQLite,
  credenciais só como hash), nível de ruído por ferramenta e geração
  determinística de regras Sigma / Splunk SPL / KQL.
- **Tipos customizados, edição de checklist e binários** (Fase 12):
  `types list|show|new|validate|add-item|rm-item`, perfil `binary` e ferramentas
  `bin_info`, `bin_strings`, `bin_symbols`, `bin_disasm`, `bin_harden`,
  `bin_hash` com allowlist de artefatos (`PENTAGENT_ARTIFACTS_DIR`).
- **Provedores LLM**: OpenAI, OpenRouter, Groq, Ollama, LM Studio, Anthropic
  (direto) e `mock` (determinístico, offline, usado no CI).

### Testes

- 246 testes (`python -m pytest -q`), **todos verdes**, com cobertura global de
  ~77% (com *branch coverage*) sobre `pentagent/`.
