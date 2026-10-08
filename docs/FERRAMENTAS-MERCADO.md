# FERRAMENTAS DE MERCADO E WORDLISTS (Fase 13)

Como o PentAgent usa as ferramentas de enumeração de conteúdo mais populares do
mercado **livre** — `dirsearch` e `feroxbuster` — e como apontar para
**wordlists externas** (ex.: SecLists) de forma segura.

Complementa a tabela de [ferramentas do Executor](../README.md#ferramentas-disponíveis-para-o-executor)
e o capítulo de uso em [COMO-USAR.md](COMO-USAR.md).

---

## 1. O que foi adicionado

| Ferramenta | Tipo | Risco | Pegada | O que faz |
|---|---|---|---|---|
| `dirsearch_run` | shell (`dirsearch`) | SAFE | moderate | enum de conteúdo web, saída `plain` parseada |
| `feroxbuster_run` | shell (`feroxbuster`) | SAFE | moderate | enum rápida (Rust), saída parseada |
| `dir_fuzz` (reforçado) | nativa (`httpx`) | SAFE | moderate | wordlist embutida **+** wordlist externa opcional |

Aliases aceitos pelo roteador: `dirsearch` → `dirsearch_run`, `feroxbuster` →
`feroxbuster_run`. Assim, tanto o nome curto quanto o canônico resolvem para o
mesmo `ToolSpec`.

As três ferramentas aceitam o parâmetro opcional **`wordlist`**:

```json
{"tool":"dirsearch_run","params":{"url":"http://ALVO","wordlist":"common.txt","extensions":"php,html","threads":20}}
{"tool":"feroxbuster_run","params":{"url":"http://ALVO","wordlist":"common.txt","threads":25}}
{"tool":"dir_fuzz","params":{"base":"http://ALVO","wordlist":"common.txt","threads":12}}
```

> As ferramentas **não** são instaladas pelo projeto: precisa haver
> `dirsearch`/`feroxbuster` no `PATH`. Se não houver, o agente continua
> funcionando com o `dir_fuzz` nativo (wordlist embutida).

---

## 2. Wordlists externas (`PENTAGENT_WORDLISTS_DIR`)

O parâmetro `wordlist` aceita **duas formas**:

1. **Nome de arquivo** — resolvido dentro da raiz autorizada apontada por
   `PENTAGENT_WORDLISTS_DIR`:

   ```bash
   export PENTAGENT_WORDLISTS_DIR=/opt/SecLists/Discovery/Web-Content

   # no parâmetro: wordlist="common.txt"
   # resolve para: /opt/SecLists/Discovery/Web-Content/common.txt
   ```

2. **Caminho direto** (absoluto ou relativo) — usado como está:

   ```json
   {"tool":"dir_fuzz","params":{"base":"http://ALVO","wordlist":"/opt/SecLists/Discovery/Web-Content/raft-medium-directories.txt"}}
   ```

Se `PENTAGENT_WORDLISTS_DIR` **não** estiver definida, apenas caminhos diretos
são aceitos (o projeto não tem wordlists de mercado embutidas).

### 2.1 Como clonar o SecLists (referência)

```bash
git clone --depth 1 https://github.com/danielmiessler/SecLists.git /opt/SecLists
export PENTAGENT_WORDLISTS_DIR=/opt/SecLists/Discovery/Web-Content
```

No **Windows** (PowerShell):

```powershell
$env:PENTAGENT_WORDLISTS_DIR = "C:\SecLists\Discovery\Web-Content"
```

### 2.2 Segurança embutida (validações)

Toda resolução de wordlist passa por validações em
`pentagent/tools/spec.py`:

- **Bloqueio de metacaractere de shell**: o padrão do parâmetro rejeita
  `; | & \` $ \n \r < >`, então não há injeção de comando via nome de wordlist.
- **Contenção em raiz autorizada**: quando `PENTAGENT_WORDLISTS_DIR` está
  definida, o caminho resolvido (via `os.path.realpath`) precisa ficar **dentro**
  dessa raiz. Tentativas de *path traversal* (`../`) são rejeitadas com
  `ToolValidationError`.
- **Escopo**: no `pentagent/safety/scope.py`, o **valor** do argumento de
  wordlist (`-w`/`--wordlist`/`--wordlists`/`--wordlist-path`) é **removido** do
  texto antes da extração de hosts. Isso evita falso positivo de "fora do
  escopo" quando o arquivo tem nome parecido com domínio (ex.: `common.txt`,
  `api-keys.txt`), **sem** relaxar a checagem de URL/IP/domínio no restante do
  comando.

---

## 3. Comandos gerados (builders)

O agente monta os comandos por você; estes são os formatos exatos:

```bash
# dirsearch_run
dirsearch -u "http://ALVO" --format=plain --no-color -q [-w "<wordlist absoluta>"] [-e php,html] [-t 20]

# feroxbuster_run
feroxbuster -u "http://ALVO" --no-state --quiet [-w "<wordlist absoluta>"] [-x php,html] [-t 25]

# dir_fuzz (nativa -> binário dirfuzz interno)
dirfuzz http://ALVO --threads 12 --wordlist "<wordlist absoluta>"
```

- `threads` (dirsearch: 1–50, padrão 20; feroxbuster: 1–50, padrão 25;
  dir_fuzz: 1–40, padrão 12).
- `extensions` (dirsearch/feroxbuster) aceita só `[A-Za-z0-9,]`, ex.: `php,html`.
- A wordlist é **sempre citada** (`"..."`) nos comandos de shell.

---

## 4. Saída parseada

Parsers tolerantes (não quebram com saída suja):

- `parse_dirsearch` → linhas no formato `200 - 123B - /admin/` (ou
  `... -> /redir`). Retorna `{found:[{status,size,path}], count}`.
- `parse_feroxbuster` → linhas `200 GET 12l 34w 56c http://...`. Retorna
  `{found:[{status,url}], count}`.
- `dir_fuzz` mantém o formato nativo `{found:[...], count}`.

---

## 5. Uso no fluxo (checklist)

1. Instale as ferramentas: `dirsearch` e `feroxbuster` (opcional).
2. Clone uma wordlist (SecLists) e exporte `PENTAGENT_WORDLISTS_DIR`.
3. Só teste contra **alvos autorizados** no escopo do engajamento.
4. Deixe o Executor escolher (ou proponha o `tool` + `params` explícitos).
5. Revise a pegada: as três ferramentas são **moderate** (visíveis nos logs do
   alvo/WAF).
6. Lembre: `dirsearch_run`/`feroxbuster_run` exigem URL no escopo e o binário
   no `PATH`; sem isso, o `dir_fuzz` nativo continua disponível.
