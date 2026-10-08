# Deploy — VPS e qualquer outra máquina

Passo a passo para instalar e rodar o AI-Driven PentAgent em **Linux/VPS**,
**Windows**, **macOS** ou **Docker**. O agente é uma CLI Python; a diferença
entre as plataformas é só como você instala dependências e sobe o processo.

> ⚠️ **Autorização.** O escopo padrão é apenas `127.0.0.1` / `localhost`.
> Só adicione alvos externos com autorização explícita e documentada.
> (Brasil: Lei nº 12.737/2012, art. 154-A do CP.)

---

## 0. Requisitos

O agente em si é leve. O dimensionamento depende de **onde o LLM roda**.

**Modo A — LLM via API (recomendado p/ VPS sem GPU):**

| Recurso | Mínimo | Recomendado |
|---|---|---|
| SO | Ubuntu 22.04/24.04 LTS, Debian 12, Win 10+, macOS 12+ | idem |
| Python | 3.10+ | 3.12 |
| vCPU | 1 | 2 |
| RAM | 1 GB | 2 GB |
| Disco | 5 GB | 10–20 GB |
| Rede | saída HTTPS para o provedor | idem |
| Portas de entrada | nenhuma (além do SSH) | idem |

**Modo B — Ollama local na própria máquina:**

| Modelo | RAM | Observação |
|---|---|---|
| `llama3.2` 3B (Q4) | ~4 GB (folga 8 GB) | só smoke test |
| 7–8B | 8 GB | viável em CPU, lento |
| 27B (Qwen3.8) | 16–24 GB **ou** GPU | qualidade real |

**Impacto por fase do roadmap** (ver `ROADMAP.md`):
Fase 6 (browser) +~150 MB; Fase 5 (RAG) +~1 GB; Modo B soma 2–20 GB.

Checagem rápida (Linux): `nproc && free -h && df -h / && python3 --version`

---

## 1. Obter o código

**Via Git** (se versionado):

```bash
git clone <URL-DO-SEU-REPO> AI-Driven_PentAgent
cd AI-Driven_PentAgent
```

**Sem Git** — copie a pasta para a máquina de destino:
- Windows → Linux/VPS: `scp -r /c/Users/inacio/Documents/AI-Driven_PentAgent usuario@IP:~/`
- Entre máquinas locais: use seu meio preferido (zip, rsync).

> Não copie `runs/`, `.env`, `lab/__pycache__`, `lab/lab.db` nem `lab/files/`
> (são gerados em execução).

---

## 2. Instalação por sistema

### 2A. Linux / VPS (Ubuntu/Debian)

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip git curl nmap

cd AI-Driven_PentAgent
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Atalho: o script `scripts/install.sh` faz os passos de dependências + venv:

```bash
bash scripts/install.sh
```

### 2B. Windows (PowerShell)

```powershell
# Python 3.10+ e Nmap instalados (ex.: winget install Python.Python.3.12)
# winget install Insecure.Nmap
cd C:\Users\inacio\Documents\AI-Driven_PentAgent
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Em Windows, prefira `nmap -Pn -sT` (SYN scan exige Npcap/admin).

### 2C. macOS

```bash
brew install python nmap
cd AI-Driven_PentAgent
python3 -m venv .venv && source .venv/bin/activate
python -m pip install -r requirements.txt
```

### 2D. Docker (opcional)

O agente é CLI, então roda em um contêiner Python slim. Alternativa de
laboratório: `cd lab && docker compose up` (Juice Shop na porta 3000).
Para empacotar o próprio agente, crie um `Dockerfile` (planejado) e rode:

```bash
docker run --rm -it --network host -v "$PWD/runs:/app/runs" pentagent:local \
  python -m pentagent run --target http://127.0.0.1:8008 --mode auto
```

> Em Docker, um alvo em `localhost` **dentro do processo** não é o host.
> Use `--network host` (Linux) ou o hostname do serviço.

---

## 3. Configurar o provedor de LLM

O projeto **não é preso a um provedor**. Basta um endpoint compatível com a
API OpenAI (OpenRouter, OpenAI, Groq, Ollama, LM Studio) **ou** a Anthropic.

### 3A. Testar sem custo (sem chave paga)

- **Ollama local** (3B, abaixo) — grátis, sem chave; ideal para começar.
- **OpenRouter** — modelos com tier gratuito.
- **Google AI Studio (Gemini)** / **Groq** — tiers gratuitos, OpenAI-compatible.

> Sobre usar uma conta de app/chat (ex.: HackerAI) como backend: **não sei** se
> a plataforma expõe chave de API plugável — confirme em
> <https://help.hackerai.co>. Em geral, assinatura de app ≠ acesso à API.

### 3B. Via API (recomendado p/ VPS)

```bash
cp .env.example .env
nano .env        # preencha a chave, ex.: OPENROUTER_API_KEY=sk-or-xxxx
chmod 600 .env   # contém segredo
```

### 3C. Ollama local

```bash
curl -fsSL https://ollama.com/install.sh | sh   # Linux
ollama pull llama3.2
ollama serve &
curl -s http://127.0.0.1:11434/api/tags | head -c 200
```

O cliente usa `http://localhost:11434/v1` automaticamente (sem chave).

### 3D. Migrar para Claude (quando adquirir)

O suporte à Anthropic já está em `llm.py`. Migração é configuração:

1. Gere a chave em <https://console.anthropic.com> (assinatura Pro/Max **≠**
   acesso à API — a API é cobrada por token).
2. `.env`: `ANTHROPIC_API_KEY=sk-ant-xxxx`
3. Rode: `--provider anthropic --model claude-sonnet-5.5`
4. Roteamento por papel (Fase 1 — ver `config/roles.example.yaml`).

---

## 4. Rodar o agente

```bash
# ative o venv: source .venv/bin/activate  (Windows: .\.venv\Scripts\Activate.ps1)
```

**a) Validação (sem chave, sem rede externa):**

```bash
python -m pentagent demo        # gera runs/demo-mock/report.md
```

**b) Lab vulnerável local** (`http://127.0.0.1:8008`):

```bash
python -m pentagent lab         # Ctrl+C encerra
# ou em background: bash scripts/run-lab.sh
```

**c) Pentest contra o lab, com modelo:**

```bash
# via API
python -m pentagent run --target http://127.0.0.1:8008 \
  --provider openrouter --model deepseek/deepseek-v4.1-flash --mode auto --max-steps 8

# via Ollama local
python -m pentagent run --target http://127.0.0.1:8008 \
  --provider ollama --model llama3.2 --mode auto --max-steps 8
```

**d) Relatório de um run:**

```bash
python -m pentagent report --run-dir runs/<run_id>
```

Artefatos em `runs/<run_id>/`: `report.md`, `state.json`, `audit.jsonl`,
`transcript.log`.

### Flags principais de `run`

| Flag | Descrição |
|---|---|
| `--target` | alvo autorizado (repetível); entra no escopo |
| `--scope` | allowlist extra (IP, CIDR, domínio), separada por vírgula |
| `--mode` | `interactive` (HITL), `auto` (SAFE automático), `dry` (plano) |
| `--max-steps` | limite de passos (default 25) |
| `--yes` | auto-aprova CAUTION (use com critério) |
| `--focus-phase` | restringe a fase (recon/enumerate/test/exploit/verify) |
| `--timeout` | timeout por comando em segundos (default 90) |

---

## 5. Rodar 24/7 em VPS (systemd)

Unit pronta em `scripts/pentagent-lab.service`. Instalação:

```bash
sudo cp scripts/pentagent-lab.service /etc/systemd/system/
# ajuste User e WorkingDirectory se necessário (edit)
sudo systemctl daemon-reload
sudo systemctl enable --now pentagent-lab
sudo systemctl status pentagent-lab --no-pager
```

Para um run contínuo, troque o `ExecStart` para:

```
ExecStart=/home/pentest/AI-Driven_PentAgent/.venv/bin/python -m pentagent run \
  --target http://127.0.0.1:8008 --provider openrouter \
  --model deepseek/deepseek-v4.1-flash --mode auto --max-steps 25
```

> Em `--mode auto` só `SAFE` roda sozinho; `CAUTION` (sqlmap, hydra, nmap -sS)
> travaria um serviço sem TTY. Para automação real, use ferramentas nativas
> (`http_probe`, `dirfuzz`) e `nmap -Pn -sT`.

Alternativa sem systemd: `tmux new -s pentagent` (desanexar: `Ctrl+B`, `D`).

---

## 6. Segurança e operação

- **Usuário dedicado não-root** — o agente nunca deve rodar como root.
- **`.env` com `chmod 600`**, nunca versionado (já no `.gitignore`).
- **Firewall** fechado, exceto SSH. O agente não abre porta de escuta.
- **Kill switch** — `touch runs/<run_id>/kill.flag` para o loop no próximo passo.
- **Backup da auditoria** — `rsync -av runs/ usuario@host:/backups/pentagent/`.
- **Rotação de segredos** — troque a chave se suspeitar de vazamento.

---

## 7. Atualizar o deploy

```bash
cd ~/AI-Driven_PentAgent
git pull
source .venv/bin/activate && pip install -r requirements.txt
sudo systemctl restart pentagent-lab      # se usar systemd
```

---

## 8. Solução de problemas

| Sintoma | Causa provável | Ação |
|---|---|---|
| `python: command not found` | venv não ativada | ative o venv |
| `Connection refused` no Ollama | `ollama serve` não roda | `ollama serve &` |
| run termina sem histórico | modelo pequeno repetindo `update_findings` | já mitigado pelo **stall guard**; use modelo maior |
| `nmap` pede root / falha | SYN scan precisa privilégio | use `nmap -Pn -sT` (SAFE) |
| comando bloqueado "alvo fora do escopo" | alvo não está na allowlist | ajuste `--target`/`--scope` |
| serviço systemd em `activating` | HITL aguardando aprovação sem TTY | `--mode auto` + ferramentas SAFE |
| `No module named pentagent` | fora da raiz do projeto | `cd` para a raiz e rode de lá |

---

## 9. Checklist rápido (TL;DR)

**Linux/VPS:**

```bash
sudo apt update && sudo apt install -y python3 python3-venv python3-pip git curl nmap
git clone <REPO> AI-Driven_PentAgent && cd AI-Driven_PentAgent
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env && chmod 600 .env && nano .env   # chave do provedor
python -m pentagent demo                               # valida
python -m pentagent lab &                              # sobe o lab
python -m pentagent run --target http://127.0.0.1:8008 --mode auto --max-steps 8
```

**Windows (PowerShell):**

```powershell
cd C:\Users\inacio\Documents\AI-Driven_PentAgent
python -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m pentagent demo
python -m pentagent lab          # em outra janela
python -m pentagent run --target http://127.0.0.1:8008 --mode auto --max-steps 8
```

Pronto: agente operacional, escopo restrito ao laboratório e auditoria em `runs/`.
