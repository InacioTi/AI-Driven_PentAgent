# Contribuindo com o AI-Driven PentAgent

Obrigado pelo interesse! Este projeto é um agente de pentest **com controle
humano obrigatório**; qualquer contribuição deve preservar as garantias de
segurança (escopo, guard, auditoria, HITL).

> Antes de tudo: leia o [SECURITY.md](SECURITY.md). Não abra issue/PR com dados
> reais de cliente, credenciais, alvos de terceiros ou PoC que ataque sistemas
> sem autorização.

---

## 1. Preparar o ambiente

Requisitos: **Python 3.10+**, `git` e `make` (opcional). Para rodar o lab:
`nmap` (opcional) e Docker (opcional, para o Juice Shop).

```bash
git clone https://github.com/InacioTi/AI-Driven_PentAgent.git
cd AI-Driven_PentAgent
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
python -m pip install -r requirements-dev.txt
```

Ou, em Linux/macOS, o script pronto:

```bash
bash scripts/install.sh            # cria .venv, instala deps e roda a demo
```

Sem chave de API você já consegue desenvolver: o provider **`mock`** é
determinístico e cobre o pipeline inteiro **offline** (é o mesmo provider usado
no CI).

---

## 2. Rodar testes e lint

```bash
make verify                        # lint + testes + demo (recomendado antes do PR)

python -m pytest -q                # 246 testes
python -m ruff check .             # lint (E9/F) — precisa passar limpo
python -m pytest -q --cov=pentagent --cov-report=term-missing
```

Regras:

- **`ruff check .` precisa passar sem erros** (`select = ["E9", "F"]` no
  `pyproject.toml`). Não adicione `# noqa` sem justificar no PR.
- **Toda correção/feature nova entra com teste.** O critério mínimo do projeto é
  1 teste novo por mudança de comportamento.
- **A suíte não pode depender de rede externa.** Use `loopback` + provider
  `mock`; se precisar de alvo, use o lab embutido (`python -m pentagent lab`).
- **Cobertura não pode cair** abaixo do piso do CI (`--cov-fail-under=75`).

---

## 3. Testar ponta a ponta localmente

```bash
python -m pentagent demo                                  # E2E determinístico (mock, offline)
python -m pentagent lab &                                 # lab vulnerável em 127.0.0.1:8008
python -m pentagent run --target http://127.0.0.1:8008 --provider mock
python -m pentagent run --target http://127.0.0.1:8008 --provider ollama --model llama3.2
python -m pentagent report --run-dir runs/<run_id>
```

Use **sempre** alvos autorizados. O lab embutido e `127.0.0.1` são o ambiente
padrão de desenvolvimento.

---

## 4. Docker

```bash
docker build -t pentagent:local .
docker run --rm -it pentagent:local --help
docker run --rm -it --network host \
  -v "$PWD/runs:/app/runs" -v "$PWD/.env:/app/.env:ro" \
  pentagent:local run --target http://127.0.0.1:8008 --provider mock
```

A imagem roda como usuário sem privilégios e **não** inclui `.env`, bancos ou
`runs/` (ver `.dockerignore`). Não adicione segredos na imagem.

---

## 5. Como o CI funciona

`.github/workflows/ci.yml` roda em todo `push`/`PR` para `main`:

| Job | O que faz |
|---|---|
| `lint (ruff)` | `ruff check --output-format=github .` |
| `test (py3.10…3.13)` | `pytest --cov=pentagent --cov-fail-under=75` em 4 versões de Python |

Um PR só deve ser mesclado com **os dois jobs verdes**.

---

## 6. Padrão de commit

Mensagens curtas em português, no imperativo, com prefixo de tipo (Conventional
Commits, sem exigir tooling):

```
feat: fase 12 - tipos customizados e ferramentas de binario
fix: corrigir falso positivo de dominio em artefato local
docs: documentar provedores e modelos (docs/MODELOS.md)
test: cobrir parser de saida do sqlmap
chore: fixar versoes em requirements.txt
```

Corpo do commit: explique **por que** (o "o quê" já está no diff) e cite o
comando de validação usado (`make verify`).

---

## 7. Checklist do PR

- [ ] `python -m ruff check .` limpo.
- [ ] `python -m pytest -q` verde (com teste novo para a mudança).
- [ ] Cobertura ≥ 75% (piso do CI).
- [ ] Nenhuma alteração que **amplie** o escopo, remova o Guard, o kill switch
      ou a auditoria sem discussão prévia em issue.
- [ ] Documentação atualizada (`README.md`, `docs/*`, `CHANGELOG.md`).
- [ ] Sem segredos, `.env`, bancos, `runs/` ou artefatos de cliente no commit.

## 8. Onde mexer

Consulte [docs/ESTRUTURA.md](docs/ESTRUTURA.md) — ele mapeia "onde mexer para
cada objetivo" (novo tipo de pentest, nova ferramenta, novo provedor LLM etc.).
