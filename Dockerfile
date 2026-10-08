# AI-Driven PentAgent - imagem do agente (CLI Python).
#
# Build:  docker build -t pentagent:local .
# Uso:    docker run --rm -it --network host \
#           -v "$PWD/runs:/app/runs" -v "$PWD/.env:/app/.env:ro" \
#           pentagent:local run --target http://127.0.0.1:8008 --mode auto
#
# Nota: com --network host, um alvo em 127.0.0.1 DENTRO do container e o seu
# host (no Linux). Em Docker Desktop (macOS/Windows) o host e host.docker.internal.
FROM python:3.12-slim

# Nao roda como root; usuario sem privilegios na imagem.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Dependencias primeiro (cache de camada).
COPY requirements.txt ./
RUN python -m pip install --upgrade pip && \
    python -m pip install -r requirements.txt

# Codigo do agente + prompts + configs de exemplo.
COPY pentagent/ ./pentagent/
COPY prompts/ ./prompts/
COPY config/ ./config/
COPY scripts/ ./scripts/
# Lab vulneravel embutido (apenas loopback): permite `pentagent demo` e
# `pentagent lab` dentro do container. Os dados gerados (lab.db, lab/files)
# ficam fora da imagem via .dockerignore.
COPY lab/ ./lab/
COPY README.md LICENSE ./

# Diretorios de trabalho (gravaveis) e usuario sem privilegios.
RUN mkdir -p runs artifacts engagements lab/files && \
    useradd --create-home --uid 10001 pentest && \
    chown -R pentest:pentest /app
USER pentest

ENTRYPOINT ["python", "-m", "pentagent"]
CMD ["--help"]
