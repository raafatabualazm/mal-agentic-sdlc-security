FROM python:3.12-slim

WORKDIR /app

# Install curl and gitleaks static binary for multi-engine secrets detection alongside Bandit & detect-secrets
RUN apt-get update && apt-get install -y --no-install-recommends curl tar ca-certificates && \
    curl -sSL https://github.com/gitleaks/gitleaks/releases/download/v8.21.2/gitleaks_8.21.2_linux_x64.tar.gz \
    | tar -xz -C /usr/local/bin gitleaks && \
    chmod +x /usr/local/bin/gitleaks && \
    rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY mal_core ./mal_core
COPY api ./api
COPY public ./public

ENV PORT=8000
EXPOSE 8000

CMD ["sh", "-c", "uvicorn api.index:app --host 0.0.0.0 --port ${PORT:-8000}"]
