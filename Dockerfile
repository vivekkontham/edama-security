FROM ghcr.io/sigstore/cosign/cosign:v3.1.7@sha256:14c59b6bf8c81a92558aef3628978860e0ca4997797cff8d1bb363d61266134d AS cosign
FROM python:3.12-slim
COPY --from=cosign /ko-app/cosign /usr/local/bin/cosign

WORKDIR /app

# Install git for cloning target repositories in InputAgent
RUN apt-get update && \
    apt-get install -y --no-install-recommends git ca-certificates && \
    rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app/ ./app/

RUN mkdir -p /app/reports /app/data /app/logs /tmp/devsecops_workspaces

EXPOSE 8000
