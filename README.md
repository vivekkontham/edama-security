# Edama Security — Multi-Agent DevSecOps Security Platform

Concurrent, containerized multi-agent security scanning platform supporting **SAST (Semgrep)**, **SCA & Secrets (Trivy FS)**, **IaC (Checkov)**, **Container Security (Trivy Image)**, and **DAST (OWASP ZAP)** with detailed unified compliance reporting, a web-facing console, and cron-based recurrent scans.

## Community edition

[Image signing, Kubernetes trust and cloud report imports](IMAGE_TRUST.md)

[Identity, notifications, account recovery and PostgreSQL](ENTERPRISE.md)

The original project code is licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
No subscription or external AI account is required. Third-party components, images and models retain
their own licenses. The broker uses Valkey with Redis-compatible client settings.
See [account controls and recovery](COMMUNITY.md) for the scope and limits of this change.

## Features

- **Main Projects & Overview Console (`http://localhost:8080/`)**:
  - Create and manage security projects with saved default targets (Git repo, Container image, Web URL).
  - View all active/recent scan jobs and completed security reports directly on the main page with per-project filtering and threat scores.
  - Launch scans for any project (with private Git/registry credentials and optional recurrent cron schedules) and monitor progress in real time.
- **Correlated Security Graph & Threat Score (`ReportingAgent` + `security_graph`)**:
  - Automatically links vulnerabilities across **SAST**, **SCA**, **IaC**, **Container Security**, and **DAST** via shared files, shared packages/CVEs (supply chain overlap), container hardening gaps, shared CWEs, and code-to-runtime exposure.
  - Computes a transparent 0–100 **Threat Score** (`Severity Exposure`, `Exploitability & Secrets`, `Cross-Domain Correlation`, `Remediation Friction`) and per-domain threat scores.
  - Renders an interactive Security Graph with zoom/pan, domain filtering, attack chain highlighting, and node inspection.
- **Detailed Multi-Agent Reporting**:
  - Full, untruncated descriptions and remediation guidance across all 5 scanner domains.
  - Code/config snippets (Semgrep, Checkov, Trivy Secrets with automatic secret redaction), CVSS scores/vectors, package upgrade targets, and OWASP ZAP affected endpoint instances.
  - Exportable reports in **JSON**, **Markdown**, and **Printable HTML**, plus optional AI compliance synthesis via `LLM_API_KEY`.

## Quick Start

1. The sample environment disables AI. Only local **Ollama** is supported when explicitly configured (`LLM_API_KEY=ollama`, `LLM_BASE_URL=http://127.0.0.1:11434/v1`, `LLM_MODEL=qwen3.5:4b`).
   - On Docker Desktop, `reporting_agent.py` automatically falls back from `127.0.0.1` to `host.docker.internal` so containers reach your host Ollama server cleanly.

2. Pre-pull scanner images (optional, avoids cold-start delay on first scan):
   ```bash
   docker pull semgrep/semgrep:latest
   docker pull aquasec/trivy:latest
   docker pull bridgecrew/checkov:latest
   docker pull ghcr.io/zaproxy/zaproxy:stable
   ```

3. Start the stack via **Docker Compose**:
   ```bash
   docker compose up -d --build
   ```

4. Open the Web Console at `http://localhost:8080/` (API documentation remains available at `http://localhost:8080/docs`).

## Kubernetes Deployment (`kubectl apply -k deploy/k8s/`)

Edama Security also ships production-ready Kubernetes manifests under `deploy/k8s/` (Redis, API, Celery Worker, PVCs, ConfigMap, Secrets, LoadBalancer Service, and Ingress):

```bash
docker build -t sentinelmesh/devsecops-scanner:latest .
kubectl apply -k deploy/k8s/
kubectl port-forward -n sentinelmesh svc/sentinelmesh-api 8080:80
```

See [deploy/k8s/README.md](deploy/k8s/README.md) for secret generation and production TLS configuration.
