# Kubernetes Installation Guide — Edama Security

Edama Security supports deployment on **Kubernetes** (via Kustomize manifests in `deploy/k8s/`) in addition to **Docker Compose**.

## 1. Build or Tag the Container Image

```bash
docker build -t sentinelmesh/devsecops-scanner:latest .
# For kind / minikube / k3s local clusters:
# kind load docker-image sentinelmesh/devsecops-scanner:latest
# minikube image load sentinelmesh/devsecops-scanner:latest
```

## 2. Configure Production Secrets

Update `deploy/k8s/secret.yaml` or create the secret directly before applying:

```bash
kubectl create namespace sentinelmesh --dry-run=client -o yaml | kubectl apply -f -
kubectl create secret generic sentinelmesh-secrets -n sentinelmesh \
  --from-literal=DB_ENCRYPTION_KEY="$(openssl rand -base64 32)" \
  --from-literal=AUTH_SECRET_KEY="$(openssl rand -hex 32)" \
  --from-literal=LLM_API_KEY="ollama"
```

## 3. Deploy with Kustomize

```bash
kubectl apply -k deploy/k8s/
kubectl get pods -n sentinelmesh
```

## 4. Access the Console

- Via Ingress: configure DNS/hosts for `sentinelmesh.local` (enable TLS in `api.yaml` for production HTTPS).
- Via Port-Forward (local testing):
  ```bash
  kubectl port-forward -n sentinelmesh svc/sentinelmesh-api 8080:80
  ```
  Then open `http://localhost:8080`.
