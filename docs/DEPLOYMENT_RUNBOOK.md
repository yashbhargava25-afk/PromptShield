# PromptShield Production Deployment & Incident Runbook

---

## 1. Pre-Production Hardening Checklist

Before deploying PromptShield outside local development:

1. **Rotate `AUDIT_GENESIS_HASH` for New Environments:**
   - Generate a unique 64-character SHA-256 hex digest as your deployment's genesis anchor **before** running `python -m app.db.seed` on an empty database:
     ```bash
     python3 -c "import secrets; print(secrets.token_hex(32))"
     ```
   - Set `AUDIT_GENESIS_HASH` in your secrets manager / `.env`. **Never** change `AUDIT_GENESIS_HASH` on a non-empty `security_events` table without archiving the prior epoch, or `verify_audit_chain` will flag row #1 as broken.
2. **Replace Demo Credentials & Default Secrets:**
   - Change `POSTGRES_PASSWORD` from `promptshield_secret` to a high-entropy secret.
   - Deactivate or delete the seeded demo key (`ps-demo-key-2026` / `Portfolio Demo`) in `api_keys` and provision per-service SHA-256 hashed keys (`is_active = true`, `strict` or `balanced` profile).
3. **Configure TLS & Reverse Proxy Headers:**
   - Terminate TLS 1.3 at Nginx, Caddy, Traefik, or an AWS ALB in front of the FastAPI gateway (`:8000`) and built React static bundle (`frontend/dist/`).
   - Run Uvicorn behind the proxy with `--proxy-headers --forwarded-allow-ips=<proxy-cidr>` (remove `--reload` in production).
   - Restrict `CORS_ORIGINS` in `.env` exclusively to your production SOC dashboard origin (e.g., `["https://soc.example.com"]`).
4. **Harden Policy & Rate-Limit Controls:**
   - Mount `policies.yaml` read-only if runtime policy edits via `PATCH /api/v1/policies/*` should be disabled in favor of GitOps-only changes, or protect `/api/v1/*` management routes behind internal SSO/VPN/mTLS access controls.

---

## 2. Connecting a Real Upstream LLM Provider

PromptShield ships with `MOCK_UPSTREAM=true` for offline testing. To proxy live LLM traffic:

### Option A: OpenAI API
```dotenv
MOCK_UPSTREAM=false
UPSTREAM_LLM_URL=https://api.openai.com/v1
UPSTREAM_API_KEY=sk-your-openai-upstream-key
UPSTREAM_TIMEOUT_SECONDS=45.0
```

### Option B: Self-Hosted vLLM or Ollama (OpenAI-Compatible)
```dotenv
MOCK_UPSTREAM=false
UPSTREAM_LLM_URL=http://host.docker.internal:11434/v1
UPSTREAM_API_KEY=
UPSTREAM_TIMEOUT_SECONDS=60.0
```

### Optional Layer C ML Classifier
To enable neural prompt-injection classification alongside deterministic Layer A/B scanners:
```dotenv
ENABLE_ML_SCANNER=true
ML_SCANNER_MODEL=protectai/deberta-v3-base-prompt-injection-v2
```
Ensure `llm-guard` or `transformers` + `torch` are installed in the backend image.

---

## 3. Incident Response: `TAMPER DETECTED` Alert

If `GET /api/v1/audit/verify` returns `{"valid": false, "corrupted_event_id": <ID>, ...}` or the SOC Dashboard displays **`TAMPER DETECTED (Event #ID)`**:

1. **Freeze & Preserve Evidence:**
   - Immediately snapshot the PostgreSQL volume (`pg_dump` or disk snapshot) before running any cleanup or schema changes.
   - Query adjacent rows around `<ID>` (`id BETWEEN <ID> - 3 AND <ID> + 3`) to determine whether a single row's attributes were modified (`event_hash` mismatch) or a row was deleted/inserted out of sequence (`prev_hash` linkage mismatch).
2. **Correlate Against External Checkpoints & DB Access Logs:**
   - Compare `latest_hash` and `row[<ID> - 1].event_hash` against any external SIEM/log-shipped `X-PromptShield-Audit-Hash` headers from client responses.
   - Audit PostgreSQL connection logs (`pg_stat_activity`, `pgaudit`) for unauthorized `UPDATE`, `DELETE`, or `TRUNCATE` statements on `security_events`.
3. **Contain & Remediate:**
   - Rotate database credentials (`POSTGRES_PASSWORD`), gateway API keys (`api_keys`), and upstream LLM keys (`UPSTREAM_API_KEY`).
   - Verify container image digests and CI/CD provenance before restoring from a verified pre-incident backup or starting a fresh audit epoch with a newly rotated `AUDIT_GENESIS_HASH`.
