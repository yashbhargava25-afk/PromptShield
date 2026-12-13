# Security Policy

## Supported Versions

| Version | Supported | Security Updates |
| :--- | :---: | :--- |
| `0.2.x` (`main`) | Yes | Active |
| `< 0.2.0` | No | End-of-life |

---

## Reporting a Vulnerability

Please **do not** open public GitHub issues for suspected security vulnerabilities, scanner bypasses in core enforcement logic, or cryptographic audit chain weaknesses.

Instead, report vulnerabilities privately via GitHub Security Advisories (**Security -> Advisories -> Report a vulnerability**) or contact the maintainers directly with:

1. Affected component (`backend/app/security/`, `backend/app/api/`, `frontend/`, or `docker-compose.yml`).
2. Minimal reproducible payload or proof-of-concept request.
3. Observed vs. expected enforcement outcome and policy profile (`strict`, `balanced`, or `audit_only`).

We aim to acknowledge reports within **48 hours** and provide a remediation plan or patch timeline within **7 business days**.

---

## Cryptographic & Security Guarantees

- **API Key Confidentiality:** Bearer credentials are hashed via SHA-256 prior to PostgreSQL lookup; raw keys are never persisted in `api_keys` or `security_events`.
- **Audit Log Tamper Evidence:** Every `SecurityEvent` commits `event_hash = SHA-256(prev_hash | canonical_json)` under `pg_advisory_xact_lock` + `SELECT ... FOR UPDATE`, enabling $O(N)$ verification via `GET /api/v1/audit/verify`.
- **Safe Secret Logging:** Outbound `BLOCKED` and `REDACTED` audit snippets are sanitized via `scan_output(..., redact_pii=True)` before database persistence so leaked credentials are never written in plaintext to `security_events.payload_snippet`.
- **Threat Model & Known Limitations:** See [`THREAT_MODEL.md`](THREAT_MODEL.md) for STRIDE mitigations and documented residual risks (multi-turn context splitting, non-English drift, and non-streaming scope).
