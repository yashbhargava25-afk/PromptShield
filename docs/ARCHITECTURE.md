# PromptShield Technical Architecture

This document details the internal request lifecycle, concurrency & cryptographic consistency model, and latency budget of the **PromptShield** AI Security Gateway.

---

## 1. End-to-End Request Lifecycle

Every call to `POST /v1/chat/completions` traverses six deterministic stages inside the FastAPI gateway (`backend/app/api/` & `backend/app/security/`):

```mermaid
sequenceDiagram
    autonumber
    participant Client as Untrusted Client
    participant Auth as Auth & Policy (deps.py)
    participant Redis as Redis 7 (rate_limiter.py)
    participant InScan as Input Scanner (input_scanner.py)
    participant LLM as Upstream LLM / Mock (proxy.py)
    participant OutScan as Output DLP (output_scanner.py)
    participant PG as PostgreSQL 16 (audit_chain.py)

    Client->>Auth: POST /v1/chat/completions (Bearer Token)
    Auth->>PG: Lookup ApiKey by SHA-256(token)
    Auth->>Auth: Load PolicyProfile (mtime hot-reload)
    Auth->>Redis: Pipeline: ZREMRANGEBYSCORE + ZADD + ZCARD + EXPIRE
    alt RPM Exceeded
        Redis-->>Client: HTTP 429 + X-RateLimit-Remaining: 0
    end
    Auth->>InScan: scan_input(messages, max_chars)
    alt risk_score >= policy.input_block_threshold
        InScan->>PG: append_security_event(BLOCKED, INPUT)
        PG-->>Client: HTTP 403 + X-PromptShield-Audit-Hash
    else risk_score < threshold
        InScan->>LLM: Forward sanitized request (httpx.AsyncClient)
        LLM-->>OutScan: Raw assistant completion
        OutScan->>OutScan: scan_output(text, redact_pii)
        alt Secret/Leak Blocked by Strict Policy
            OutScan->>PG: append_security_event(BLOCKED, OUTPUT)
            PG-->>Client: HTTP 403 + output_dlp_blocked
        else Allowed or Redacted Inline
            OutScan->>PG: append_security_event(REDACTED or ALLOWED, OUTPUT)
            PG-->>Client: HTTP 200 + Sanitized JSON + X-PromptShield-* Headers
        end
    end
```

### Stage Breakdown
1. **Authentication & Policy Resolution (`backend/app/api/deps.py`):**
   - Extracts `Authorization: Bearer <token>` and hashes it with SHA-256 (raw keys are never stored or logged).
   - Queries active `ApiKey` rows and resolves the assigned profile (`strict`, `balanced`, or `audit_only`) from `PolicyEngine` (`backend/app/security/policy_engine.py`), which checks `policies.yaml` `st_mtime_ns` for lock-protected hot-reloading.
2. **Sliding-Window Rate Limiting (`backend/app/security/rate_limiter.py`):**
   - Executes `ZREMRANGEBYSCORE`, `ZADD`, `ZCARD`, and `EXPIRE` in a transactional Redis pipeline keyed by `ps:ratelimit:{api_key.id}` over a 60-second window.
   - If `count > api_key.rate_limit_rpm`, removes the rejected member via `ZREM` and returns HTTP `429` with `Retry-After` and `X-RateLimit-*` headers.
3. **Inbound Guardrail Pipeline (`backend/app/security/scanners/input_scanner.py`):**
   - **Layer A (Length & Token-Smuggling):** Enforces `max_prompt_chars`, decodes invisible Unicode Tags (`U+E0000–U+E007F`), strips zero-width characters, recursively decodes printable Base64/Hex payloads (up to depth `2`), and normalizes mixed-token leetspeak.
   - **Layer B (Heuristic Signatures):** Evaluates compiled OWASP `LLM01_PROMPT_INJECTION` and `LLM07_SYSTEM_PROMPT_LEAKAGE` rules using noisy-OR weight combination (`1 - prod(1 - w_i)`).
   - **Layer C (Optional ML Hook):** Offloads `llm-guard` or Hugging Face DeBERTa inference via `asyncio.to_thread` only when `ENABLE_ML_SCANNER=true`.
4. **Upstream Reverse Proxy (`backend/app/api/proxy.py`):**
   - Rejects `stream=true` with HTTP `400` so complete completions can undergo outbound DLP inspection before any token leaves the gateway.
   - Routes either to the deterministic mock upstream (`MOCK_UPSTREAM=true`) or via shared `httpx.AsyncClient` to `UPSTREAM_LLM_URL`.
5. **Outbound DLP & Redaction (`backend/app/security/scanners/output_scanner.py`):**
   - Scans assistant choices in priority span order (PEM private keys, JWTs, AWS `AKIA` keys, OpenAI/Anthropic `sk-` keys, GitHub `ghp_` tokens, emails, US SSNs, Luhn-validated credit cards, phone numbers).
   - Replaces matched spans in a single pass with `[REDACTED_*]` tags when `output_redact_pii=true`, or halts with HTTP `403` under `strict` policy (`output_block_secrets` / `block_on_output_leak`).
6. **Hash-Chained Audit Commit (`backend/app/security/audit_chain.py`):**
   - Persists an immutable `SecurityEvent` row linked cryptographically to the previous event and returns `X-PromptShield-Audit-Hash`.

---

## 2. Concurrency & Consistency Model

Concurrent async FastAPI workers writing simultaneously to `security_events` create a classic **fork-split race condition**: if two transactions both read `row N` as the latest event, both compute `prev_hash = row_N.event_hash` and break linear chain verification.

PromptShield eliminates fork splits in `append_security_event` using a two-layer PostgreSQL lock protocol:

1. **Transaction-Scoped Advisory Lock (`pg_advisory_xact_lock`):**
   - When the bound SQLAlchemy dialect is `postgresql`, `append_security_event` acquires `SELECT pg_advisory_xact_lock(:lock_id)` using a fixed 64-bit lock ID (`0x50524F4D50545348`).
   - This guarantees strict serialization **even when `security_events` is empty**, where `SELECT ... FOR UPDATE` alone would return 0 rows and fail to block concurrent genesis inserts.
2. **Row-Level Tail Lock (`SELECT ... FOR UPDATE`):**
   - Executes `SELECT ... FROM security_events ORDER BY id DESC LIMIT 1 FOR UPDATE` to lock the current chain tip until `COMMIT`.
3. **Deterministic Canonical Serialization:**
   - Timestamps are normalized to UTC `%Y-%m-%dT%H:%M:%S.%fZ` and JSON keys are sorted (`json.dumps(..., sort_keys=True, separators=(",", ":"))`) before computing `SHA-256(f"{prev_hash}|{canonical_json}")`.
   - `verify_audit_chain` walks rows in ascending `id` order, checking both `row.prev_hash == expected_prev_hash` and `row.event_hash == recomputed_hash`.

---

## 3. Latency Budget Breakdown

PromptShield measures pure gateway inspection overhead separately from upstream LLM inference latency (`X-PromptShield-Latency-Ms` = `input_inspect_ns + output_inspect_ns`):

| Pipeline Stage | Target Budget | Implementation Notes |
| :--- | :--- | :--- |
| Auth Key Lookup & Policy Check | `< 3 ms` | Indexed `key_hash` lookup + in-memory `PolicyProfileConfig` with `st_mtime_ns` stat check |
| Redis Sliding-Window Rate Limit | `< 5 ms` | Single round-trip transactional Redis pipeline (`ZREMRANGEBYSCORE` + `ZADD` + `ZCARD` + `EXPIRE`) |
| Inbound Scanner (Layers A + B) | `< 15 ms` | Pre-compiled regex tuple, single-pass string normalization, bounded depth-2 Base64/Hex recursion |
| Outbound DLP Scanner | `< 10 ms` | Pre-compiled span scanner + integer-only Luhn checksum validation |
| Audit Chain Commit (PostgreSQL) | `< 15 ms` | Single indexed tail read + single `INSERT` commit under advisory/row lock |
| **Total Gateway Overhead (p50 target)** | **`< 50 ms`** | Highlighted in emerald on the SOC Dashboard when mean latency is `< 50 ms` |
