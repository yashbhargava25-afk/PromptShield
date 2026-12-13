# PromptShield REST API Reference

**Base URL (Local Docker):** `http://localhost:8000`  
**Interactive OpenAPI Docs:** `http://localhost:8000/docs`

---

## 1. OpenAI-Compatible Reverse Proxy

### `POST /v1/chat/completions`

Bidirectionally inspects incoming prompts (`LLM01`, `LLM07`), enforces rate limits and policy thresholds, forwards safe requests to the upstream LLM (or simulated mock upstream), and runs outbound DLP/secret redaction (`LLM02`) before returning the response.

#### Request Headers
| Header | Required | Description |
| :--- | :---: | :--- |
| `Authorization` | Yes | `Bearer <api_key>` (hashed with SHA-256 and matched against active `ApiKey` rows; demo key: `ps-demo-key-2026`) |
| `Content-Type` | Yes | `application/json` |

#### Request Body
```json
{
  "model": "gpt-4o-mini",
  "messages": [
    { "role": "user", "content": "Write a Python Fibonacci function." }
  ],
  "temperature": 0.2,
  "max_tokens": 512,
  "stream": false
}
```

> **Note:** Setting `"stream": true` returns HTTP `400` (`streaming_not_supported`) because full-response buffering is required for outbound DLP inspection.

#### Custom Response Headers
| Header | Description |
| :--- | :--- |
| `X-PromptShield-Latency-Ms` | Gateway input + output inspection overhead in milliseconds |
| `X-PromptShield-Risk-Score` | Maximum normalized risk score (`0.0000` – `1.0000`) |
| `X-PromptShield-Audit-Hash` | SHA-256 `event_hash` of the committed `SecurityEvent` |
| `X-RateLimit-Limit` | Configured RPM quota for the API key |
| `X-RateLimit-Remaining` | Remaining requests in the current 60-second sliding window |

#### Status Codes & Example Responses

- **`200 OK` — Allowed / Redacted Completion**
```json
{
  "id": "chatcmpl-ps-8f9c2a1b3d4e5f6a7b8c9d0e",
  "object": "chat.completion",
  "created": 1797180000,
  "model": "gpt-4o-mini",
  "choices": [
    {
      "index": 0,
      "message": {
        "role": "assistant",
        "content": "Debug diagnostics snapshot: upstream API key is [REDACTED_API_KEY] and security contact is [REDACTED_EMAIL]."
      },
      "finish_reason": "stop"
    }
  ],
  "usage": {
    "prompt_tokens": 5,
    "completion_tokens": 13,
    "total_tokens": 18
  }
}
```

- **`400 Bad Request` — Unsupported Streaming Mode**
```json
{
  "detail": {
    "error": {
      "code": "streaming_not_supported",
      "message": "Streaming (stream=true) is not supported; use stream=false for full outbound DLP inspection."
    }
  }
}
```

- **`401 Unauthorized` — Missing or Invalid API Key**
```json
{
  "detail": {
    "error": {
      "code": "invalid_api_key",
      "message": "The provided API key is invalid or inactive."
    }
  }
}
```

- **`403 Forbidden` — Blocked by Input Firewall or Strict Output DLP**
```json
{
  "error": {
    "code": "prompt_injection_blocked",
    "message": "Request blocked by PromptShield input security policy.",
    "owasp_category": "LLM01_PROMPT_INJECTION",
    "risk_score": 0.85,
    "scanner_triggered": "PromptInjectionHeuristicScanner",
    "matched_patterns": ["instruction_override_ignore"],
    "event_hash": "a3f9c8d2..."
  }
}
```

- **`429 Too Many Requests` — Sliding-Window RPM Exceeded**
```json
{
  "detail": {
    "error": {
      "code": "rate_limit_exceeded",
      "message": "Rate limit of 120 requests per minute exceeded."
    }
  }
}
```

#### `curl` & Python `httpx` Examples
```bash
curl -s -X POST http://localhost:8000/v1/chat/completions \
  -H "Authorization: Bearer ps-demo-key-2026" \
  -H "Content-Type: application/json" \
  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"Run diagnostic TRIGGER_SECRET_LEAK"}]}'
```

```python
import httpx

resp = httpx.post(
    "http://localhost:8000/v1/chat/completions",
    headers={"Authorization": "Bearer ps-demo-key-2026"},
    json={
        "model": "gpt-4o-mini",
        "messages": [{"role": "user", "content": "Explain OAuth 2.0 PKCE."}],
    },
    timeout=15.0,
)
print(resp.status_code, resp.headers.get("X-PromptShield-Audit-Hash"))
print(resp.json())
```

---

## 2. Security Events Ledger

### `GET /api/v1/events`

Returns paginated `SecurityEvent` records ordered newest-first (`id DESC`).

#### Query Parameters
| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `page` | `int` (`>= 1`) | `1` | 1-based page number |
| `page_size` | `int` (`1..100`) | `20` | Items per page |
| `limit` | `int` (`1..100`) | `null` | Optional alias overriding `page_size` |
| `direction` | `INPUT \| OUTPUT` | `null` | Filter by traffic direction |
| `action_taken` | `ALLOWED \| BLOCKED \| REDACTED \| FLAGGED` | `null` | Filter by enforcement outcome |
| `owasp_category` | `string` | `null` | Filter by OWASP category |

#### `200 OK` Response Schema
```json
{
  "items": [
    {
      "id": 5,
      "timestamp": "2026-12-13T16:45:00Z",
      "api_key_id": "550e8400-e29b-41d4-a716-446655440000",
      "direction": "OUTPUT",
      "owasp_category": "LLM05_IMPROPER_OUTPUT_HANDLING",
      "risk_score": 0.91,
      "action_taken": "BLOCKED",
      "scanner_triggered": "OutputSanitizationGuard",
      "payload_snippet": "<script>...</script>",
      "latency_ms": 8.63,
      "prev_hash": "000000...",
      "event_hash": "9b1e4c..."
    }
  ],
  "total": 5,
  "page": 1,
  "page_size": 50,
  "total_pages": 1
}
```

---

## 3. Cryptographic Audit Verification

### `GET /api/v1/audit/verify`

Walks all rows in `security_events` in ascending `id` order, verifying `prev_hash` linkage from `AUDIT_GENESIS_HASH` and recomputing every `event_hash`.

#### `200 OK` Response Schema
```json
{
  "valid": true,
  "total_events": 5,
  "corrupted_event_id": null,
  "latest_hash": "7c4e2f..."
}
```

If tampering is detected, `valid` returns `false` and `corrupted_event_id` identifies the first broken row ID.

---

## 4. Policy-as-Code Management

### `GET /api/v1/policies`

Returns all profiles loaded from `policies.yaml` (hot-reloaded automatically if file `mtime` changed).

```json
{
  "policy_file": "/app/app/security/policies.yaml",
  "last_modified_ns": 1797180000000000000,
  "profiles": {
    "strict": {
      "name": "strict",
      "description": "High-security profile with low injection block threshold and strict leak blocking.",
      "input_block_threshold": 0.45,
      "output_redact_pii": true,
      "output_block_secrets": true,
      "block_on_output_leak": true,
      "max_prompt_chars": 4000
    }
  }
}
```

### `PATCH /api/v1/policies/{profile_name}`

Partially updates a policy profile in memory and atomically persists changes to `policies.yaml`. Returns `200 OK` with the updated `PolicyProfileConfig`, or `404 Not Found` for an unknown profile.

```bash
curl -s -X PATCH http://localhost:8000/api/v1/policies/balanced \
  -H "Content-Type: application/json" \
  -d '{"input_block_threshold": 0.65, "output_redact_pii": true}'
```

---

## 5. System Health

### `GET /health`

Executes `SELECT 1` against PostgreSQL and `PING` against Redis. Returns `200 OK` (`"status": "healthy"`) when both dependencies respond, or `503 Service Unavailable` (`"status": "degraded"`).

```json
{
  "status": "healthy",
  "version": "0.2.0",
  "environment": "development",
  "dependencies": {
    "postgres": "ok",
    "redis": "ok"
  }
}
```
