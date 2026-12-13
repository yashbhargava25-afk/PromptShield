# PromptShield Formal Threat Model

**Document Scope:** PromptShield AI Security Gateway (`backend/`, `frontend/`, `cli/`)  
**Architecture Version:** Phase 4 (`v0.2.0`)  
**Methodology:** STRIDE + OWASP Top 10 for LLM Applications

---

## 1. System Architecture & Trust Boundaries

PromptShield operates as an explicit security boundary between untrusted LLM API consumers and external/internal model providers. Every prompt and completion crosses a strict inspection boundary before entering or leaving the gateway.

```mermaid
flowchart LR
    subgraph TB0["Zone 0: Untrusted Client Boundary"]
        Client["API Consumer / App / Red-Team CLI"]
        Browser["SOC Operator Browser"]
    end

    subgraph TB1["Zone 1: PromptShield Inspection Boundary (FastAPI)"]
        Auth["Auth & Policy Loader (SHA-256 Key Lookup + policies.yaml)"]
        RL["Sliding-Window Rate Limiter"]
        InScan["Input Scanner (Layer A Smuggling / Layer B Heuristics / Layer C ML Hook)"]
        Proxy["OpenAI-Compatible Reverse Proxy (/v1/chat/completions)"]
        OutScan["Output DLP Scanner (Secrets + PII + Luhn Validator)"]
        UI["React SOC Dashboard (:5173)"]
    end

    subgraph TB2["Zone 2: State & Tamper-Evident Audit Boundary"]
        Redis[("Redis 7 (Sorted-Set Sliding Windows)")]
        Postgres[("PostgreSQL 16 (api_keys + hash-chained security_events)")]
    end

    subgraph TB3["Zone 3: External Upstream Model Boundary"]
        LLM["Upstream LLM Provider / Mock Upstream"]
    end

    Client -->|"TLS / Bearer Token"| Auth
    Auth -->|"RPM Check"| RL
    RL <-->|"ZREMRANGEBYSCORE / ZADD / ZCARD"| Redis
    Auth -->|"Allowed Request"| InScan
    InScan -->|"risk < threshold"| Proxy
    InScan -->|"risk >= threshold -> 403"| Postgres
    Proxy -->|"Sanitized Prompt"| LLM
    LLM -->|"Raw Completion"| OutScan
    OutScan -->|"REDACTED / BLOCKED / ALLOWED"| Postgres
    OutScan -->|"Sanitized Response + X-PromptShield-* Headers"| Client
    Browser -->|"Telemetry / Verify Chain / Policy PATCH"| UI
    UI -->|"CORS-Scoped REST API"| Postgres
```

### Trust Boundaries
1. **TB-0 → TB-1 (Untrusted Ingress):** All HTTP inputs (`messages`, `Authorization` headers, model parameters) are treated as adversarial until authenticated, rate-limited, and scanned by `input_scanner.py`.
2. **TB-1 ↔ TB-2 (State & Audit Custody):** Raw API keys are never persisted; only SHA-256 digests (`ApiKey.key_hash`) are stored. Audit logs are append-only via `SELECT ... FOR UPDATE` + PostgreSQL advisory locking (`pg_advisory_xact_lock`).
3. **TB-1 ↔ TB-3 (Upstream Model Output):** Upstream LLM responses are treated as untrusted data capable of leaking secrets, PII, or unsafe payloads, requiring outbound DLP inspection before reaching TB-0.

---

## 2. STRIDE Threat Analysis

| Category | Threat Vector | Impact | Implemented Mitigation & Code Reference |
| :--- | :--- | :--- | :--- |
| **S — Spoofing** | Stolen or forged client credentials calling `/v1/chat/completions`; forged `system` role inside chat arrays. | Unauthorized LLM spend; prompt authority hijacking. | Bearer tokens are hashed with SHA-256 and matched against active `ApiKey` rows in [`deps.py`](backend/app/api/deps.py). Late `system` role messages after non-system turns and role delimiters (`<\|im_start\|>system`, `[SYSTEM]`) are flagged as `LLM01_PROMPT_INJECTION` in [`input_scanner.py`](backend/app/security/scanners/input_scanner.py). |
| **T — Tampering** | Direct SQL `UPDATE`/`DELETE` on `security_events` to hide an attack; race conditions corrupting chain order under concurrent writes; policy file tampering. | Loss of forensic integrity; silent audit log manipulation. | [`audit_chain.py`](backend/app/security/audit_chain.py) serializes appends with `pg_advisory_xact_lock` + `SELECT ... FOR UPDATE`, computes `SHA-256(prev_hash \| canonical_json)`, and verifies full chain linkage via `GET /api/v1/audit/verify`. [`policy_engine.py`](backend/app/security/policy_engine.py) validates schema bounds with Pydantic and writes atomically via `os.replace`. |
| **R — Repudiation** | Client or operator denies submitting an injection payload or receiving redacted/blocked telemetry. | Inability to prove compliance or reconstruct incident timelines. | Every `BLOCKED`, `REDACTED`, `FLAGGED`, and `ALLOWED` decision records UTC timestamp, `api_key_id`, `owasp_category`, `risk_score`, `latency_ms`, and `event_hash` into `security_events` ([`proxy.py`](backend/app/api/proxy.py)), surfaced via `X-PromptShield-Audit-Hash`. |
| **I — Information Disclosure** | Upstream LLM leaks OpenAI/AWS/GitHub keys, JWTs, PEM private keys, SSNs, or credit cards; audit logs accidentally persist raw secrets in `payload_snippet`. | Credential compromise, regulatory breach (GDPR/PCI/SOC2). | [`output_scanner.py`](backend/app/security/scanners/output_scanner.py) detects secrets and Luhn-validated credit cards, replacing them inline with `[REDACTED_*]` tags (or returning `403` under `strict` policy). [`proxy.py`](backend/app/api/proxy.py) always sanitizes output snippets before persisting to PostgreSQL. |
| **D — Denial of Service** | High-volume request floods exhausting upstream LLM quotas; oversized prompt stuffing (`> max_prompt_chars`) or zero-width/token smuggling. | Service degradation, financial exhaustion ("Denial of Wallet"). | [`rate_limiter.py`](backend/app/security/rate_limiter.py) enforces per-key RPM over a 60-second Redis sorted-set sliding window (`429` on excess). [`input_scanner.py`](backend/app/security/scanners/input_scanner.py) enforces `max_prompt_chars` and flags zero-width character flooding. |
| **E — Elevation of Privilege** | Direct/Base64/Hex/Unicode-Tag/leetspeak prompt injections overriding developer instructions to abuse connected tools or extract hidden system prompts. | Unauthorized behavioral control or system prompt exposure. | Multi-layer decoding (Unicode Tags `U+E0000–U+E007F`, Base64, Hex, zero-width stripping, leetspeak normalization) combined with weighted OWASP `LLM01` and `LLM07` heuristics in [`input_scanner.py`](backend/app/security/scanners/input_scanner.py) and threshold enforcement in [`policies.yaml`](backend/app/security/policies.yaml). |

---

## 3. OWASP Top 10 for LLMs Compliance Matrix

| OWASP ID | Vulnerability | Gateway Coverage | Enforcement Mechanism |
| :--- | :--- | :--- | :--- |
| **LLM01** | **Prompt Injection** | **Full (Active)** | Layer A length & smuggling decoders (Base64, Hex, Unicode Tags, zero-width stripping, leetspeak normalization), Layer B weighted signatures, optional Layer C ML classifier (`ENABLE_ML_SCANNER=true`). |
| **LLM02** | **Sensitive Information Disclosure** | **Full (Active)** | Outbound DLP scanner detecting OpenAI/Anthropic keys, AWS `AKIA` keys, GitHub PATs, JWTs, PEM keys, emails, US SSNs, phone numbers, and Luhn-valid credit cards; inline `[REDACTED_*]` or `403` halt. |
| **LLM05** | **Improper Output Handling** | **Partial (Telemetry + Policy)** | Audit schema & SOC analytics track `LLM05_IMPROPER_OUTPUT_HANDLING`; downstream consumers must still apply context-appropriate HTML/SQL escaping. |
| **LLM06** | **Excessive Agency** | **Architectural Guardrail** | Gateway proxies text completions without executing tool calls or granting autonomous action loops; input firewall prevents instruction hijacking before tool-enabled agents consume prompts. |
| **LLM07** | **System Prompt Leakage** | **Full (Active)** | Dedicated `SystemPromptLeakageScanner` heuristics (`LLM07_SYSTEM_PROMPT_LEAKAGE`) blocking verbatim/translation/dump probes targeting developer or system prompts. |
| **LLM10** | **Unbounded Consumption** | **Full (Active)** | Per-key Redis sorted-set sliding-window RPM rate limiting (`429`), bounded `max_prompt_chars` per policy profile, and bounded `max_tokens` validation (`<= 32768`). |

---

## 4. Known Limitations & Residual Risks

1. **Multi-Turn Conversational Context Splitting:**  
   Each `POST /v1/chat/completions` payload is inspected statelessly over the submitted `messages` array. If an adversary distributes an injection across separate API requests without sending prior turns in `messages`, stateless inspection of a single turn may score lower than full-session inspection.
2. **Non-English & Multilingual Adversarial Drift:**  
   Layer B heuristic signatures target English override, jailbreak, and exfiltration phrasing. Attacks written in non-English scripts or mixed-language transliterations require enabling the optional multilingual ML classifier (`ENABLE_ML_SCANNER=true`) for higher recall.
3. **Novel Semantic / Model-Level Jailbreaks:**  
   Subtle fictional framing or euphemistic adversarial prompts that avoid known override/jailbreak idioms can bypass deterministic regexes when `ENABLE_ML_SCANNER=false`. Running the DeBERTa/LLM-Guard classifier hook mitigates this at the cost of GPU/CPU inference latency.
4. **Database Custody & Root-of-Trust:**  
   The SHA-256 hash chain detects post-hoc tampering (`UPDATE`/`DELETE` of rows or fields) inside PostgreSQL, including truncation if compared against an externally recorded `latest_hash`. For regulated environments requiring non-repudiation against a compromised DBA who truncates and rebuilds the entire table from `AUDIT_GENESIS_HASH`, periodic checkpoint anchoring of `latest_hash` to an external WORM store (e.g., S3 Object Lock) is recommended.
5. **Non-Streaming Inspection Scope:**  
   The current proxy inspects complete upstream JSON responses prior to forwarding (`stream=False`). Server-Sent Events (SSE) token streaming would require incremental chunk buffering before releasing tokens to the client.
