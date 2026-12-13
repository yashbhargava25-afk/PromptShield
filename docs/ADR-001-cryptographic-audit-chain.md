# ADR-001: Sequential SHA-256 Hash Chaining in PostgreSQL for Tamper-Evident Audit Logs

- **Status:** Accepted
- **Date:** 2026-12-13
- **Deciders:** PromptShield Security Engineering
- **Affected Modules:** `backend/app/db/models.py`, `backend/app/security/audit_chain.py`, `backend/app/main.py`

---

## Context

PromptShield acts as a security control plane for LLM traffic. Security operations teams and compliance auditors must be able to trust that historical inspection logs (`BLOCKED` injections, `REDACTED` secrets, `ALLOWED` completions) have not been silently altered or deleted inside the database after an incident.

We evaluated three persistence architectures for the security audit ledger:

1. **Plain Append-Only Relational Table:** Standard `INSERT` statements into PostgreSQL without cryptographic linkage.
2. **External Blockchain / Distributed Ledger:** Anchoring every event to an external smart contract or permissioned ledger node (e.g., Hyperledger / Ethereum).
3. **Sequential SHA-256 Hash Chain in PostgreSQL:** Storing `prev_hash` and `event_hash = SHA-256(prev_hash | canonical_json)` on monotonically ordered `SecurityEvent.id` rows, serialized via PostgreSQL transaction locks.

---

## Decision

We selected **Option 3: Sequential SHA-256 Hash Chaining in PostgreSQL** (`backend/app/security/audit_chain.py`), rooted at a configurable 64-character `AUDIT_GENESIS_HASH`.

Every write executes inside a locked transaction acquiring `pg_advisory_xact_lock` (to serialize empty-table genesis writes) and `SELECT ... FOR UPDATE` on the highest `id` row, computing a deterministic canonical JSON commitment over all immutable event fields (`timestamp`, `api_key_id`, `direction`, `owasp_category`, `risk_score`, `action_taken`, `scanner_triggered`, `payload_snippet`, `latency_ms`) concatenated with `prev_hash`.

---

## Consequences & Trade-Offs

### Positive
- **Zero-Trust Tamper Detection:** Modifying even a single character in `payload_snippet`, altering `risk_score`, or deleting an intermediate row breaks the linkage verified by `GET /api/v1/audit/verify` and identifies the exact `corrupted_event_id`.
- **Operational Simplicity:** Requires no secondary consensus cluster, gas fees, or external ledger infrastructure—runs natively inside the existing PostgreSQL 16 container.
- **Deterministic Cross-Platform Verification:** UTC microsecond timestamp normalization and sorted-key canonical JSON ensure identical hash verification across asyncpg and SQLite test environments.

### Negative / Trade-Offs
- **Write Serialization Bottleneck:** Serializing tail inserts via `pg_advisory_xact_lock` + `FOR UPDATE` limits peak audit write concurrency to sequential transaction commit throughput (~hundreds to low-thousands of events/sec depending on disk `fsync` latency). For PromptShield's target gateway workloads, a `< 15ms` commit overhead is acceptable; ultra-high-throughput multi-region deployments would shard chains per tenant (`api_key_id`) or batch events into Merkle trees.
- **Linear Verification Time:** `verify_audit_chain` walks all rows in $O(N)$ time. Long-lived production instances should periodically archive verified epochs and store the checkpoint `latest_hash` in external WORM storage (e.g., S3 Object Lock) to protect against full-table truncation by a privileged DBA.
