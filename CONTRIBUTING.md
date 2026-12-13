# Contributing to PromptShield

Thank you for helping strengthen **PromptShield**. Please follow the engineering conventions below when contributing scanners, policy profiles, or red-team test vectors.

---

## Local Development Setup

```bash
cp .env.example .env
make up
make verify
make test
```

For backend code changes, verify linting, SAST, and unit/integration tests before opening a pull request:

```bash
make lint
make test
```

---

## 1. Adding a New Input or Output Scanner Rule

### Inbound Heuristic / Smuggling Rule (`backend/app/security/scanners/input_scanner.py`)
1. Add a `_HeuristicRule` entry to `_HEURISTIC_RULES` with a unique `name`, OWASP category (`LLM01_PROMPT_INJECTION` or `LLM07_SYSTEM_PROMPT_LEAKAGE`), calibrated `weight` (`0.45`–`0.90`), and pre-compiled `re.Pattern`.
2. Ensure benign developer/AppSec discussions (e.g., asking *how* to defend against prompt injection) do not trigger false positives.
3. To enable optional neural classification in Layer C, set `ENABLE_ML_SCANNER=true` and extend `_MLScannerHolder` if integrating a new model backend.

### Outbound DLP Detector (`backend/app/security/scanners/output_scanner.py`)
1. Add a `_DlpRule` entry to `_DLP_RULES` in priority order (secret tokens before generic PII/digits) with a deterministic `[REDACTED_*]` tag and optional validator callback (similar to `_luhn_check`).
2. Never log raw unredacted secrets in audit snippets or error payloads.

---

## 2. Adding or Customizing Policy Profiles

Policy profiles live in [`backend/app/security/policies.yaml`](backend/app/security/policies.yaml) and are validated by `PolicyProfileConfig` in [`backend/app/security/policy_engine.py`](backend/app/security/policy_engine.py).

Each profile requires:
- `description` (string)
- `input_block_threshold` (`0.0` – `1.01`)
- `output_redact_pii` (`bool`)
- `output_block_secrets` (`bool`)
- `block_on_output_leak` (`bool`)
- `max_prompt_chars` (`int`, `> 0`)

If adding a new profile name, update the PostgreSQL `CheckConstraint` (`ck_api_keys_policy_profile`) in [`backend/app/db/models.py`](backend/app/db/models.py).

---

## 3. Adding Red-Team Benchmark Vectors & Pytest Cases

1. Add integration assertions to [`backend/tests/test_security_pipeline.py`](backend/tests/test_security_pipeline.py).
2. Add adversarial or benign evaluation cases to `build_dataset()` in [`cli/redteam_bench.py`](cli/redteam_bench.py) with an explicit `expected_action` (`ALLOW`, `BLOCK`, or `REDACT`).
3. Run `make bench` against a running gateway and confirm `0` unexpected regressions.
