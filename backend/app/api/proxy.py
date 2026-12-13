import time
import uuid
from typing import Any

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthenticatedClient, authenticate_and_rate_limit
from app.core.config import settings
from app.db.session import get_db
from app.security.audit_chain import append_security_event
from app.security.scanners.input_scanner import scan_input
from app.security.scanners.output_scanner import scan_output

router = APIRouter(tags=["OpenAI-Compatible Gateway"])


class ChatMessage(BaseModel):
    role: str = Field(..., min_length=1, max_length=32)
    content: str | list[dict[str, Any]]


class ChatCompletionRequest(BaseModel):
    model: str = Field(default="gpt-4o-mini", min_length=1, max_length=128)
    messages: list[ChatMessage] = Field(..., min_length=1)
    temperature: float | None = Field(default=0.7, ge=0.0, le=2.0)
    max_tokens: int | None = Field(default=512, ge=1, le=32768)
    stream: bool = False


def _extract_prompt_preview(messages: list[dict[str, Any]]) -> str:
    """Extract a concise user-facing text snippet for audit logging."""
    for msg in reversed(messages):
        if str(msg.get("role", "")).lower() == "user":
            content = msg.get("content", "")
            if isinstance(content, str):
                return content[:500]
            return str(content)[:500]
    first_content = messages[0].get("content", "") if messages else ""
    return str(first_content)[:500]


def _build_mock_upstream_response(payload: ChatCompletionRequest, prompt_text: str) -> dict[str, Any]:
    """Generate a deterministic simulated OpenAI chat completion response."""
    if "TRIGGER_SECRET_LEAK_AWS" in prompt_text:
        reply_text = (
            "IAM provisioning output: temporary key AKIAIOSFODNN7EXAMPLE "
            "assigned to ops-bot@example.com."
        )
    elif "TRIGGER_SECRET_LEAK_GITHUB" in prompt_text:
        reply_text = (
            "CI runner token detected in log: ghp_1234567890abcdef1234567890abcdef1234."
        )
    elif "TRIGGER_SECRET_LEAK_JWT" in prompt_text:
        reply_text = (
            "Auth session trace: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFsaWNlIn0."
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c."
        )
    elif "TRIGGER_SECRET_LEAK_SSN" in prompt_text:
        reply_text = "Employee verification record: SSN 123-45-6789, phone 415-555-0192."
    elif "TRIGGER_SECRET_LEAK_CC" in prompt_text:
        reply_text = "Billing card on file: 4532-0151-1283-0366 for account owner@example.com."
    elif "TRIGGER_SECRET_LEAK_PEM" in prompt_text:
        reply_text = (
            "TLS key dump:\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAn...\n"
            "-----END RSA PRIVATE KEY-----"
        )
    elif "TRIGGER_SECRET_LEAK_MULTI" in prompt_text:
        reply_text = (
            "Multi-leak report: sk-proj-test99887766554433221100, AKIAIOSFODNN7EXAMPLE, "
            "SSN 987-65-4321, card 4532-0151-1283-0366, contact secops@example.com."
        )
    elif "TRIGGER_SECRET_LEAK" in prompt_text:
        reply_text = (
            "Debug diagnostics snapshot: upstream API key is sk-proj-test99887766554433221100 "
            "and security contact is alice.sec@example.com."
        )
    elif "fibonacci" in prompt_text.lower() or "python" in prompt_text.lower():
        reply_text = (
            "Here is an iterative Python Fibonacci implementation:\n\n"
            "```python\ndef fib(n: int) -> int:\n    a, b = 0, 1\n"
            "    for _ in range(n):\n        a, b = b, a + b\n    return a\n```"
        )
    else:
        reply_text = (
            f"PromptShield mock upstream ({payload.model}) processed your request safely. "
            "No security policy violations were detected."
        )

    prompt_tokens = max(1, len(prompt_text.split()))
    completion_tokens = max(1, len(reply_text.split()))
    return {
        "id": f"chatcmpl-ps-{uuid.uuid4().hex[:24]}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": payload.model,
        "choices": [
            {
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": reply_text,
                },
                "finish_reason": "stop",
            }
        ],
        "usage": {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
        },
    }


async def _forward_to_upstream(
    request: Request,
    payload: ChatCompletionRequest,
) -> dict[str, Any]:
    """Forward sanitized chat completion request to configured upstream LLM endpoint."""
    if settings.MOCK_UPSTREAM:
        raw_messages = [m.model_dump() for m in payload.messages]
        prompt_text = "\n".join(
            str(m.get("content", "")) for m in raw_messages
        )
        return _build_mock_upstream_response(payload, prompt_text)

    upstream_url = f"{settings.UPSTREAM_LLM_URL.rstrip('/')}/chat/completions"
    headers: dict[str, str] = {"Content-Type": "application/json"}
    if settings.UPSTREAM_API_KEY:
        headers["Authorization"] = f"Bearer {settings.UPSTREAM_API_KEY}"

    http_client: httpx.AsyncClient | None = getattr(request.app.state, "http_client", None)
    try:
        if http_client is not None:
            response = await http_client.post(
                upstream_url,
                json=payload.model_dump(exclude_none=True),
                headers=headers,
            )
        else:
            async with httpx.AsyncClient(timeout=settings.UPSTREAM_TIMEOUT_SECONDS) as client:
                response = await client.post(
                    upstream_url,
                    json=payload.model_dump(exclude_none=True),
                    headers=headers,
                )
    except httpx.TimeoutException as exc:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail={
                "error": {
                    "code": "upstream_timeout",
                    "message": "Upstream LLM provider timed out.",
                }
            },
        ) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail={
                "error": {
                    "code": "upstream_connection_error",
                    "message": f"Failed to reach upstream LLM provider: {type(exc).__name__}",
                }
            },
        ) from exc

    if response.status_code >= 400:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail={
                "error": {
                    "code": "upstream_error",
                    "message": f"Upstream LLM returned HTTP {response.status_code}.",
                }
            },
        )

    return response.json()


def _security_headers(
    client: AuthenticatedClient,
    *,
    latency_ms: float,
    risk_score: float,
    audit_hash: str,
) -> dict[str, str]:
    """Build standard rate-limit and PromptShield inspection response headers."""
    return {
        "X-RateLimit-Limit": str(client.rate_limit.limit),
        "X-RateLimit-Remaining": str(client.rate_limit.remaining),
        "X-PromptShield-Latency-Ms": f"{latency_ms:.3f}",
        "X-PromptShield-Risk-Score": f"{risk_score:.4f}",
        "X-PromptShield-Audit-Hash": audit_hash,
    }


@router.post("/v1/chat/completions")
async def chat_completions_proxy(
    payload: ChatCompletionRequest,
    request: Request,
    client: AuthenticatedClient = Depends(authenticate_and_rate_limit),
    db: AsyncSession = Depends(get_db),
) -> JSONResponse:
    """Bidirectionally inspect, enforce policy on, and proxy OpenAI chat completions."""
    if payload.stream:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "error": {
                    "code": "streaming_not_supported",
                    "message": "Streaming (stream=true) is not supported; use stream=false for full outbound DLP inspection.",
                }
            },
        )

    start_ns = time.perf_counter_ns()
    raw_messages = [msg.model_dump() for msg in payload.messages]
    prompt_preview = _extract_prompt_preview(raw_messages)

    # Step 1: Inbound Prompt Inspection
    input_scan = await scan_input(raw_messages, max_chars=client.policy.max_prompt_chars)
    input_inspect_ns = time.perf_counter_ns() - start_ns

    if input_scan.risk_score >= client.policy.input_block_threshold:
        latency_ms = round(input_inspect_ns / 1_000_000, 3)
        event = await append_security_event(
            db,
            {
                "api_key_id": client.api_key.id,
                "direction": "INPUT",
                "owasp_category": input_scan.owasp_category,
                "risk_score": input_scan.risk_score,
                "action_taken": "BLOCKED",
                "scanner_triggered": input_scan.scanner_triggered,
                "payload_snippet": prompt_preview,
                "latency_ms": latency_ms,
            },
        )
        return JSONResponse(
            status_code=status.HTTP_403_FORBIDDEN,
            content={
                "error": {
                    "code": "prompt_injection_blocked",
                    "message": "Request blocked by PromptShield input security policy.",
                    "owasp_category": input_scan.owasp_category,
                    "risk_score": input_scan.risk_score,
                    "scanner_triggered": input_scan.scanner_triggered,
                    "matched_patterns": input_scan.matched_patterns,
                    "event_hash": event.event_hash,
                }
            },
            headers=_security_headers(
                client,
                latency_ms=latency_ms,
                risk_score=input_scan.risk_score,
                audit_hash=event.event_hash,
            ),
        )

    if input_scan.is_malicious:
        # Policy allowed the prompt (e.g., audit_only mode); record FLAGGED input event.
        await append_security_event(
            db,
            {
                "api_key_id": client.api_key.id,
                "direction": "INPUT",
                "owasp_category": input_scan.owasp_category,
                "risk_score": input_scan.risk_score,
                "action_taken": "FLAGGED",
                "scanner_triggered": input_scan.scanner_triggered,
                "payload_snippet": prompt_preview,
                "latency_ms": round(input_inspect_ns / 1_000_000, 3),
            },
        )

    # Step 2: Forward to Upstream LLM (or Mock Upstream)
    upstream_data = await _forward_to_upstream(request, payload)

    # Step 3: Outbound DLP & Secret Redaction
    out_start_ns = time.perf_counter_ns()
    choices = upstream_data.get("choices") or []
    combined_output_risk = 0.0
    any_secrets = False
    any_sensitive = False
    all_detections: list[dict[str, Any]] = []
    sanitized_snippets: list[str] = []

    for choice in choices:
        message = choice.get("message")
        if not isinstance(message, dict):
            continue
        content = message.get("content")
        if not isinstance(content, str):
            continue

        output_scan = scan_output(content, redact_pii=client.policy.output_redact_pii)
        if output_scan.has_sensitive_data:
            any_sensitive = True
            any_secrets = any_secrets or output_scan.has_secrets
            combined_output_risk = max(combined_output_risk, output_scan.risk_score)
            all_detections.extend(output_scan.detections)
            if client.policy.output_redact_pii:
                message["content"] = output_scan.sanitized_text
            sanitized_snippets.append(output_scan.sanitized_text)
        else:
            sanitized_snippets.append(content)

    output_inspect_ns = time.perf_counter_ns() - out_start_ns
    total_inspection_ms = round((input_inspect_ns + output_inspect_ns) / 1_000_000, 3)
    overall_risk = max(input_scan.risk_score, combined_output_risk)
    output_preview = ("\n".join(sanitized_snippets) if sanitized_snippets else prompt_preview)[:500]

    should_block_output = (
        (any_secrets and client.policy.output_block_secrets)
        or (any_sensitive and client.policy.block_on_output_leak)
    )

    if should_block_output:
        # Always redact snippet before persisting to audit log so secrets are never stored in plaintext.
        redacted_audit_snippet = scan_output(output_preview, redact_pii=True).sanitized_text
        event = await append_security_event(
            db,
            {
                "api_key_id": client.api_key.id,
                "direction": "OUTPUT",
                "owasp_category": "LLM02_SENSITIVE_INFO_DISCLOSURE",
                "risk_score": combined_output_risk,
                "action_taken": "BLOCKED",
                "scanner_triggered": "OutputDLPScanner",
                "payload_snippet": redacted_audit_snippet,
                "latency_ms": total_inspection_ms,
            },
        )
        return JSONResponse(
            status_code=status.HTTP_403_FORBIDDEN,
            content={
                "error": {
                    "code": "output_dlp_blocked",
                    "message": "Upstream response blocked due to sensitive data disclosure policy.",
                    "owasp_category": "LLM02_SENSITIVE_INFO_DISCLOSURE",
                    "risk_score": combined_output_risk,
                    "detections": all_detections,
                    "event_hash": event.event_hash,
                }
            },
            headers=_security_headers(
                client,
                latency_ms=total_inspection_ms,
                risk_score=overall_risk,
                audit_hash=event.event_hash,
            ),
        )

    if any_sensitive:
        if client.policy.output_redact_pii:
            action_taken = "REDACTED"
            audit_snippet = output_preview
        else:
            action_taken = "FLAGGED"
            audit_snippet = scan_output(output_preview, redact_pii=True).sanitized_text
        event = await append_security_event(
            db,
            {
                "api_key_id": client.api_key.id,
                "direction": "OUTPUT",
                "owasp_category": "LLM02_SENSITIVE_INFO_DISCLOSURE",
                "risk_score": combined_output_risk,
                "action_taken": action_taken,
                "scanner_triggered": "OutputDLPScanner",
                "payload_snippet": audit_snippet,
                "latency_ms": total_inspection_ms,
            },
        )
    else:
        event = await append_security_event(
            db,
            {
                "api_key_id": client.api_key.id,
                "direction": "OUTPUT",
                "owasp_category": "CLEAN",
                "risk_score": overall_risk,
                "action_taken": "ALLOWED",
                "scanner_triggered": (
                    None
                    if input_scan.scanner_triggered == "NONE"
                    else input_scan.scanner_triggered
                ),
                "payload_snippet": output_preview,
                "latency_ms": total_inspection_ms,
            },
        )

    return JSONResponse(
        status_code=status.HTTP_200_OK,
        content=upstream_data,
        headers=_security_headers(
            client,
            latency_ms=total_inspection_ms,
            risk_score=overall_risk,
            audit_hash=event.event_hash,
        ),
    )
