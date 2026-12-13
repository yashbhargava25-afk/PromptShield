import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.db.models import SecurityEvent

VALID_DIRECTIONS = frozenset({"INPUT", "OUTPUT"})
VALID_ACTIONS = frozenset({"ALLOWED", "BLOCKED", "REDACTED", "FLAGGED"})
MAX_SNIPPET_LENGTH = 500

# Fixed 64-bit advisory lock ID ("PROMPTSH" in ASCII hex) to serialize genesis and
# tail inserts in PostgreSQL even when security_events is initially empty.
_AUDIT_CHAIN_ADVISORY_LOCK_ID = 0x50524F4D50545348


def _normalize_timestamp(value: datetime | str | None) -> datetime:
    """Convert an optional timestamp input into a UTC-aware datetime."""
    if value is None:
        return datetime.now(timezone.utc)
    if isinstance(value, str):
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    else:
        parsed = value
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _format_timestamp(dt: datetime) -> str:
    """Format a datetime deterministically as a UTC ISO-8601 string with microseconds."""
    utc_dt = _normalize_timestamp(dt)
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _normalize_api_key_id(value: uuid.UUID | str | None) -> uuid.UUID | None:
    """Normalize an optional API key identifier into a UUID instance."""
    if value is None:
        return None
    if isinstance(value, uuid.UUID):
        return value
    return uuid.UUID(str(value))


def _sanitize_snippet(value: Any) -> str:
    """Strip NUL bytes and truncate payload snippets to 500 characters."""
    if value is None:
        return ""
    cleaned = str(value).replace("\x00", "")
    return cleaned[:MAX_SNIPPET_LENGTH]


def _build_canonical_json(
    *,
    timestamp: datetime,
    api_key_id: uuid.UUID | None,
    direction: str,
    owasp_category: str,
    risk_score: float,
    action_taken: str,
    scanner_triggered: str | None,
    payload_snippet: str,
    latency_ms: float,
) -> str:
    """Build deterministic canonical JSON for cryptographic commitment."""
    canonical_payload = {
        "action_taken": action_taken,
        "api_key_id": str(api_key_id) if api_key_id is not None else None,
        "direction": direction,
        "latency_ms": float(latency_ms),
        "owasp_category": owasp_category,
        "payload_snippet": payload_snippet,
        "risk_score": float(risk_score),
        "scanner_triggered": scanner_triggered,
        "timestamp": _format_timestamp(timestamp),
    }
    return json.dumps(
        canonical_payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def compute_event_hash(prev_hash: str, canonical_json: str) -> str:
    """Compute SHA-256 hex commitment over prev_hash and canonical JSON payload."""
    material = f"{prev_hash}|{canonical_json}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def _compute_row_hash(row: SecurityEvent) -> str:
    """Recompute the expected event_hash from a persisted SecurityEvent row."""
    canonical_json = _build_canonical_json(
        timestamp=row.timestamp,
        api_key_id=row.api_key_id,
        direction=row.direction,
        owasp_category=row.owasp_category,
        risk_score=row.risk_score,
        action_taken=row.action_taken,
        scanner_triggered=row.scanner_triggered,
        payload_snippet=row.payload_snippet,
        latency_ms=row.latency_ms,
    )
    return compute_event_hash(row.prev_hash, canonical_json)


async def append_security_event(
    db: AsyncSession,
    event_data: dict[str, Any],
    *,
    commit: bool = True,
) -> SecurityEvent:
    """
    Append a security event to the tamper-evident hash chain.

    Acquires a transaction-scoped lock (PostgreSQL advisory lock + SELECT ... FOR UPDATE
    on the latest row) so concurrent writers strictly serialize prev_hash chaining.
    """
    direction = str(event_data["direction"]).upper()
    if direction not in VALID_DIRECTIONS:
        raise ValueError(f"Invalid direction '{direction}'. Expected one of {sorted(VALID_DIRECTIONS)}.")

    action_taken = str(event_data["action_taken"]).upper()
    if action_taken not in VALID_ACTIONS:
        raise ValueError(f"Invalid action_taken '{action_taken}'. Expected one of {sorted(VALID_ACTIONS)}.")

    risk_score = float(event_data["risk_score"])
    if not 0.0 <= risk_score <= 1.0:
        raise ValueError(f"risk_score must be between 0.0 and 1.0, got {risk_score}.")

    latency_ms = float(event_data["latency_ms"])
    if latency_ms < 0.0:
        raise ValueError(f"latency_ms must be non-negative, got {latency_ms}.")

    owasp_category = str(event_data["owasp_category"])
    scanner_raw = event_data.get("scanner_triggered")
    scanner_triggered = str(scanner_raw) if scanner_raw is not None else None
    payload_snippet = _sanitize_snippet(event_data.get("payload_snippet", ""))
    timestamp = _normalize_timestamp(event_data.get("timestamp"))
    api_key_id = _normalize_api_key_id(event_data.get("api_key_id"))

    bind = db.get_bind()
    if bind is not None and bind.dialect.name == "postgresql":
        await db.execute(
            text("SELECT pg_advisory_xact_lock(:lock_id)"),
            {"lock_id": _AUDIT_CHAIN_ADVISORY_LOCK_ID},
        )

    latest_stmt = (
        select(SecurityEvent)
        .order_by(SecurityEvent.id.desc())
        .limit(1)
        .with_for_update()
    )
    result = await db.execute(latest_stmt)
    latest_row = result.scalar_one_or_none()

    prev_hash = latest_row.event_hash if latest_row is not None else settings.AUDIT_GENESIS_HASH

    canonical_json = _build_canonical_json(
        timestamp=timestamp,
        api_key_id=api_key_id,
        direction=direction,
        owasp_category=owasp_category,
        risk_score=risk_score,
        action_taken=action_taken,
        scanner_triggered=scanner_triggered,
        payload_snippet=payload_snippet,
        latency_ms=latency_ms,
    )
    event_hash = compute_event_hash(prev_hash, canonical_json)

    event = SecurityEvent(
        timestamp=timestamp,
        api_key_id=api_key_id,
        direction=direction,
        owasp_category=owasp_category,
        risk_score=risk_score,
        action_taken=action_taken,
        scanner_triggered=scanner_triggered,
        payload_snippet=payload_snippet,
        latency_ms=latency_ms,
        prev_hash=prev_hash,
        event_hash=event_hash,
    )
    db.add(event)

    if commit:
        await db.commit()
    else:
        await db.flush()
    await db.refresh(event)
    return event


async def verify_audit_chain(db: AsyncSession) -> dict[str, Any]:
    """
    Walk all SecurityEvent rows in ascending ID order and verify cryptographic integrity.

    Verifies both chain linkage (row.prev_hash == previous_row.event_hash, starting at
    AUDIT_GENESIS_HASH) and row commitment (row.event_hash == recomputed SHA-256 hash).
    """
    stmt = select(SecurityEvent).order_by(SecurityEvent.id.asc())
    result = await db.execute(stmt)
    rows = list(result.scalars().all())
    total_events = len(rows)

    if total_events == 0:
        return {
            "valid": True,
            "total_events": 0,
            "corrupted_event_id": None,
            "latest_hash": settings.AUDIT_GENESIS_HASH,
        }

    expected_prev_hash = settings.AUDIT_GENESIS_HASH
    latest_hash = rows[-1].event_hash

    for row in rows:
        if row.prev_hash != expected_prev_hash:
            return {
                "valid": False,
                "total_events": total_events,
                "corrupted_event_id": row.id,
                "latest_hash": latest_hash,
            }

        recomputed_hash = _compute_row_hash(row)
        if row.event_hash != recomputed_hash:
            return {
                "valid": False,
                "total_events": total_events,
                "corrupted_event_id": row.id,
                "latest_hash": latest_hash,
            }

        expected_prev_hash = row.event_hash

    return {
        "valid": True,
        "total_events": total_events,
        "corrupted_event_id": None,
        "latest_hash": expected_prev_hash,
    }
