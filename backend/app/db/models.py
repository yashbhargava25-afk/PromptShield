import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Uuid,
    func,
    true,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    """Declarative base for all PromptShield SQLAlchemy models."""


class ApiKey(Base):
    """API key record governing authentication, policy profile, and rate limits."""

    __tablename__ = "api_keys"
    __table_args__ = (
        CheckConstraint(
            "policy_profile IN ('strict', 'balanced', 'audit_only')",
            name="ck_api_keys_policy_profile",
        ),
        CheckConstraint("rate_limit_rpm > 0", name="ck_api_keys_rate_limit_positive"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    key_prefix: Mapped[str] = mapped_column(String(32), nullable=False)
    key_hash: Mapped[str] = mapped_column(
        String(64),
        unique=True,
        index=True,
        nullable=False,
    )
    owner_name: Mapped[str] = mapped_column(String(255), nullable=False)
    policy_profile: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="balanced",
        server_default="balanced",
    )
    rate_limit_rpm: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=60,
        server_default="60",
    )
    is_active: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default=true(),
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
    )

    security_events: Mapped[list["SecurityEvent"]] = relationship(
        back_populates="api_key",
        passive_deletes=True,
    )


class SecurityEvent(Base):
    """Immutable, hash-chained security audit event for every inspected LLM transaction."""

    __tablename__ = "security_events"
    __table_args__ = (
        CheckConstraint(
            "direction IN ('INPUT', 'OUTPUT')",
            name="ck_security_events_direction",
        ),
        CheckConstraint(
            "action_taken IN ('ALLOWED', 'BLOCKED', 'REDACTED', 'FLAGGED')",
            name="ck_security_events_action_taken",
        ),
        CheckConstraint(
            "risk_score >= 0.0 AND risk_score <= 1.0",
            name="ck_security_events_risk_score_range",
        ),
        CheckConstraint("latency_ms >= 0.0", name="ck_security_events_latency_nonneg"),
    )

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
        autoincrement=True,
    )
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        index=True,
    )
    api_key_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("api_keys.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    direction: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    owasp_category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    action_taken: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    scanner_triggered: Mapped[str | None] = mapped_column(String(128), nullable=True)
    payload_snippet: Mapped[str] = mapped_column(String(500), nullable=False, default="")
    latency_ms: Mapped[float] = mapped_column(Float, nullable=False)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    event_hash: Mapped[str] = mapped_column(
        String(64),
        unique=True,
        index=True,
        nullable=False,
    )

    api_key: Mapped[ApiKey | None] = relationship(back_populates="security_events")
