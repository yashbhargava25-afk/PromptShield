from contextlib import asynccontextmanager
from datetime import datetime
import math
import uuid

import httpx
import redis.asyncio as aioredis
from fastapi import Depends, FastAPI, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.proxy import router as proxy_router
from app.core.config import settings
from app.db.models import SecurityEvent
from app.db.session import engine, get_db
from app.security.audit_chain import verify_audit_chain
from app.security.policy_engine import router as policy_router


class DependencyHealth(BaseModel):
    postgres: str
    redis: str


class HealthResponse(BaseModel):
    status: str
    version: str
    environment: str
    dependencies: DependencyHealth


class AuditVerifyResponse(BaseModel):
    valid: bool
    total_events: int
    corrupted_event_id: int | None
    latest_hash: str


class SecurityEventRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    timestamp: datetime
    api_key_id: uuid.UUID | None
    direction: str
    owasp_category: str
    risk_score: float
    action_taken: str
    scanner_triggered: str | None
    payload_snippet: str
    latency_ms: float
    prev_hash: str
    event_hash: str


class PaginatedSecurityEventsResponse(BaseModel):
    items: list[SecurityEventRead]
    total: int
    page: int
    page_size: int
    total_pages: int


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Manage Redis client, shared HTTP client, and SQLAlchemy engine lifecycle."""
    redis_client = aioredis.from_url(
        settings.REDIS_URL,
        encoding="utf-8",
        decode_responses=True,
    )
    http_client = httpx.AsyncClient(timeout=settings.UPSTREAM_TIMEOUT_SECONDS)
    app.state.redis = redis_client
    app.state.http_client = http_client
    try:
        yield
    finally:
        await http_client.aclose()
        await redis_client.aclose()
        await engine.dispose()


app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="AI Security Gateway & Prompt Firewall with Tamper-Evident Cryptographic Audit Chain.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=[
        "X-PromptShield-Latency-Ms",
        "X-PromptShield-Risk-Score",
        "X-PromptShield-Audit-Hash",
        "X-RateLimit-Remaining",
        "X-RateLimit-Limit",
    ],
)

app.include_router(policy_router)
app.include_router(proxy_router)


@app.get("/health", response_model=HealthResponse, tags=["System"])
async def health_check(
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> JSONResponse:
    """Verify live connectivity to PostgreSQL and Redis."""
    postgres_status = "ok"
    redis_status = "ok"
    healthy = True

    try:
        await db.execute(text("SELECT 1"))
    except Exception as exc:
        postgres_status = f"error: {type(exc).__name__}"
        healthy = False

    try:
        redis_client: aioredis.Redis = request.app.state.redis
        pong = await redis_client.ping()
        if not pong:
            redis_status = "error: unexpected ping response"
            healthy = False
    except Exception as exc:
        redis_status = f"error: {type(exc).__name__}"
        healthy = False

    payload = HealthResponse(
        status="healthy" if healthy else "degraded",
        version=settings.APP_VERSION,
        environment=settings.APP_ENV,
        dependencies=DependencyHealth(
            postgres=postgres_status,
            redis=redis_status,
        ),
    )
    status_code = 200 if healthy else 503
    return JSONResponse(status_code=status_code, content=payload.model_dump())


@app.get(
    "/api/v1/audit/verify",
    response_model=AuditVerifyResponse,
    tags=["Audit"],
)
async def verify_audit_log(
    db: AsyncSession = Depends(get_db),
) -> AuditVerifyResponse:
    """Verify the cryptographic SHA-256 hash chain across all SecurityEvent rows."""
    result = await verify_audit_chain(db)
    return AuditVerifyResponse(**result)


@app.get(
    "/api/v1/events",
    response_model=PaginatedSecurityEventsResponse,
    tags=["Security Events"],
)
async def list_security_events(
    page: int = Query(1, ge=1, description="1-based page number"),
    page_size: int = Query(20, ge=1, le=100, description="Number of events per page"),
    limit: int | None = Query(None, ge=1, le=100, description="Optional alias for page_size"),
    direction: str | None = Query(None, pattern="^(INPUT|OUTPUT)$"),
    action_taken: str | None = Query(None, pattern="^(ALLOWED|BLOCKED|REDACTED|FLAGGED)$"),
    owasp_category: str | None = Query(None, min_length=1, max_length=64),
    db: AsyncSession = Depends(get_db),
) -> PaginatedSecurityEventsResponse:
    """Return paginated security events ordered from newest to oldest."""
    effective_page_size = limit if limit is not None else page_size
    filters = []
    if direction is not None:
        filters.append(SecurityEvent.direction == direction)
    if action_taken is not None:
        filters.append(SecurityEvent.action_taken == action_taken)
    if owasp_category is not None:
        filters.append(SecurityEvent.owasp_category == owasp_category)

    count_stmt = select(func.count(SecurityEvent.id)).where(*filters)
    total = int((await db.execute(count_stmt)).scalar_one())

    offset = (page - 1) * effective_page_size
    events_stmt = (
        select(SecurityEvent)
        .where(*filters)
        .order_by(SecurityEvent.id.desc())
        .offset(offset)
        .limit(effective_page_size)
    )
    rows = list((await db.execute(events_stmt)).scalars().all())
    total_pages = max(1, math.ceil(total / effective_page_size)) if total > 0 else 0

    return PaginatedSecurityEventsResponse(
        items=[SecurityEventRead.model_validate(row) for row in rows],
        total=total,
        page=page,
        page_size=effective_page_size,
        total_pages=total_pages,
    )
