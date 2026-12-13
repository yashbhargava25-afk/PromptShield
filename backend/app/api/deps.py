import hashlib
from dataclasses import dataclass

from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import ApiKey
from app.db.session import get_db
from app.security.policy_engine import PolicyProfileConfig, policy_engine
from app.security.rate_limiter import RateLimitResult, rate_limiter


@dataclass(frozen=True)
class AuthenticatedClient:
    """Authenticated API key context, active policy profile, and rate-limit state."""

    api_key: ApiKey
    policy: PolicyProfileConfig
    rate_limit: RateLimitResult


def _extract_bearer_token(authorization: str | None) -> str:
    """Parse Bearer token from Authorization header or raise HTTP 401."""
    if not authorization:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error": {
                    "code": "missing_authorization",
                    "message": "Authorization header with Bearer API key is required.",
                }
            },
            headers={"WWW-Authenticate": "Bearer"},
        )
    parts = authorization.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error": {
                    "code": "invalid_authorization_header",
                    "message": "Authorization header must use format 'Bearer <api_key>'.",
                }
            },
            headers={"WWW-Authenticate": "Bearer"},
        )
    return parts[1].strip()


async def authenticate_and_rate_limit(
    request: Request,
    authorization: str | None = Header(default=None),
    db: AsyncSession = Depends(get_db),
) -> AuthenticatedClient:
    """Authenticate Bearer token against PostgreSQL ApiKey and enforce Redis RPM limit."""
    raw_token = _extract_bearer_token(authorization)
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

    stmt = select(ApiKey).where(ApiKey.key_hash == token_hash)
    api_key = (await db.execute(stmt)).scalar_one_or_none()

    if api_key is None or not api_key.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error": {
                    "code": "invalid_api_key",
                    "message": "The provided API key is invalid or inactive.",
                }
            },
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        policy = policy_engine.get_profile(api_key.policy_profile)
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={
                "error": {
                    "code": "invalid_policy_profile",
                    "message": f"Configured policy profile '{api_key.policy_profile}' does not exist.",
                }
            },
        ) from exc

    rate_limit = await rate_limiter.check_rate_limit(
        redis_client=request.app.state.redis,
        api_key_id=str(api_key.id),
        limit_rpm=api_key.rate_limit_rpm,
    )
    if not rate_limit.allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={
                "error": {
                    "code": "rate_limit_exceeded",
                    "message": (
                        f"Rate limit of {rate_limit.limit} requests per minute exceeded."
                    ),
                }
            },
            headers={
                "X-RateLimit-Limit": str(rate_limit.limit),
                "X-RateLimit-Remaining": "0",
                "Retry-After": str(rate_limit.reset_after_seconds),
            },
        )

    return AuthenticatedClient(
        api_key=api_key,
        policy=policy,
        rate_limit=rate_limit,
    )
