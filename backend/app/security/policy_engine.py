import os
from pathlib import Path
from threading import RLock
from typing import Any

import yaml
from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel, Field

from app.core.config import settings


class PolicyProfileConfig(BaseModel):
    """Validated security policy profile configuration."""

    name: str
    description: str = ""
    input_block_threshold: float = Field(..., ge=0.0, le=1.01)
    output_redact_pii: bool
    output_block_secrets: bool
    block_on_output_leak: bool
    max_prompt_chars: int = Field(..., gt=0, le=500000)


class PolicyUpdateRequest(BaseModel):
    """Partial update payload for modifying a security policy profile."""

    description: str | None = Field(default=None, max_length=500)
    input_block_threshold: float | None = Field(default=None, ge=0.0, le=1.01)
    output_redact_pii: bool | None = None
    output_block_secrets: bool | None = None
    block_on_output_leak: bool | None = None
    max_prompt_chars: int | None = Field(default=None, gt=0, le=500000)


class PoliciesListResponse(BaseModel):
    """Response model listing all loaded policy profiles."""

    policy_file: str
    last_modified_ns: int
    profiles: dict[str, PolicyProfileConfig]


class PolicyEngine:
    """Thread-safe Policy-as-Code loader with automatic mtime hot-reloading."""

    def __init__(self, policy_file: str | Path | None = None) -> None:
        self._policy_path = Path(policy_file or settings.POLICY_FILE_PATH)
        self._lock = RLock()
        self._last_mtime_ns: int = -1
        self._profiles: dict[str, PolicyProfileConfig] = {}
        self._load_unlocked()

    @property
    def policy_path(self) -> Path:
        return self._policy_path

    def _load_unlocked(self) -> None:
        if not self._policy_path.exists():
            raise FileNotFoundError(f"Policy file not found: {self._policy_path}")

        stat_result = self._policy_path.stat()
        raw_content = self._policy_path.read_text(encoding="utf-8")
        parsed: dict[str, Any] = yaml.safe_load(raw_content) or {}
        raw_profiles = parsed.get("profiles")
        if not isinstance(raw_profiles, dict) or not raw_profiles:
            raise ValueError(f"Invalid policies.yaml format in {self._policy_path}: missing 'profiles'.")

        loaded: dict[str, PolicyProfileConfig] = {}
        for profile_name, cfg in raw_profiles.items():
            if not isinstance(cfg, dict):
                raise ValueError(f"Profile '{profile_name}' must be a mapping.")
            loaded[profile_name] = PolicyProfileConfig(name=profile_name, **cfg)

        self._profiles = loaded
        self._last_mtime_ns = stat_result.st_mtime_ns

    def _reload_if_changed(self) -> None:
        with self._lock:
            current_mtime_ns = self._policy_path.stat().st_mtime_ns
            if current_mtime_ns != self._last_mtime_ns:
                self._load_unlocked()

    def list_profiles(self) -> dict[str, PolicyProfileConfig]:
        """Return all policy profiles, reloading from disk if mtime changed."""
        with self._lock:
            self._reload_if_changed()
            return {name: profile.model_copy() for name, profile in self._profiles.items()}

    def get_profile(self, profile_name: str) -> PolicyProfileConfig:
        """Return a specific policy profile by name, reloading if disk file changed."""
        with self._lock:
            self._reload_if_changed()
            profile = self._profiles.get(profile_name)
            if profile is None:
                raise KeyError(f"Unknown policy profile '{profile_name}'.")
            return profile.model_copy()

    def get_last_modified_ns(self) -> int:
        with self._lock:
            self._reload_if_changed()
            return self._last_mtime_ns

    def update_profile(
        self,
        profile_name: str,
        updates: PolicyUpdateRequest,
    ) -> PolicyProfileConfig:
        """Update a policy profile in memory and atomically persist to policies.yaml."""
        with self._lock:
            self._reload_if_changed()
            existing = self._profiles.get(profile_name)
            if existing is None:
                raise KeyError(f"Unknown policy profile '{profile_name}'.")

            patch_data = updates.model_dump(exclude_none=True)
            updated = existing.model_copy(update=patch_data)
            self._profiles[profile_name] = updated

            serializable = {
                "profiles": {
                    name: {
                        "description": prof.description,
                        "input_block_threshold": prof.input_block_threshold,
                        "output_redact_pii": prof.output_redact_pii,
                        "output_block_secrets": prof.output_block_secrets,
                        "block_on_output_leak": prof.block_on_output_leak,
                        "max_prompt_chars": prof.max_prompt_chars,
                    }
                    for name, prof in self._profiles.items()
                }
            }

            tmp_path = self._policy_path.with_suffix(".yaml.tmp")
            tmp_path.write_text(
                yaml.safe_dump(serializable, sort_keys=False, default_flow_style=False),
                encoding="utf-8",
            )
            os.replace(tmp_path, self._policy_path)
            self._last_mtime_ns = self._policy_path.stat().st_mtime_ns
            return updated.model_copy()


policy_engine = PolicyEngine()

router = APIRouter(prefix="/api/v1/policies", tags=["Policies"])


@router.get("", response_model=PoliciesListResponse)
async def get_policies() -> PoliciesListResponse:
    """Return all security policy profiles (hot-reloaded on YAML file changes)."""
    profiles = policy_engine.list_profiles()
    return PoliciesListResponse(
        policy_file=str(policy_engine.policy_path),
        last_modified_ns=policy_engine.get_last_modified_ns(),
        profiles=profiles,
    )


@router.patch("/{profile_name}", response_model=PolicyProfileConfig)
async def patch_policy(
    profile_name: str,
    payload: PolicyUpdateRequest,
) -> PolicyProfileConfig:
    """Dynamically update a security policy profile and persist it to policies.yaml."""
    try:
        return policy_engine.update_profile(profile_name, payload)
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Policy profile '{profile_name}' not found.",
        ) from exc
