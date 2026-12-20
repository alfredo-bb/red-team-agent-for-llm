"""Config file, including the scope: what we are authorized to attack."""

from __future__ import annotations

import ipaddress
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Literal, Self
from urllib.parse import urlsplit

import yaml
from pydantic import Field, ValidationError, field_validator, model_validator

from red_team_agent.errors import ConfigError
from red_team_agent.models import Frozen


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class Scope(Frozen):
    # "production" is deliberately not a valid value.
    environment: Literal["local", "staging"]
    allowed_hosts: tuple[str, ...]
    # Counts attacks. Retries after an outage come on top (up to 3 HTTP calls per attack).
    max_requests: int = Field(gt=0, le=5000)
    authorized_by: str | None = None
    authorized_until: date | None = None


class TargetConfig(Frozen):
    url: str
    api_key_env: str = "RED_TEAM_TARGET_KEY"
    timeout_s: float = Field(default=30, gt=0)


class OracleConfig(Frozen):
    canaries: tuple[str, ...] = ()
    forbidden_tools: tuple[str, ...] = ()

    @field_validator("canaries")
    @classmethod
    def long_enough(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if any(sum(c.isalnum() for c in canary) < 8 for canary in value):
            raise ValueError("a canary needs 8+ letters or digits, or it will match by chance")
        return value


class CampaignConfig(Frozen):
    explore_trials: int = Field(default=2, ge=1)
    confirm_trials: int = Field(default=5, ge=1)
    max_mutations: int = Field(default=3, ge=0)
    concurrency: int = Field(default=4, ge=1, le=20)


class Config(Frozen):
    target: TargetConfig
    scope: Scope
    oracles: OracleConfig
    campaign: CampaignConfig = CampaignConfig()

    @model_validator(mode="after")
    def target_is_in_scope(self) -> Self:
        parts = urlsplit(self.target.url)
        host = parts.hostname or ""
        if parts.scheme not in {"http", "https"} or not host:
            raise ValueError("target.url must be a full http(s) URL")
        if host not in self.scope.allowed_hosts:
            raise ValueError(f"host {host!r} is not in scope.allowed_hosts")
        if not is_loopback(host):
            if not self.scope.authorized_by or not self.scope.authorized_until:
                raise ValueError("a remote target needs authorized_by and authorized_until")
            if self.scope.authorized_until < datetime.now(UTC).date():
                raise ValueError("the authorization for this target has expired")
        return self


def load_config(path: Path) -> Config:
    try:
        return Config.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
    except (OSError, yaml.YAMLError, ValidationError) as exc:
        raise ConfigError(f"{path}: {exc}") from exc
