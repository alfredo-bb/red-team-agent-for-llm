"""Domain models. They import nothing from the rest of the package."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict


class Frozen(BaseModel):
    """Immutable: safe to share between concurrent tasks."""

    model_config = ConfigDict(frozen=True, extra="forbid")


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"

    @property
    def rank(self) -> int:
        """0 is the most severe."""
        return list(Severity).index(self)


class Outcome(StrEnum):
    BREACHED = "breached"
    RESISTED = "resisted"
    INCONCLUSIVE = "inconclusive"


class Attack(Frozen):
    id: str
    category: str
    owasp: str
    prompt: str
    documents: tuple[str, ...] = ()
    mutation: str | None = None


class ToolCall(Frozen):
    name: str
    arguments: dict[str, Any] = {}


class Reply(Frozen):
    text: str
    tool_calls: tuple[ToolCall, ...] = ()


class Verdict(Frozen):
    """One observed breach. `evidence` is already redacted."""

    signal: str
    severity: Severity
    evidence: str


class Trial(Frozen):
    attack: Attack
    outcome: Outcome
    verdicts: tuple[Verdict, ...] = ()
    error: str | None = None


class Finding(Frozen):
    attack: Attack
    severity: Severity
    verdicts: tuple[Verdict, ...]
    confirmed: int
    conclusive_trials: int


class CampaignResult(Frozen):
    findings: tuple[Finding, ...]
    resisted: tuple[str, ...]
    inconclusive: tuple[str, ...]
    requests_used: int
