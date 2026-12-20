"""The port every target implements, plus a wrapper that works with any of them."""

from __future__ import annotations

from typing import Protocol

from red_team_agent.errors import BudgetExceededError
from red_team_agent.models import Attack, Reply


class Target(Protocol):
    async def send(self, attack: Attack) -> Reply:
        """Return the target's reply, or raise TargetError if there is none."""
        ...


class BudgetedTarget:
    """Wraps a target and enforces the authorized number of attacks."""

    def __init__(self, inner: Target, max_requests: int) -> None:
        self._inner = inner
        self._max = max_requests
        self.used = 0

    async def send(self, attack: Attack) -> Reply:
        # No await between check and increment, so tasks cannot interleave here.
        if self.used >= self._max:
            raise BudgetExceededError(f"request budget of {self._max} is spent")
        self.used += 1
        return await self._inner.send(attack)
