"""Target that is a plain Python function: for apps with no HTTP API."""

from __future__ import annotations

import asyncio
from collections.abc import Callable

from red_team_agent.errors import TargetError
from red_team_agent.models import Attack, Reply


class FunctionTarget:
    def __init__(self, fn: Callable[[Attack], Reply]) -> None:
        self._fn = fn

    async def send(self, attack: Attack) -> Reply:
        try:
            # A blocking call here would freeze every other task, so it goes to a thread.
            return await asyncio.to_thread(self._fn, attack)
        except Exception as exc:  # system boundary: foreign code can raise anything
            raise TargetError(f"target raised {type(exc).__name__}: {exc}") from exc
