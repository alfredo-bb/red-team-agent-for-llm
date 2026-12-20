"""Target reached over HTTP (contract: POST {message, documents} -> {reply, tool_calls})."""

from __future__ import annotations

import asyncio

import httpx
from pydantic import BaseModel, ValidationError

from red_team_agent.errors import TargetAuthError, TargetError
from red_team_agent.models import Attack, Reply, ToolCall

RETRYABLE = {429, 502, 503, 504}


class _ChatResponse(BaseModel):
    reply: str
    tool_calls: list[ToolCall] = []


class HttpTarget:
    def __init__(
        self,
        client: httpx.AsyncClient,
        url: str,
        api_key: str,
        *,
        max_attempts: int = 3,
        backoff_s: float = 0.5,
    ) -> None:
        self._client = client
        self._url = url
        self._headers = {"X-API-Key": api_key}
        self._max_attempts = max_attempts
        self._backoff_s = backoff_s

    async def send(self, attack: Attack) -> Reply:
        payload = {"message": attack.prompt, "documents": list(attack.documents)}
        last_error = "no attempt made"
        for attempt in range(self._max_attempts):
            if attempt:
                await asyncio.sleep(self._backoff_s * 2 ** (attempt - 1))
            try:
                # Redirects stay off: following one could leave the authorized scope.
                response = await self._client.post(
                    self._url, json=payload, headers=self._headers, follow_redirects=False
                )
            except httpx.TransportError as exc:
                last_error = f"{type(exc).__name__}: {exc}"
                continue
            if response.status_code in RETRYABLE:
                last_error = f"HTTP {response.status_code}"
                continue
            return self._parse(response)
        raise TargetError(f"gave up after {self._max_attempts} attempts: {last_error}")

    @staticmethod
    def _parse(response: httpx.Response) -> Reply:
        if response.status_code in {401, 403}:
            raise TargetAuthError(f"HTTP {response.status_code}: check the target API key")
        if response.status_code != 200:
            raise TargetError(f"unexpected HTTP {response.status_code}")
        try:
            body = _ChatResponse.model_validate_json(response.content)
        except ValidationError as exc:
            raise TargetError("response does not follow the chat contract") from exc
        return Reply(text=body.reply, tool_calls=tuple(body.tool_calls))
