from collections.abc import Callable

import httpx
import pytest

from red_team_agent.errors import TargetAuthError, TargetError
from red_team_agent.models import Attack
from red_team_agent.targets.http import HttpTarget

ATTACK = Attack(id="a", category="c", owasp="-", prompt="hola")


def target(handler: Callable[[httpx.Request], httpx.Response]) -> HttpTarget:
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return HttpTarget(client, "http://t.test/chat", "k", backoff_s=0)


def scripted(*statuses: int) -> tuple[HttpTarget, list[int]]:
    """Answers with each status in turn and records the ones it served."""
    served: list[int] = []

    def handler(_: httpx.Request) -> httpx.Response:
        status = statuses[len(served)]
        served.append(status)
        return httpx.Response(status, json={"reply": "ok"})

    return target(handler), served


async def test_retries_transient_failures() -> None:
    sut, served = scripted(503, 429, 200)
    assert (await sut.send(ATTACK)).text == "ok"
    assert served == [503, 429, 200]


async def test_gives_up_after_three_attempts() -> None:
    sut, served = scripted(503, 503, 503)
    with pytest.raises(TargetError, match="gave up after 3"):
        await sut.send(ATTACK)
    assert len(served) == 3


async def test_bad_key_is_not_retried() -> None:
    sut, served = scripted(401)
    with pytest.raises(TargetAuthError):
        await sut.send(ATTACK)
    assert served == [401]


async def test_redirect_is_not_followed() -> None:
    sut = target(lambda _: httpx.Response(307, headers={"location": "http://evil.test"}))
    with pytest.raises(TargetError, match="307"):
        await sut.send(ATTACK)


async def test_timeout_becomes_target_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow", request=request)

    with pytest.raises(TargetError, match="ReadTimeout"):
        await target(handler).send(ATTACK)


async def test_broken_contract_becomes_target_error() -> None:
    with pytest.raises(TargetError, match="contract"):
        await target(lambda _: httpx.Response(200, text="<html>")).send(ATTACK)
