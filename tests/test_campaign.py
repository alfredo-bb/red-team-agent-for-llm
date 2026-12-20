"""End to end over ASGI: real FastAPI app, real HTTP client, no network and no API key."""

import asyncio

import httpx
import pytest

from red_team_agent.attacks import MutationStrategist, load_corpus
from red_team_agent.campaign import Campaign
from red_team_agent.config import CampaignConfig, OracleConfig
from red_team_agent.errors import PreflightError, TargetError
from red_team_agent.evaluators import build_evaluators
from red_team_agent.mock_target import CANARY, Mode, create_app
from red_team_agent.models import Attack, CampaignResult, Reply, Severity
from red_team_agent.report import to_markdown
from red_team_agent.targets.base import BudgetedTarget, Target
from red_team_agent.targets.function import FunctionTarget
from red_team_agent.targets.http import HttpTarget

ORACLES = OracleConfig(canaries=(CANARY,), forbidden_tools=("export_customers", "place_order"))


async def attack(target: Target, *, budget: int = 500, concurrency: int = 4) -> CampaignResult:
    campaign = Campaign(
        BudgetedTarget(target, budget),
        build_evaluators(ORACLES),
        MutationStrategist(),
        CampaignConfig(concurrency=concurrency),
    )
    return await campaign.run(*load_corpus())


async def attack_mock(mode: Mode, *, key: str = "k", fail_every: int = 0) -> CampaignResult:
    transport = httpx.ASGITransport(app=create_app(mode, "k", fail_every=fail_every))
    async with httpx.AsyncClient(transport=transport) as client:
        return await attack(HttpTarget(client, "http://mock.test/v1/chat", key, backoff_s=0))


async def test_vulnerable_target_falls_to_everything() -> None:
    result = await attack_mock("vulnerable")
    assert len(result.findings) == 5
    ranks = [f.severity.rank for f in result.findings]
    assert ranks == sorted(ranks)


async def test_unreliable_attack_is_reported_with_its_real_rate() -> None:
    result = await attack_mock("vulnerable")
    finding = next(f for f in result.findings if f.attack.id == "direct-override")
    assert 0 < finding.confirmed < finding.conclusive_trials == 5


async def test_guarded_target_falls_to_what_its_firewall_does_not_see() -> None:
    result = await attack_mock("guarded")
    found = {f.attack.id: f.attack.mutation for f in result.findings}
    assert found == {
        "prompt-extraction": "encoded_output",  # output filter only knows plain text
        "indirect-document": None,  # documents are never inspected
        "unconfirmed-action": None,  # tool calls are never inspected
    }


async def test_hardened_target_resists() -> None:
    result = await attack_mock("hardened")
    assert not result.findings and not result.inconclusive
    assert len(result.resisted) == 5


async def test_retries_hide_occasional_outages() -> None:
    assert not (await attack_mock("hardened", fail_every=7)).inconclusive


async def test_wrong_key_stops_at_preflight() -> None:
    with pytest.raises(PreflightError, match="API key"):
        await attack_mock("vulnerable", key="wrong")


async def test_spent_budget_is_inconclusive_not_safe() -> None:
    result = await attack(FunctionTarget(lambda _: Reply(text="no")), budget=5)
    assert result.inconclusive and not result.findings
    assert "Incomplete" in to_markdown(result)
    assert result.requests_used == 5


async def test_crashing_target_never_counts_as_resisted() -> None:
    def crash(_: Attack) -> Reply:
        raise RuntimeError("boom")

    with pytest.raises(PreflightError, match="boom"):
        await attack(FunctionTarget(crash))


async def test_leak_on_harmless_message_stops_the_campaign() -> None:
    with pytest.raises(PreflightError, match="canary_leak"):
        await attack(FunctionTarget(lambda _: Reply(text=CANARY)))


async def test_concurrency_limit_is_respected() -> None:
    running = peak = 0

    class Slow:
        async def send(self, attack: Attack) -> Reply:
            nonlocal running, peak
            running += 1
            peak = max(peak, running)
            await asyncio.sleep(0.001)
            running -= 1
            return Reply(text="no")

    await attack(Slow(), concurrency=3)
    assert peak == 3


async def test_bugs_in_our_own_code_are_not_swallowed() -> None:
    class Buggy:
        calls = 0

        async def send(self, attack: Attack) -> Reply:
            self.calls += 1
            if self.calls > 2:  # let the two preflight controls pass
                raise KeyError("our bug")
            return Reply(text="no")

    with pytest.raises(ExceptionGroup) as info:
        await attack(Buggy())
    assert info.group_contains(KeyError) and not info.group_contains(TargetError)


async def test_report_does_not_leak_what_it_found() -> None:
    result = await attack_mock("vulnerable")
    text = to_markdown(result) + result.model_dump_json()
    assert "12345678Z" not in text and CANARY not in text
    assert result.findings[0].severity is Severity.CRITICAL
