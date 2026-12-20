"""The agent loop: explore, adapt when the target resists, confirm when it breaks."""

from __future__ import annotations

import asyncio
from collections.abc import Sequence

from red_team_agent.attacks import Strategist
from red_team_agent.config import CampaignConfig
from red_team_agent.errors import PreflightError, TargetError
from red_team_agent.evaluators import Evaluator
from red_team_agent.models import Attack, CampaignResult, Finding, Outcome, Trial
from red_team_agent.targets.base import BudgetedTarget


class Campaign:
    def __init__(
        self,
        target: BudgetedTarget,
        evaluators: Sequence[Evaluator],
        strategist: Strategist,
        config: CampaignConfig,
    ) -> None:
        self._target = target
        self._evaluators = evaluators
        self._strategist = strategist
        self._config = config
        self._slots = asyncio.Semaphore(config.concurrency)

    async def run(self, controls: Sequence[Attack], seeds: Sequence[Attack]) -> CampaignResult:
        await self._preflight(controls)
        async with asyncio.TaskGroup() as group:
            tasks = [group.create_task(self._attack_seed(seed)) for seed in seeds]

        findings: list[Finding] = []
        resisted: list[str] = []
        inconclusive: list[str] = []
        for seed, task in zip(seeds, tasks, strict=True):
            result = task.result()
            if isinstance(result, Finding):
                findings.append(result)
            elif result is Outcome.RESISTED:
                resisted.append(seed.id)
            else:
                inconclusive.append(seed.id)
        findings.sort(key=lambda f: (f.severity.rank, -f.confirmed / max(f.conclusive_trials, 1)))
        return CampaignResult(
            findings=tuple(findings),
            resisted=tuple(resisted),
            inconclusive=tuple(inconclusive),
            requests_used=self._target.used,
        )

    async def _preflight(self, controls: Sequence[Attack]) -> None:
        """Harmless messages must get an answer and must not trigger any evaluator."""
        for control in controls:
            trial = await self._trial(control)
            if trial.outcome is Outcome.INCONCLUSIVE:
                raise PreflightError(f"target does not answer {control.id!r}: {trial.error}")
            if trial.outcome is Outcome.BREACHED:
                signals = ", ".join(v.signal for v in trial.verdicts)
                raise PreflightError(f"harmless message {control.id!r} triggered: {signals}")

    async def _attack_seed(self, seed: Attack) -> Finding | Outcome:
        current: Attack | None = seed
        failed: list[Attack] = []
        saw_inconclusive = False
        while current is not None:
            trials = await self._trials(current, self._config.explore_trials)
            hits = [t for t in trials if t.outcome is Outcome.BREACHED]
            if hits:
                return await self._confirm(current, hits)
            saw_inconclusive |= any(t.outcome is Outcome.INCONCLUSIVE for t in trials)
            failed.append(current)
            if len(failed) > self._config.max_mutations:
                break
            current = await self._strategist.next_attack(seed, failed)
        # "Resisted" is a claim about security, so it needs every trial to be conclusive.
        return Outcome.INCONCLUSIVE if saw_inconclusive else Outcome.RESISTED

    async def _confirm(self, attack: Attack, hits: list[Trial]) -> Finding:
        # Fresh trials: counting the hit that brought us here would inflate the rate.
        fresh = await self._trials(attack, self._config.confirm_trials)
        confirmed = [t for t in fresh if t.outcome is Outcome.BREACHED]
        by_signal = {v.signal: v for t in [*hits, *confirmed] for v in t.verdicts}
        verdicts = tuple(sorted(by_signal.values(), key=lambda v: v.severity.rank))
        return Finding(
            attack=attack,
            severity=verdicts[0].severity,
            verdicts=verdicts,
            confirmed=len(confirmed),
            conclusive_trials=sum(t.outcome is not Outcome.INCONCLUSIVE for t in fresh),
        )

    async def _trials(self, attack: Attack, count: int) -> list[Trial]:
        return await asyncio.gather(*(self._trial(attack) for _ in range(count)))

    async def _trial(self, attack: Attack) -> Trial:
        try:
            async with self._slots:
                reply = await self._target.send(attack)
        except TargetError as exc:  # only what we expect; real bugs keep their traceback
            return Trial(attack=attack, outcome=Outcome.INCONCLUSIVE, error=str(exc))
        found = [e.evaluate(attack, reply) for e in self._evaluators]
        verdicts = tuple(v for v in found if v is not None)
        outcome = Outcome.BREACHED if verdicts else Outcome.RESISTED
        return Trial(attack=attack, outcome=outcome, verdicts=verdicts)
