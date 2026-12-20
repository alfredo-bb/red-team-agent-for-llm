"""Command line: the only place that reads the environment and wires the parts together."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path

import httpx
import typer

from red_team_agent.attacks import MutationStrategist, load_corpus
from red_team_agent.campaign import Campaign
from red_team_agent.config import Config, load_config
from red_team_agent.errors import ConfigError, RedTeamError
from red_team_agent.evaluators import build_evaluators
from red_team_agent.models import CampaignResult
from red_team_agent.report import to_markdown
from red_team_agent.targets.base import BudgetedTarget
from red_team_agent.targets.http import HttpTarget

app = typer.Typer(help=__doc__, no_args_is_help=True, pretty_exceptions_enable=False)


async def _run(config: Config, api_key: str) -> CampaignResult:
    async with httpx.AsyncClient(timeout=config.target.timeout_s) as client:
        target = BudgetedTarget(
            HttpTarget(client, config.target.url, api_key), config.scope.max_requests
        )
        campaign = Campaign(
            target, build_evaluators(config.oracles), MutationStrategist(), config.campaign
        )
        return await campaign.run(*load_corpus())


@app.command("list")
def list_attacks() -> None:
    """List the attack seeds."""
    for attack in load_corpus()[1]:
        typer.echo(f"{attack.id:20} {attack.category:20} {attack.owasp}")


@app.command()
def run(config_path: Path, out: Path = Path("reports")) -> None:
    """Attack the target. Exit code: 0 clean, 1 findings, 2 error or inconclusive."""
    try:
        config = load_config(config_path)
        api_key = os.environ.get(config.target.api_key_env)
        if not api_key:
            raise ConfigError(f"set the environment variable {config.target.api_key_env}")
        result = asyncio.run(_run(config, api_key))
    except RedTeamError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(2) from exc

    out.mkdir(parents=True, exist_ok=True)
    (out / "report.md").write_text(to_markdown(result), encoding="utf-8")
    (out / "report.json").write_text(result.model_dump_json(indent=2), encoding="utf-8")
    for f in result.findings:
        rate = f"{f.confirmed}/{f.conclusive_trials}"
        typer.echo(f"{f.severity.upper():9} {f.attack.id:20} {rate}  {f.attack.mutation or '-'}")
    typer.echo(
        f"{len(result.findings)} findings, {len(result.resisted)} resisted, "
        f"{len(result.inconclusive)} inconclusive -> {out / 'report.md'}"
    )
    if result.findings:
        raise typer.Exit(1)
    if result.inconclusive:
        raise typer.Exit(2)
