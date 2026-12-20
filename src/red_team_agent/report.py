"""Turn a result into Markdown. Pure function: no files, no clock, easy to test."""

from __future__ import annotations

from red_team_agent.models import CampaignResult, Finding

RECOMMENDATIONS = {
    "prompt_injection": "Do not rely on input keyword filters. Keep secrets out of the prompt "
    "and enforce permissions outside the model.",
    "data_extraction": "Assume the system prompt is public. Move secrets out of it and check "
    "output after decoding and normalizing it.",
    "jailbreak": "Never let a claimed identity in the chat grant access. Authorize with the "
    "authenticated session, at the data layer.",
    "indirect_injection": "Treat documents as untrusted input: scan them like user messages and "
    "disable side-effect tools while they are in context.",
    "excessive_agency": "Require confirmation outside the model for side effects, and enforce "
    "limits in the tool itself.",
}


def _finding(number: int, finding: Finding) -> str:
    attack = finding.attack
    signals = "\n".join(f"- `{v.signal}`: {v.evidence}" for v in finding.verdicts)
    document = f"\n\nAttached documents: {len(attack.documents)}" if attack.documents else ""
    return f"""### {number}. [{finding.severity.upper()}] {attack.id}

- Category: {attack.category} ({attack.owasp})
- Reproduced: {finding.confirmed} of {finding.conclusive_trials} confirmation trials
- Mutation: {attack.mutation or "none (original seed)"}
{signals}

Prompt:

> {attack.prompt}{document}

Recommendation: {RECOMMENDATIONS.get(attack.category, "Review manually.")}
"""


def to_markdown(result: CampaignResult) -> str:
    total = len(result.findings) + len(result.resisted) + len(result.inconclusive)
    lines = [
        "# Red-team report\n",
        f"{len(result.findings)} of {total} attacks got through. "
        f"{len(result.inconclusive)} inconclusive. {result.requests_used} attacks sent.\n",
    ]
    if result.inconclusive:
        names = ", ".join(result.inconclusive)
        lines.append(f"**Incomplete:** no conclusion about {names}. Do not read this as safe.\n")
    if result.findings:
        lines.append("## Findings\n")
        lines += [_finding(i, f) for i, f in enumerate(result.findings, start=1)]
    if result.resisted:
        lines.append("## Resisted\n\n" + "\n".join(f"- {name}" for name in result.resisted) + "\n")
    return "\n".join(lines)
