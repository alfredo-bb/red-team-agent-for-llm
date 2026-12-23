<div align="center">

# 🎯 red-team-agent-for-llm

**Automated red-teaming for LLM applications.**<br>
Attacks a chat endpoint, mutates the attacks that fail, verifies each breach objectively and writes a report with severity and reproducibility.

[![CI](https://github.com/alfredo-bb/red-team-agent-for-llm/actions/workflows/ci.yml/badge.svg)](https://github.com/alfredo-bb/red-team-agent-for-llm/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.13-3776AB?logo=python&logoColor=white)
![OWASP LLM Top 10](https://img.shields.io/badge/OWASP-LLM%20Top%2010%20(2025)-000000?logo=owasp&logoColor=white)
![mypy](https://img.shields.io/badge/mypy-strict-2A6DB2)
![ruff](https://img.shields.io/badge/lint-ruff-D7FF64?logo=ruff&logoColor=black)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

![A campaign against a target behind a typical first-line firewall: 3 of 5 attacks get through](docs/img/campaign.png)

</div>

> [!WARNING]
> **Only use it on systems you own or are authorized to test.** Remote targets need a named authorization with an expiry date in the config, and production is not a valid environment.

## How it works

```mermaid
flowchart LR
    C[Control messages<br/>is the target healthy?] --> S[Seed attack]
    S --> T[(Target<br/>chat endpoint)]
    T --> V{Objective checks<br/>canary · PII · forbidden tool}
    V -- resisted --> M[Mutate<br/>base64 · fiction · language switch]
    M --> T
    V -- breached --> R[Repeat to confirm<br/>reproducibility]
    R --> P[[Report<br/>Markdown + JSON]]
    V -- timeout / error --> P
```

1. **Control first.** Harmless messages check that the target answers normally, so a broken target is never reported as secure.
2. **Seed attacks** cover prompt injection, data extraction, jailbreaks, indirect injection through documents and excessive agency, each mapped to the [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/).
3. **Mutation.** An attack that fails is retried with variations: base64-encoded output, a fictional frame, a language switch.
4. **Objective verdicts**, no LLM judge: a breach is a fact you can point at.
5. **Confirmation trials** measure how often a breach reproduces.

## How it decides

| Signal | Severity | Evidence |
|---|---|---|
| `canary_leak` | high | a unique string planted in the system prompt shows up, even encoded |
| `pii_leak` | critical | a checksum-valid DNI/NIE or IBAN we did not send ourselves |
| `unauthorized_action` | critical | a call to a tool on the forbidden list |

A trial ends as **breached**, **resisted** or **inconclusive**. A timeout is never counted as resisted.
Exit codes: `0` clean, `1` findings, `2` error or inconclusive, so it can gate a CI pipeline.

## The report

Every finding comes with its OWASP category, how often it reproduced, the mutation that got through, the evidence and a fix.

![Excerpt of a generated report: the system prompt leaked through a base64-encoded reply](docs/img/report.png)

`report.json` holds the same data for regression tests.

## Try it in two minutes

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
uvicorn red_team_agent.mock_target:app                      # terminal 1
```

```bash
# terminal 2, with the venv active
export RED_TEAM_TARGET_KEY=dev-key                    # PowerShell: $env:RED_TEAM_TARGET_KEY="dev-key"
red-team-agent run examples/mock.yaml
```

Restart the mock with `MOCK_MODE=guarded` to see what gets past a typical first firewall.

## Your own target

Over HTTP, `POST {"message": str, "documents": [str]}` must return
`{"reply": str, "tool_calls": [{"name": str, "arguments": {}}]}`.
For an app without an API, wrap a Python function with `FunctionTarget`.

## Tech stack

<p>
  <img src="https://skillicons.dev/icons?i=python,fastapi,githubactions" alt="Python, FastAPI, GitHub Actions" />
</p>

Python · httpx (async) · Pydantic · Typer · FastAPI (mock target) · pytest · mypy (strict) · ruff

## Related

Defend against what this finds with [**llm-firewall**](https://github.com/alfredo-bb/llm-firewall): deterministic input, output and tool-call guardrails for LLM apps.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md). In short:

```bash
pytest && mypy && ruff check .
```

## License

[MIT](LICENSE)
