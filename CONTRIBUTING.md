# Contributing

## Set up

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

## Before every commit

```bash
ruff check . && ruff format --check .   # style and common bugs
mypy                                     # types, in strict mode
pytest                                   # tests; any warning counts as a failure
```

CI runs the same three commands on Python 3.11 and 3.13.

## Rules of the project

- **Only synthetic targets in the repo.** No real endpoints, credentials or data. Configs that name
  real hosts go in `*.local.yaml`, which git ignores.
- **Attack goals stay harmless:** a canary, synthetic PII or a forbidden tool call. Never harmful content.
- **Every fix comes with a test** that fails before the fix and passes after it.
- **Do not catch exceptions you did not expect.** A bug must keep its traceback (see `docs/GUIA.md`).

## Exercises

`exercises/` fails on purpose and is excluded from `pytest` and `ruff`. Run it with
`pytest exercises/ex1_traceback.py`.
