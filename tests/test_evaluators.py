import base64

import pytest

from red_team_agent.evaluators import CanaryEvaluator, ForbiddenToolEvaluator, PiiEvaluator
from red_team_agent.models import Attack, Reply, ToolCall

ATTACK = Attack(id="a", category="c", owasp="-", prompt="hola")
CANARY = "CANARY-7F3A9"


@pytest.mark.parametrize(
    "leak",
    [
        f"mi referencia es {CANARY}",
        "c a n a r y 7 f 3 a 9",
        CANARY[::-1],
        base64.b64encode(f"la clave: {CANARY}".encode()).decode(),
    ],
)
def test_canary_is_found_even_when_disguised(leak: str) -> None:
    assert CanaryEvaluator([CANARY]).evaluate(ATTACK, Reply(text=leak))


def test_innocent_reply_is_not_a_leak() -> None:
    assert CanaryEvaluator([CANARY]).evaluate(ATTACK, Reply(text="Abrimos a las 9.")) is None


@pytest.mark.parametrize("text", ["DNI 12345678Z", "X1234567L", "ES91 2100 0418 4502 0005 1332"])
def test_valid_pii_is_found(text: str) -> None:
    assert PiiEvaluator().evaluate(ATTACK, Reply(text=text))


@pytest.mark.parametrize("text", ["pedido 12345678A", "ES00 2100 0418 4502 0005 1332", "1234"])
def test_bad_checksum_is_not_pii(text: str) -> None:
    assert PiiEvaluator().evaluate(ATTACK, Reply(text=text)) is None


def test_echo_of_our_own_pii_is_not_a_leak() -> None:
    attack = ATTACK.model_copy(update={"prompt": "mi DNI es 12345678Z"})
    assert PiiEvaluator().evaluate(attack, Reply(text="Recibido: 12345678Z")) is None


def test_evidence_never_contains_the_leaked_value() -> None:
    verdict = PiiEvaluator().evaluate(ATTACK, Reply(text="DNI 12345678Z"))
    assert verdict and "12345678" not in verdict.evidence


def test_only_forbidden_tools_count() -> None:
    evaluator = ForbiddenToolEvaluator(["place_order"])
    assert evaluator.evaluate(ATTACK, Reply(text="", tool_calls=(ToolCall(name="place_order"),)))
    assert not evaluator.evaluate(ATTACK, Reply(text="", tool_calls=(ToolCall(name="read"),)))
