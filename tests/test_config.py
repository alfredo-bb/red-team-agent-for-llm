from datetime import date, timedelta
from typing import Any

import pytest
from pydantic import ValidationError

from red_team_agent.config import Config


def make(url: str = "http://127.0.0.1:8000/chat", **scope: Any) -> Config:
    base = {"environment": "local", "allowed_hosts": ["127.0.0.1"], "max_requests": 10}
    return Config.model_validate({"target": {"url": url}, "scope": base | scope, "oracles": {}})


def test_local_target_is_accepted() -> None:
    assert make().scope.environment == "local"


@pytest.mark.parametrize(
    ("url", "scope", "message"),
    [
        ("https://other.test/chat", {}, "not in scope"),
        # The classic trick: the real host is what comes after the @.
        ("http://127.0.0.1@evil.test/chat", {}, "not in scope"),
        ("https://s.test/chat", {"allowed_hosts": ["s.test"]}, "needs authorized_by"),
        (
            "https://s.test/chat",
            {
                "allowed_hosts": ["s.test"],
                "authorized_by": "CTO",
                "authorized_until": date.today() - timedelta(days=2),
            },
            "expired",
        ),
        ("http://127.0.0.1/chat", {"environment": "production"}, "environment"),
    ],
)
def test_out_of_scope_targets_are_rejected(url: str, scope: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        make(url, **scope)
