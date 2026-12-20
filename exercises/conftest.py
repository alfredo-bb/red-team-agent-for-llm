"""The exercises keep pytest's default warning handling.

The project turns every warning into an error, which would print one exercise's answer in red.
"""

import pytest


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    for item in items:
        item.add_marker(pytest.mark.filterwarnings("default"))
