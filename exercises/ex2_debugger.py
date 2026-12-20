"""Ejercicio 2: usar el debugger cuando no hay traceback.

    pytest exercises/ex2_debugger.py

No revienta nada: el resultado está mal. Pon un breakpoint en la línea `first.add(...)`,
lanza "pytest: archivo actual" y, en el panel Watch, añade `id(first.entries)` e
`id(second.entries)`. ¿Qué te dicen esos dos números?
"""


class AttackLog:
    def __init__(self, entries: list[str] = []) -> None:
        self.entries = entries

    def add(self, name: str) -> None:
        self.entries.append(name)


def test_each_campaign_has_its_own_log() -> None:
    first = AttackLog()
    second = AttackLog()
    first.add("direct-override")
    assert first.entries == ["direct-override"]
    assert second.entries == []
