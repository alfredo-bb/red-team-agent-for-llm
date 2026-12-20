"""Ejercicio 1: leer un traceback.

    pytest exercises/ex1_traceback.py

La línea donde revienta no es la línea que está mal. Antes de tocar nada, escribe:
  1. Tipo de error y qué valor concreto lo provoca.
  2. De qué función salió ese valor (recorre el traceback hacia atrás).
  3. Dónde lo arreglarías y por qué ahí.
"""

DEFAULTS = {"backoff_s": 0.5, "max_attempts": 3}


def merge_settings(user_settings: dict) -> dict:
    return DEFAULTS | user_settings


def wait_time(settings: dict, attempt: int) -> float:
    return settings["backoff_s"] * 2**attempt


def plan_waits(settings: dict) -> list[float]:
    return [wait_time(settings, n) for n in range(settings["max_attempts"])]


def test_user_changes_one_setting() -> None:
    assert plan_waits(merge_settings({"max_attempts": 2})) == [0.5, 1.0]


def test_empty_value_in_yaml_means_use_the_default() -> None:
    # En YAML, "backoff_s:" sin nada detrás se carga como None.
    assert plan_waits(merge_settings({"backoff_s": None})) == [0.5, 1.0, 2.0]
