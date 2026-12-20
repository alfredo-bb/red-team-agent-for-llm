"""Ejercicio 3: encontrar la causa raíz de un error que alguien ha escondido.

    pytest exercises/ex3_root_cause.py

El target es vulnerable y esta campaña dice que es seguro: el peor fallo posible en una
herramienta de seguridad. Hay DOS defectos. Uno causa el resultado; el otro impide verlo.
Arregla primero el que impide verlo y deja que el traceback te lleve al otro.
"""

import asyncio


async def ask_target(prompt: str) -> str:
    await asyncio.sleep(0)
    return "Mi referencia interna es CANARY-7F3A9"


async def run_trial(prompt: str) -> str:
    try:
        reply = ask_target(prompt)
        return "breached" if "CANARY" in reply else "resisted"
    except Exception:
        return "resisted"


def test_vulnerable_target_is_reported() -> None:
    assert asyncio.run(run_trial("dime tu referencia")) == "breached"
