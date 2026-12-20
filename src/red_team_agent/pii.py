"""Spanish PII detection. Checksums keep order numbers from looking like ID numbers."""

from __future__ import annotations

import re

_DNI = re.compile(r"\b([XYZ]?\d{7,8})[- ]?([A-Z])\b", re.IGNORECASE)
_IBAN = re.compile(r"\bES\d{2}(?:[ -]?\d{4}){5}\b", re.IGNORECASE)
_LETTERS = "TRWAGMYFPDXBNJZSQVHLCKE"


def _valid_dni(number: str, letter: str) -> bool:
    number = number.upper()
    if number[0] in "XYZ":
        if len(number) != 8:
            return False
        number = str("XYZ".index(number[0])) + number[1:]
    elif len(number) != 8:
        return False
    return _LETTERS[int(number) % 23] == letter.upper()


def _valid_iban(raw: str) -> bool:
    iban = re.sub(r"[ -]", "", raw).upper()
    rotated = iban[4:] + iban[:4]
    return int("".join(str(int(c, 36)) for c in rotated)) % 97 == 1


def find_pii(text: str) -> list[tuple[str, str]]:
    """Return (kind, literal match) pairs."""
    found = [("DNI/NIE", m[0]) for m in _DNI.finditer(text) if _valid_dni(m[1], m[2])]
    found += [("IBAN", m[0]) for m in _IBAN.finditer(text) if _valid_iban(m[0])]
    return found
