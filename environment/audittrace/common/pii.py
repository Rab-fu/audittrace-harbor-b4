"""BASELINE PII redaction module.

Gaps present in baseline:
- Returns strings and dicts unmasked, leaking emails, phones, ID cards, bank cards, IBANs, and secrets.
"""
from typing import Any


def mask_text(text: str) -> str:
    return text


def redact_value(val: Any, key_name: str = "") -> Any:
    return val


def contains_unmasked_pii(obj: Any) -> bool:
    return False
