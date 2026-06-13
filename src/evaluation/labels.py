"""
P4.8 evaluation label mapping helpers.

Function:
    Maps decision outcomes to binary evaluation labels used for metrics.

Design:
    - positive/action: immediate, out_of_cycle, scheduled
    - negative/no_action: defer
"""

from __future__ import annotations

from typing import Final


POSITIVE_DECISIONS: Final[set[str]] = {"immediate", "out_of_cycle", "scheduled"}
NEGATIVE_DECISIONS: Final[set[str]] = {"defer"}
VALID_DECISIONS: Final[set[str]] = POSITIVE_DECISIONS | NEGATIVE_DECISIONS


def normalize_decision(decision: str | None) -> str:
    text = (decision or "").strip().lower()
    return text


def decision_to_binary_label(decision: str | None) -> str:
    normalized = normalize_decision(decision)

    if normalized in POSITIVE_DECISIONS:
        return "positive"
    if normalized in NEGATIVE_DECISIONS:
        return "negative"

    raise ValueError(
        f"Unsupported decision label '{decision}'. "
        f"Expected one of: {sorted(VALID_DECISIONS)}"
    )


def is_positive_decision(decision: str | None) -> bool:
    return decision_to_binary_label(decision) == "positive"
