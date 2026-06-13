"""
P4.7 pipeline mode definitions and validation helpers.

Function:
    Defines supported evaluation run modes and provides deterministic helpers
    for normalization and validation.

Connects to:
    - config/settings.yaml:
        Reads `pipeline.mode`.
    - src/pipeline/__main__.py:
        Uses helpers to validate/route execution paths.
    - tests/test_pipeline_modes.py:
        Verifies supported mode behavior.

Design reason:
    Keep mode handling in one place to avoid string drift and reduce branching
    errors when adding evaluation run paths.
"""

from __future__ import annotations

from typing import Final

MODE_CVSS_ONLY: Final[str] = "cvss_only"
MODE_FULL_NO_CONTEXT: Final[str] = "full_no_context"
MODE_FULL_CONTEXT: Final[str] = "full_context"

VALID_PIPELINE_MODES: Final[tuple[str, ...]] = (
    MODE_CVSS_ONLY,
    MODE_FULL_NO_CONTEXT,
    MODE_FULL_CONTEXT,
)

DEFAULT_PIPELINE_MODE: Final[str] = MODE_FULL_CONTEXT


def normalize_pipeline_mode(mode: str | None) -> str:
   
    if mode is None:
        return DEFAULT_PIPELINE_MODE
    normalized = mode.strip().lower()
    return normalized or DEFAULT_PIPELINE_MODE


def validate_pipeline_mode(mode: str | None) -> str:
    normalized = normalize_pipeline_mode(mode)
    if normalized not in VALID_PIPELINE_MODES:
        supported = ", ".join(VALID_PIPELINE_MODES)
        raise ValueError(
            f"Unsupported pipeline mode '{mode}'. Supported modes: {supported}"
        )
    return normalized


def is_context_enabled(mode: str | None) -> bool:

    return validate_pipeline_mode(mode) == MODE_FULL_CONTEXT


def is_cvss_only_mode(mode: str | None) -> bool:

    return validate_pipeline_mode(mode) == MODE_CVSS_ONLY


def mode_output_subdir(mode: str | None) -> str:

    return validate_pipeline_mode(mode)
