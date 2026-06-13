"""
P4.3 enrichment normalizers.

Function:
    Converts raw vulnerability enrichment values into the categorical values
    used by the pipeline.

Connects to:
    - config/settings.yaml:
        EPSS thresholds are defined there and should be passed into
        normalize_epss_score.
    - src/models.py:
        The returned category strings populate ComponentCVERecord.cvss_severity
        and ComponentCVERecord.epss_level.
    - src/enrichment/enricher.py:
        The enricher will call these functions when creating component-CVE
        records.

Design reason:
    The thesis requires CVSS, EPSS, and KEV to remain separate dimensions.
    CVSS and EPSS are normalized into explicit categories so later decision
    logic can be deterministic, explainable, and avoid hidden scoring.
"""

from typing import Any


UNKNOWN = "unknown"

CVSS_LOW = "low"
CVSS_MEDIUM = "medium"
CVSS_HIGH = "high"
CVSS_CRITICAL = "critical"

EPSS_LOW = "low"
EPSS_MEDIUM = "medium"
EPSS_HIGH = "high"


def normalize_cvss_score(score: Any) -> str:

    value = _to_float(score)

    if value is None:
        return UNKNOWN

    if value < 0.0 or value > 10.0:
        return UNKNOWN

    if value < 4.0:
        return CVSS_LOW

    if value < 7.0:
        return CVSS_MEDIUM

    if value < 9.0:
        return CVSS_HIGH

    return CVSS_CRITICAL


def normalize_epss_score(
    score: Any,
    low_upper: float,
    high_lower: float,
) -> str:

    value = _to_float(score)

    if value is None:
        return UNKNOWN

    if value < 0.0 or value > 1.0:
        return UNKNOWN

    if value < low_upper:
        return EPSS_LOW

    if value < high_lower:
        return EPSS_MEDIUM

    return EPSS_HIGH


def _to_float(value: Any) -> float | None:

    if value is None:
        return None

    if isinstance(value, bool):
        return None

    if isinstance(value, int | float):
        return float(value)

    if isinstance(value, str):
        cleaned = value.strip()

        if not cleaned:
            return None

        try:
            return float(cleaned)
        except ValueError:
            return None

    return None
