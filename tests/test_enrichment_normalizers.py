"""
Tests for P4.3 enrichment normalizers.

Function:
    Verifies that raw CVSS and EPSS values are converted into the categorical
    values used by the pipeline.

Connects to:
    - src/enrichment/normalizers.py:
        Tests the normalization functions directly.
    - config/settings.yaml:
        Mirrors the current EPSS thresholds so later enrichment logic behaves
        consistently with the configured design.
    - src/models.py:
        The tested output strings are intended for ComponentCVERecord fields
        cvss_severity and epss_level.

Design reason:
    P4.3 depends on deterministic and explainable normalization before records
    can be passed to context integration and decision logic.
"""

from src.enrichment.normalizers import (
    normalize_cvss_score,
    normalize_epss_score,
)


EPSS_LOW_UPPER = 0.1
EPSS_HIGH_LOWER = 0.5


def test_cvss_normalization_boundaries() -> None:
    assert normalize_cvss_score(0.0) == "low"
    assert normalize_cvss_score(3.9) == "low"
    assert normalize_cvss_score(4.0) == "medium"
    assert normalize_cvss_score(6.9) == "medium"
    assert normalize_cvss_score(7.0) == "high"
    assert normalize_cvss_score(8.9) == "high"
    assert normalize_cvss_score(9.0) == "critical"
    assert normalize_cvss_score(10.0) == "critical"


def test_cvss_normalization_accepts_numeric_strings() -> None:
    assert normalize_cvss_score("4.0") == "medium"
    assert normalize_cvss_score(" 9.1 ") == "critical"


def test_cvss_normalization_returns_unknown_for_missing_or_invalid_values() -> None:
    assert normalize_cvss_score(None) == "unknown"
    assert normalize_cvss_score("") == "unknown"
    assert normalize_cvss_score("not-a-score") == "unknown"
    assert normalize_cvss_score(-0.1) == "unknown"
    assert normalize_cvss_score(10.1) == "unknown"
    assert normalize_cvss_score(True) == "unknown"


def test_epss_normalization_uses_configured_thresholds() -> None:
    assert normalize_epss_score(0.0, EPSS_LOW_UPPER, EPSS_HIGH_LOWER) == "low"
    assert normalize_epss_score(0.099, EPSS_LOW_UPPER, EPSS_HIGH_LOWER) == "low"
    assert normalize_epss_score(0.1, EPSS_LOW_UPPER, EPSS_HIGH_LOWER) == "medium"
    assert normalize_epss_score(0.499, EPSS_LOW_UPPER, EPSS_HIGH_LOWER) == "medium"
    assert normalize_epss_score(0.5, EPSS_LOW_UPPER, EPSS_HIGH_LOWER) == "high"
    assert normalize_epss_score(1.0, EPSS_LOW_UPPER, EPSS_HIGH_LOWER) == "high"


def test_epss_normalization_accepts_numeric_strings() -> None:
    assert normalize_epss_score("0.05", EPSS_LOW_UPPER, EPSS_HIGH_LOWER) == "low"
    assert normalize_epss_score(" 0.75 ", EPSS_LOW_UPPER, EPSS_HIGH_LOWER) == "high"


def test_epss_normalization_returns_unknown_for_missing_or_invalid_values() -> None:
    assert normalize_epss_score(None, EPSS_LOW_UPPER, EPSS_HIGH_LOWER) == "unknown"
    assert normalize_epss_score("", EPSS_LOW_UPPER, EPSS_HIGH_LOWER) == "unknown"
    assert normalize_epss_score("not-a-score", EPSS_LOW_UPPER, EPSS_HIGH_LOWER) == "unknown"
    assert normalize_epss_score(-0.1, EPSS_LOW_UPPER, EPSS_HIGH_LOWER) == "unknown"
    assert normalize_epss_score(1.1, EPSS_LOW_UPPER, EPSS_HIGH_LOWER) == "unknown"
    assert normalize_epss_score(False, EPSS_LOW_UPPER, EPSS_HIGH_LOWER) == "unknown"
