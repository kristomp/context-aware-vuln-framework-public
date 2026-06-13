"""
Tests for P4.7 CVSS-only decision policy.

Covers:
- deterministic severity -> decision mapping
- unknown/invalid severity handling
- rationale traceability
"""

from src.decision.cvss_only import (
    CVSS_ONLY_DECISION_BY_SEVERITY,
    apply_cvss_only_decision,
    get_cvss_only_policy_metadata,
)
from src.models import ComponentCVERecord


def _record(*, cvss_severity: str) -> ComponentCVERecord:
    return ComponentCVERecord(
        component_id="SPDXRef-Package-test",
        component_name="testpkg",
        component_version="1.0.0",
        purl="pkg:pypi/testpkg@1.0.0",
        cve="CVE-2026-0001",
        cvss_severity=cvss_severity,
    )


def test_cvss_only_mapping_all_canonical_severities() -> None:
    for severity, expected_decision in CVSS_ONLY_DECISION_BY_SEVERITY.items():
        decided = apply_cvss_only_decision(_record(cvss_severity=severity))
        assert decided.decision == expected_decision


def test_cvss_only_invalid_severity_maps_via_unknown() -> None:
    decided = apply_cvss_only_decision(_record(cvss_severity="not-a-real-level"))
    assert decided.decision == CVSS_ONLY_DECISION_BY_SEVERITY["unknown"]


def test_cvss_only_normalizes_case_and_whitespace() -> None:
    decided = apply_cvss_only_decision(_record(cvss_severity="  HIGH  "))
    assert decided.decision == CVSS_ONLY_DECISION_BY_SEVERITY["high"]


def test_cvss_only_appends_rationale() -> None:
    decided = apply_cvss_only_decision(_record(cvss_severity="critical"))
    assert any("CVSS-only policy applied:" in line for line in decided.rationale)


def test_cvss_only_policy_metadata_shape() -> None:
    metadata = get_cvss_only_policy_metadata()

    assert metadata["type"] == "cvss_only_deterministic_mapping"
    assert metadata["outputs"] == ["immediate", "out_of_cycle", "scheduled", "defer"]
    assert metadata["mapping"] == CVSS_ONLY_DECISION_BY_SEVERITY
