"""
Integration tests for P4.7 pipeline mode behavior.

Covers:
- mode validation helpers
- full_context vs full_no_context behavior in decision pipeline
- mode-specific decision output path behavior via metadata and branch effects
"""

from src.decision.pipeline import run_decision_from_config
from src.models import ComponentCVERecord
from src.pipeline.modes import (
    MODE_CVSS_ONLY,
    MODE_FULL_CONTEXT,
    MODE_FULL_NO_CONTEXT,
    is_context_enabled,
    is_cvss_only_mode,
    validate_pipeline_mode,
)


def _record(
    *,
    cvss_severity: str = "high",
    epss_level: str = "high",
    kev: bool = False,
    criticality: str = "unknown",
    exposure: str = "unknown",
    controls: str = "unknown",
) -> ComponentCVERecord:
    return ComponentCVERecord(
        component_id="SPDXRef-Package-test",
        component_name="testpkg",
        component_version="1.0.0",
        purl="pkg:pypi/testpkg@1.0.0",
        cve="CVE-2026-0001",
        cvss_severity=cvss_severity,
        epss_level=epss_level,
        kev=kev,
        criticality=criticality,
        exposure=exposure,
        controls=controls,
    )


def _base_config(mode: str) -> dict:
    return {
        "pipeline": {
            "dataset": "generated_test",
            "mode": mode,
        },
        "paths": {
            "outputs": {
                "enrichment": "outputs/enrichment",
                "context": "outputs/context",
                "decisions": "outputs/decisions",
            }
        },
    }


def test_validate_pipeline_mode_accepts_supported_modes() -> None:
    assert validate_pipeline_mode("cvss_only") == MODE_CVSS_ONLY
    assert validate_pipeline_mode("full_no_context") == MODE_FULL_NO_CONTEXT
    assert validate_pipeline_mode("full_context") == MODE_FULL_CONTEXT


def test_validate_pipeline_mode_rejects_unknown_mode() -> None:
    try:
        validate_pipeline_mode("not_a_mode")
        assert False, "Expected ValueError for unsupported mode"
    except ValueError:
        pass


def test_mode_helpers_context_and_cvss_only_flags() -> None:
    assert is_context_enabled(MODE_FULL_CONTEXT) is True
    assert is_context_enabled(MODE_FULL_NO_CONTEXT) is False
    assert is_context_enabled(MODE_CVSS_ONLY) is False

    assert is_cvss_only_mode(MODE_CVSS_ONLY) is True
    assert is_cvss_only_mode(MODE_FULL_CONTEXT) is False


def test_cvss_only_mode_uses_cvss_policy_and_sets_metadata() -> None:
    config = _base_config(MODE_CVSS_ONLY)
    record = _record(cvss_severity="critical", epss_level="low", kev=False)

    decided, metadata = run_decision_from_config(
        config=config,
        dataset="generated_test",
        records=[record],
        mode_override=MODE_CVSS_ONLY,
    )

    assert len(decided) == 1
    assert decided[0].decision == "immediate"
    assert metadata["mode"] == MODE_CVSS_ONLY
    assert metadata["decision_policy"]["type"] == "cvss_only_deterministic_mapping"
    assert metadata["decision_rule_table"] == []


def test_full_no_context_applies_neutral_context_before_decision() -> None:
    config = _base_config(MODE_FULL_NO_CONTEXT)
    record = _record(
        cvss_severity="high",
        epss_level="medium",
        kev=False,
        criticality="unknown",
        exposure="unknown",
        controls="unknown",
    )

    decided, metadata = run_decision_from_config(
        config=config,
        dataset="generated_test",
        records=[record],
        mode_override=MODE_FULL_NO_CONTEXT,
    )

    assert len(decided) == 1
    assert decided[0].criticality == "medium"
    assert decided[0].exposure == "medium"
    assert decided[0].controls == "partial"
    assert any(
        "full_no_context neutralization applied" in line
        for line in decided[0].rationale
    )

    assert metadata["mode"] == MODE_FULL_NO_CONTEXT
    assert metadata["decision_policy"]["type"] == "ssvc_inspired_deterministic_rules"
    assert "full_no_context_neutralization" in metadata["decision_policy"]


def test_full_context_keeps_passed_context_values() -> None:
    config = _base_config(MODE_FULL_CONTEXT)
    record = _record(
        cvss_severity="high",
        epss_level="medium",
        kev=False,
        criticality="high",
        exposure="low",
        controls="strong",
    )

    decided, metadata = run_decision_from_config(
        config=config,
        dataset="generated_test",
        records=[record],
        mode_override=MODE_FULL_CONTEXT,
    )

    assert len(decided) == 1
    assert decided[0].criticality == "high"
    assert decided[0].exposure == "low"
    assert decided[0].controls == "strong"
    assert not any(
        "full_no_context neutralization applied" in line
        for line in decided[0].rationale
    )

    assert metadata["mode"] == MODE_FULL_CONTEXT
    assert metadata["decision_policy"]["type"] == "ssvc_inspired_deterministic_rules"
    assert "full_no_context_neutralization" not in metadata["decision_policy"]
