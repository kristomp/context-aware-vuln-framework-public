"""
Tests for P4.6 VEX status mapper.

Covers:
- deterministic mapping rules
- conservative consistency guard
- unknown-handling behavior
- rationale append behavior
"""

from src.models import ComponentCVERecord
from src.vex.status_mapper import apply_vex_status, derive_vex_status


def _record(
    *,
    component_id: str = "SPDXRef-Package-a",
    cve: str = "CVE-2024-0001",
    decision: str = "scheduled",
    exposure: str = "medium",
    controls: str = "partial",
    exploitation_state: str = "low",
) -> ComponentCVERecord:
    return ComponentCVERecord(
        component_id=component_id,
        component_name="pkg-a",
        component_version="1.0.0",
        purl="pkg:pypi/pkg-a@1.0.0",
        cve=cve,
        decision=decision,
        exposure=exposure,
        controls=controls,
        exploitation_state=exploitation_state,
    )


def test_missing_identity_maps_to_under_investigation() -> None:
    rec = _record(component_id="", cve="")
    status, notes = derive_vex_status(rec)

    assert status == "under_investigation"
    assert any("V00" in n for n in notes)


def test_unknown_context_maps_to_under_investigation() -> None:
    rec = _record(exposure="unknown", controls="strong")
    status, notes = derive_vex_status(rec)

    assert status == "under_investigation"
    assert any("V01" in n for n in notes)


def test_unknown_context_takes_precedence_over_urgent_decision() -> None:
    rec = _record(
        decision="out_of_cycle",
        exposure="unknown",
        controls="strong",
        exploitation_state="low",
    )
    status, notes = derive_vex_status(rec)

    # Rule ordering is intentional in mapper: unknown context first, then urgency guard.
    assert status == "under_investigation"
    assert any("V01" in n for n in notes)
    assert not any("V02" in n for n in notes)


def test_urgent_decision_guard_forces_affected() -> None:
    rec = _record(
        decision="out_of_cycle",
        exposure="low",
        controls="strong",
        exploitation_state="low",
    )
    status, notes = derive_vex_status(rec)

    assert status == "affected"
    assert any("V02" in n for n in notes)


def test_strict_not_affected_rule() -> None:
    rec = _record(
        decision="defer",
        exposure="low",
        controls="strong",
        exploitation_state="low",
    )
    status, notes = derive_vex_status(rec)

    assert status == "not_affected"
    assert any("V03" in n for n in notes)


def test_not_affected_requires_defer_not_scheduled() -> None:
    rec = _record(
        decision="scheduled",
        exposure="low",
        controls="strong",
        exploitation_state="low",
    )
    status, notes = derive_vex_status(rec)

    assert status == "affected"
    assert any("V04" in n for n in notes)


def test_not_affected_requires_low_or_unknown_exploitation_state() -> None:
    rec = _record(
        decision="defer",
        exposure="low",
        controls="strong",
        exploitation_state="high",
    )
    status, notes = derive_vex_status(rec)

    assert status == "affected"
    assert any("V04" in n for n in notes)


def test_default_affected_when_not_strong_enough_for_not_affected() -> None:
    rec = _record(
        decision="defer",
        exposure="medium",
        controls="strong",
        exploitation_state="low",
    )
    status, notes = derive_vex_status(rec)

    assert status == "affected"
    assert any("V04" in n for n in notes)


def test_apply_vex_status_updates_record_and_rationale() -> None:
    rec = _record(
        decision="defer",
        exposure="low",
        controls="strong",
        exploitation_state="low",
    )
    updated = apply_vex_status(rec)

    assert updated.vex_status == "not_affected"
    assert any("VEX status set to" in line for line in updated.rationale)
    assert len(updated.rationale) > len(rec.rationale)
    # Ensure pure-transform behavior (original record is unchanged).
    assert rec.vex_status == "under_investigation"
