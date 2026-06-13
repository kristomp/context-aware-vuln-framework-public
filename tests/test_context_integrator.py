"""
Tests for P4.4 context integrator.

Covers:
- component_id match precedence
- purl fallback
- default fallback
- integration summary counters
"""

from src.context.integrator import apply_context_to_records
from src.models import ComponentCVERecord, Context


def _record(component_id: str, purl: str | None, cve: str) -> ComponentCVERecord:
    return ComponentCVERecord(
        component_id=component_id,
        component_name="comp",
        component_version="1.0.0",
        purl=purl,
        cve=cve,
    )


def test_apply_context_to_records_uses_component_id_then_purl_then_default() -> None:
    records = [
        _record("SPDXRef-a", "pkg:pypi/a@1.0.0", "CVE-1"),  # component_id match
        _record("SPDXRef-b-miss", "pkg:pypi/b@2.0.0", "CVE-2"),  # purl fallback
        _record("SPDXRef-c-miss", "pkg:pypi/c@3.0.0", "CVE-3"),  # default fallback
    ]

    lookup = {
        "by_component_id": {
            "SPDXRef-a": Context(criticality="high", exposure="high", controls="partial"),
        },
        "by_purl": {
            "pkg:pypi/b@2.0.0": Context(criticality="medium", exposure="low", controls="strong"),
        },
    }

    defaults = Context(criticality="unknown", exposure="unknown", controls="unknown")

    updated, summary = apply_context_to_records(records, lookup, defaults)

    assert len(updated) == 3

    assert updated[0].criticality == "high"
    assert updated[0].exposure == "high"
    assert updated[0].controls == "partial"

    assert updated[1].criticality == "medium"
    assert updated[1].exposure == "low"
    assert updated[1].controls == "strong"

    assert updated[2].criticality == "unknown"
    assert updated[2].exposure == "unknown"
    assert updated[2].controls == "unknown"

    assert summary == {
        "total_records": 3,
        "matched_component_id": 1,
        "matched_purl": 1,
        "defaulted": 1,
    }


def test_apply_context_to_records_does_not_mutate_input_objects() -> None:
    records = [_record("SPDXRef-a", "pkg:pypi/a@1.0.0", "CVE-1")]
    lookup = {
        "by_component_id": {
            "SPDXRef-a": Context(criticality="high", exposure="medium", controls="strong"),
        },
        "by_purl": {},
    }
    defaults = Context()

    updated, _ = apply_context_to_records(records, lookup, defaults)

    # old unchanged
    assert records[0].criticality == "unknown"
    assert records[0].exposure == "unknown"
    assert records[0].controls == "unknown"

    # new has applied values
    assert updated[0].criticality == "high"
    assert updated[0].exposure == "medium"
    assert updated[0].controls == "strong"
