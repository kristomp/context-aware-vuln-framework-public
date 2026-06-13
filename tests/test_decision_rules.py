"""
Tests for P4.5 decision logic.

Covers:
- exploitation-state derivation mapping
- deterministic decision assignment with rationale
- full normalized-combination coverage (compact decision-table behavior)
"""

from itertools import product

from src.decision.exploitation import derive_exploitation_state
from src.decision.rules import (
    DecisionInputs,
    _select_rule,
    apply_decision,
)
from src.models import ComponentCVERecord


def _record(
    *,
    cve: str = "CVE-TEST-1",
    cvss_severity: str = "high",
    epss_level: str = "high",
    kev: bool = False,
    criticality: str = "high",
    exposure: str = "high",
    controls: str = "partial",
    exploitation_state: str = "unknown",
) -> ComponentCVERecord:
    return ComponentCVERecord(
        component_id="SPDXRef-Package-test",
        component_name="testpkg",
        component_version="1.0.0",
        purl="pkg:pypi/testpkg@1.0.0",
        cve=cve,
        cvss_severity=cvss_severity,
        epss_level=epss_level,
        kev=kev,
        criticality=criticality,
        exposure=exposure,
        controls=controls,
        exploitation_state=exploitation_state,
    )


def test_derive_exploitation_state_mapping() -> None:
    assert derive_exploitation_state(True, "low") == "confirmed"
    assert derive_exploitation_state(False, "high") == "high"
    assert derive_exploitation_state(False, "medium") == "medium"
    assert derive_exploitation_state(False, "low") == "low"
    assert derive_exploitation_state(False, "unknown") == "unknown"
    assert derive_exploitation_state(False, "invalid-value") == "unknown"


def test_apply_decision_adds_single_decision_and_rule_rationale() -> None:
    base = _record(
        cvss_severity="critical",
        epss_level="high",
        kev=True,
        criticality="high",
        exposure="high",
        controls="partial",
        exploitation_state="confirmed",
    )

    decided = apply_decision(base)

    assert decided.decision in {"immediate", "out_of_cycle", "scheduled", "defer"}
    assert decided.decision != "unknown"
    assert any("Decision rule R" in line for line in decided.rationale)
    assert any("Decision set to" in line for line in decided.rationale)


def test_compact_rule_set_covers_all_normalized_input_combinations() -> None:
    exploitation_states = ["confirmed", "high", "medium", "low", "unknown"]
    severities = ["critical", "high", "medium", "low", "unknown"]
    criticalities = ["high", "medium", "low", "unknown"]
    exposures = ["high", "medium", "low", "unknown"]
    controls = ["absent", "partial", "strong", "unknown"]

    total = 0
    for combo in product(
        exploitation_states,
        severities,
        criticalities,
        exposures,
        controls,
    ):
        total += 1
        inputs = DecisionInputs(
            exploitation_state=combo[0],
            severity=combo[1],
            criticality=combo[2],
            exposure=combo[3],
            controls=combo[4],
        )
        rule = _select_rule(inputs)
        assert rule.decision in {"immediate", "out_of_cycle", "scheduled", "defer"}

    # 5 * 5 * 4 * 4 * 4
    assert total == 1600
