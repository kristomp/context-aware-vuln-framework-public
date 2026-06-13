"""
P4.5 SSVC-inspired deterministic decision rules.

Function:
    Applies deterministic, explainable decision logic to contextualized
    component-CVE records and returns one of:
    - immediate
    - out_of_cycle
    - scheduled
    - defer

Connects to:
    - src/models.py:
        Reads/writes ComponentCVERecord fields.
    - src/decision/exploitation.py:
        Consumes exploitation_state derived earlier in the pipeline.
    - src/decision/pipeline.py:
        Called as part of stage orchestration.

Design reason:
    Keep decision behavior deterministic and explainable through an explicit
    ordered rule set (decision-table equivalent) with rationale output.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Callable

from src.models import ComponentCVERecord


VALID_SEVERITY = {"low", "medium", "high", "critical", "unknown"}
VALID_EXPLOITATION = {"confirmed", "high", "medium", "low", "unknown"}
VALID_CRITICALITY = {"low", "medium", "high", "unknown"}
VALID_EXPOSURE = {"low", "medium", "high", "unknown"}
VALID_CONTROLS = {"absent", "partial", "strong", "unknown"}

VALID_DECISIONS = {"immediate", "out_of_cycle", "scheduled", "defer"}


@dataclass(frozen=True)
class DecisionInputs:
    exploitation_state: str
    severity: str
    criticality: str
    exposure: str
    controls: str


@dataclass(frozen=True)
class DecisionRule:
    rule_id: str
    decision: str
    description: str
    predicate: Callable[[DecisionInputs], bool]


def apply_decision(record: ComponentCVERecord) -> ComponentCVERecord:
 
    inputs, fallback_notes = _normalized_inputs(record)
    rule = _select_rule(inputs)

    rationale = list(record.rationale)
    rationale.extend(fallback_notes)
    rationale.append(
        f"Decision rule {rule.rule_id} matched: {rule.description}"
    )
    rationale.append(f"Decision set to '{rule.decision}'")

    return replace(
        record,
        decision=rule.decision,
        rationale=rationale,
    )


def get_decision_rule_table() -> list[dict[str, str]]:
 
    return [
        {
            "rule_id": rule.rule_id,
            "decision": rule.decision,
            "description": rule.description,
        }
        for rule in DECISION_RULES
    ]


def _select_rule(inputs: DecisionInputs) -> DecisionRule:
    for rule in DECISION_RULES:
        if rule.predicate(inputs):
            return rule

    # Safeguard in case fallback somehow fails
    return DecisionRule(
        rule_id="R99",
        decision="scheduled",
        description="Fallback safeguard rule",
        predicate=lambda _: True,
    )


def _normalized_inputs(record: ComponentCVERecord) -> tuple[DecisionInputs, list[str]]:
    notes: list[str] = []

    exploitation = _norm(record.exploitation_state, VALID_EXPLOITATION, "unknown")
    severity = _norm(record.cvss_severity, VALID_SEVERITY, "unknown")
    criticality = _norm(record.criticality, VALID_CRITICALITY, "unknown")
    exposure = _norm(record.exposure, VALID_EXPOSURE, "unknown")
    controls = _norm(record.controls, VALID_CONTROLS, "unknown")

    effective_severity = severity
    effective_exploitation = exploitation
    effective_criticality = criticality
    effective_exposure = exposure
    effective_controls = controls

    # Conservative fallback choices for decision-time evaluation, can be changed based on priorities:
    # unknown exploitation -> medium urgency 
    # unknown severity -> high impact 
    # unknown criticality -> medium 
    # unknown exposure -> medium 
    # unknown controls -> absent (no known compensating controls)
    if effective_exploitation == "unknown":
        effective_exploitation = "medium"
        notes.append(
            "Conservative fallback: exploitation_state=unknown treated as medium for decision evaluation."
        )

    if effective_severity == "unknown":
        effective_severity = "high"
        notes.append(
            "Conservative fallback: cvss_severity=unknown treated as high for decision evaluation."
        )

    if effective_criticality == "unknown":
        effective_criticality = "medium"
        notes.append(
            "Conservative fallback: criticality=unknown treated as medium for decision evaluation."
        )

    if effective_exposure == "unknown":
        effective_exposure = "medium"
        notes.append(
            "Conservative fallback: exposure=unknown treated as medium for decision evaluation."
        )

    if effective_controls == "unknown":
        effective_controls = "absent"
        notes.append(
            "Conservative fallback: controls=unknown treated as absent for decision evaluation."
        )

    return (
        DecisionInputs(
            exploitation_state=effective_exploitation,
            severity=effective_severity,
            criticality=effective_criticality,
            exposure=effective_exposure,
            controls=effective_controls,
        ),
        notes,
    )


def _norm(value: str, allowed: set[str], default: str) -> str:
    text = (value or "").strip().lower()
    return text if text in allowed else default


def _at_risk(inputs: DecisionInputs) -> bool:
    return inputs.controls in {"absent", "partial"}


def _reachable(inputs: DecisionInputs) -> bool:
    return inputs.exposure in {"high", "medium"}


DECISION_RULES: tuple[DecisionRule, ...] = (
    # Blanket rules to prove decision functionality works without having to use a full manual table. 
    # Open for expansion as needed, depends on granularity.
    # Confirmerd exploitation
    DecisionRule(
        rule_id="R01",
        decision="immediate",
        description="Confirmed exploitation with high exposure and insufficient controls.",
        predicate=lambda i: (
            i.exploitation_state == "confirmed"
            and i.exposure == "high"
            and _at_risk(i)
        ),
    ),
    DecisionRule(
        rule_id="R02",
        decision="out_of_cycle",
        description="Confirmed exploitation with insufficient controls or high criticality.",
        predicate=lambda i: (
            i.exploitation_state == "confirmed"
            and (_at_risk(i) or i.criticality == "high")
        ),
    ),
    DecisionRule(
        rule_id="R03",
        decision="scheduled",
        description="Confirmed exploitation but low reachability and strong controls.",
        predicate=lambda i: i.exploitation_state == "confirmed",
    ),
    # High exploitation likelihood
    DecisionRule(
        rule_id="R04",
        decision="immediate",
        description="High exploitation, critical severity, high exposure, high criticality, insufficient controls.",
        predicate=lambda i: (
            i.exploitation_state == "high"
            and i.severity == "critical"
            and i.exposure == "high"
            and i.criticality == "high"
            and _at_risk(i)
        ),
    ),
    DecisionRule(
        rule_id="R05",
        decision="out_of_cycle",
        description="High exploitation with severe vulnerability and reachable/at-risk context.",
        predicate=lambda i: (
            i.exploitation_state == "high"
            and i.severity in {"critical", "high"}
            and _reachable(i)
            and _at_risk(i)
        ),
    ),
   DecisionRule(
    rule_id="R06",
    decision="out_of_cycle",
    description="High exploitation default escalation for high severity or high criticality.",
    predicate=lambda i: (
        i.exploitation_state == "high"
        and (i.severity in {"critical", "high"} or i.criticality == "high")
    ),
    ),

    #Added extra rule here due to previous R06 catching a lot of cases, numbering convention to reflect this.
    DecisionRule(
    rule_id="R06B",
    decision="scheduled",
    description="High exploitation fallback when escalation conditions are not met.",
    predicate=lambda i: i.exploitation_state == "high",
    ),

    # Medium exploitation likelihood
    DecisionRule(
        rule_id="R07",
        decision="out_of_cycle",
        description="Medium exploitation with critical severity, high exposure, and insufficient controls.",
        predicate=lambda i: (
            i.exploitation_state == "medium"
            and i.severity == "critical"
            and i.exposure == "high"
            and _at_risk(i)
        ),
    ),
    DecisionRule(
        rule_id="R08",
        decision="scheduled",
        description="Medium exploitation with high-impact context.",
        predicate=lambda i: (
            i.exploitation_state == "medium"
            and (
                i.severity in {"critical", "high"}
                or i.criticality == "high"
            )
        ),
    ),
    DecisionRule(
        rule_id="R09",
        decision="defer",
        description="Medium exploitation but low exposure and strong controls.",
        predicate=lambda i: (
            i.exploitation_state == "medium"
            and i.exposure == "low"
            and i.controls == "strong"
            and i.severity in {"low", "medium"}
        ),
    ),
    DecisionRule(
        rule_id="R10",
        decision="scheduled",
        description="Medium exploitation default action.",
        predicate=lambda i: i.exploitation_state == "medium",
    ),
    # Low exploitation likelihood
    DecisionRule(
        rule_id="R11",
        decision="scheduled",
        description="Low exploitation with high-impact conditions still present.",
        predicate=lambda i: (
            i.exploitation_state == "low"
            and i.severity in {"critical", "high"}
            and (i.criticality == "high" or i.exposure == "high")
            and _at_risk(i)
        ),
    ),
    DecisionRule(
        rule_id="R12",
        decision="defer",
        description="Low exploitation with mitigating context (low exposure or strong controls).",
        predicate=lambda i: (
            i.exploitation_state == "low"
            and (i.exposure == "low" or i.controls == "strong")
        ),
    ),
    DecisionRule(
        rule_id="R13",
        decision="scheduled",
        description="Low exploitation default action.",
        predicate=lambda i: i.exploitation_state == "low",
    ),
    # Unknown exploitation (after fallback this should not usually trigger,
    # but keep explicit for robustness if used independently)
    DecisionRule(
        rule_id="R14",
        decision="scheduled",
        description="Unknown exploitation with high-impact and at-risk context.",
        predicate=lambda i: (
            i.exploitation_state == "unknown"
            and i.severity in {"critical", "high"}
            and _at_risk(i)
        ),
    ),
    DecisionRule(
        rule_id="R15",
        decision="defer",
        description="Unknown exploitation with strong mitigations.",
        predicate=lambda i: (
            i.exploitation_state == "unknown"
            and i.exposure == "low"
            and i.controls == "strong"
        ),
    ),
    DecisionRule(
        rule_id="R16",
        decision="scheduled",
        description="Final default decision rule.",
        predicate=lambda i: True,
    ),
)
