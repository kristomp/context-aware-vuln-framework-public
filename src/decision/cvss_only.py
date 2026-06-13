"""
P4.7 CVSS-only decision policy.

Function:
    Provides a deterministic baseline decision mapping that uses CVSS severity
    only, for evaluation mode `cvss_only`.

Connects to:
    - src/models.py:
        Reads/writes ComponentCVERecord fields.
    - src/decision/pipeline.py:
        Used when mode-specific policy selection chooses CVSS-only.
    - src/pipeline/__main__.py:
        Routed by pipeline mode handling in P4.7.

Design reason:
    Keep the CVSS-only baseline explicit and auditable, separate from the
    SSVC-inspired multi-signal/context-aware decision policy.
"""

from __future__ import annotations

from dataclasses import replace

from src.models import ComponentCVERecord

VALID_CVSS_SEVERITY = {"low", "medium", "high", "critical", "unknown"}

CVSS_ONLY_DECISION_BY_SEVERITY: dict[str, str] = {
    "critical": "immediate",
    "high": "out_of_cycle",
    "medium": "scheduled",
    "low": "defer",
    "unknown": "scheduled",  # conservative default
}


def apply_cvss_only_decision(record: ComponentCVERecord) -> ComponentCVERecord:
  
    severity = _normalize_cvss_severity(record.cvss_severity)
    decision = CVSS_ONLY_DECISION_BY_SEVERITY[severity]

    rationale = list(record.rationale)
    rationale.append(
        "CVSS-only policy applied: "
        f"cvss_severity='{severity}' -> decision='{decision}'"
    )

    return replace(
        record,
        decision=decision,
        rationale=rationale,
    )


def get_cvss_only_policy_metadata() -> dict[str, object]:
  
    return {
        "type": "cvss_only_deterministic_mapping",
        "input_signal": ["cvss_severity"],
        "mapping": dict(CVSS_ONLY_DECISION_BY_SEVERITY),
        "unknown_handling": "unknown severity maps to scheduled",
        "outputs": ["immediate", "out_of_cycle", "scheduled", "defer"],
    }


def _normalize_cvss_severity(value: str | None) -> str:
    text = (value or "").strip().lower()
    if text in VALID_CVSS_SEVERITY:
        return text
    return "unknown"
