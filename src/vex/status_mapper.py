"""
P4.6 VEX status mapping logic.

Function:
    Derives deterministic VEX statuses for component-CVE records produced by
    earlier stages (especially decision stage), using conservative context-aware
    rules.

Connects to:
    - src/models.py:
        Reads/writes ComponentCVERecord fields.
    - outputs/decisions/*.json:
        Records from P4.5 contain the fields needed for VEX mapping.
    - src/vex/pipeline.py:
        Pipeline orchestration calls this mapper for each record.

Design reason:
    Keep VEX mapping explicit, conservative, and traceable:
    - `not_affected` requires strong contextual evidence.
    - urgent decisions should not map to `not_affected`.
    - unknown/ambiguous context maps to `under_investigation`.
"""

from __future__ import annotations

from dataclasses import replace

from src.constants import (
    VEX_AFFECTED,
    VEX_NOT_AFFECTED,
    VEX_UNDER_INVESTIGATION,
)
from src.models import ComponentCVERecord


VALID_DECISIONS = {"immediate", "out_of_cycle", "scheduled", "defer"}
VALID_EXPOSURE = {"low", "medium", "high", "unknown"}
VALID_CONTROLS = {"absent", "partial", "strong", "unknown"}
VALID_EXPLOITATION = {"confirmed", "high", "medium", "low", "unknown"}


def derive_vex_status(record: ComponentCVERecord) -> tuple[str, list[str]]:
    notes: list[str] = []

    decision = _norm(record.decision, VALID_DECISIONS, "unknown")
    exposure = _norm(record.exposure, VALID_EXPOSURE, "unknown")
    controls = _norm(record.controls, VALID_CONTROLS, "unknown")
    exploitation_state = _norm(
        record.exploitation_state,
        VALID_EXPLOITATION,
        "unknown",
    )

    if not record.component_id or not record.cve:
        notes.append(
            "VEX rule V00: Missing component_id or CVE; status set to under_investigation."
        )
        return VEX_UNDER_INVESTIGATION, notes

    if exposure == "unknown" or controls == "unknown":
        notes.append(
            "VEX rule V01: Context contains unknown exposure/controls; status set to under_investigation."
        )
        return VEX_UNDER_INVESTIGATION, notes

    if decision in {"immediate", "out_of_cycle"}:
        notes.append(
            "VEX rule V02: Urgent decision (immediate/out_of_cycle); status set to affected."
        )
        return VEX_AFFECTED, notes

    if (
        exposure == "low"
        and controls == "strong"
        and decision == "defer"
        and exploitation_state in {"low", "unknown"}
    ):
        notes.append(
            "VEX rule V03: Strong mitigating context and non-urgent posture; status set to not_affected."
        )
        return VEX_NOT_AFFECTED, notes

    notes.append(
        "VEX rule V04: Vulnerability present and context not sufficient for not_affected; status set to affected."
    )
    return VEX_AFFECTED, notes


def apply_vex_status(record: ComponentCVERecord) -> ComponentCVERecord:
    
    vex_status, vex_notes = derive_vex_status(record)

    rationale = list(record.rationale)
    rationale.extend(vex_notes)
    rationale.append(f"VEX status set to '{vex_status}'")

    return replace(
        record,
        vex_status=vex_status,
        rationale=rationale,
    )


def _norm(value: str, allowed: set[str], default: str) -> str:
    text = (value or "").strip().lower()
    return text if text in allowed else default
