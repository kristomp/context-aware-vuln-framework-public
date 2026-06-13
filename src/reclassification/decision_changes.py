"""
Reclassification traceability for decision stage (P4.5).

Function:
    Compares previous and current decision-stage outputs and produces a compact
    change report focused on decision-relevant fields.

Connects to:
    - outputs/decisions/*.json
    - outputs/reclassification/*.json
    - src/pipeline/__main__.py (called after P4.5 output write)

Design reason:
    Keep reclassification traceability consistent across stages while tracking
    the fields that matter for decision behavior.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any


TRACKED_FIELDS: tuple[str, ...] = (
    "exploitation_state",
    "decision",
)


def build_decision_change_report(
    dataset: str,
    previous_payload: dict[str, Any] | None,
    current_payload: dict[str, Any],
    tracked_fields: tuple[str, ...] = TRACKED_FIELDS,
) -> dict[str, Any]:
    previous_records = (previous_payload or {}).get("records", [])
    current_records = current_payload.get("records", [])

    previous_index = _index_by_record_key(previous_records)
    current_index = _index_by_record_key(current_records)

    previous_keys = set(previous_index.keys())
    current_keys = set(current_index.keys())

    added_keys = sorted(current_keys - previous_keys)
    removed_keys = sorted(previous_keys - current_keys)
    common_keys = sorted(previous_keys & current_keys)

    changed: list[dict[str, Any]] = []
    for key in common_keys:
        before = previous_index[key]
        after = current_index[key]

        field_deltas: dict[str, Any] = {}
        for field in tracked_fields:
            before_value = before.get(field)
            after_value = after.get(field)
            if before_value != after_value:
                field_deltas[field] = {
                    "before": before_value,
                    "after": after_value,
                }

        # Optional rationale signal for debugging/audit trail
        before_rationale_len = len(before.get("rationale", []) or [])
        after_rationale_len = len(after.get("rationale", []) or [])
        if before_rationale_len != after_rationale_len:
            field_deltas["rationale_length"] = {
                "before": before_rationale_len,
                "after": after_rationale_len,
            }

        if field_deltas:
            changed.append(
                {
                    "record_key": key,
                    "fields": field_deltas,
                }
            )

    unchanged_count = len(common_keys) - len(changed)

    return {
        "stage": "decision",
        "dataset": dataset,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "previous_record_count": len(previous_records),
            "current_record_count": len(current_records),
            "added": len(added_keys),
            "removed": len(removed_keys),
            "changed": len(changed),
            "unchanged": unchanged_count,
        },
        "changes": {
            "added_record_keys": added_keys,
            "removed_record_keys": removed_keys,
            "changed_records": changed,
        },
    }


def _index_by_record_key(records: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    index: dict[str, dict[str, Any]] = {}
    for record in records:
        key = _record_key(record)
        index[key] = record
    return index


def _record_key(record: dict[str, Any]) -> str:
    component_id = str(record.get("component_id"))
    cve = str(record.get("cve"))
    return f"{component_id}::{cve}"
