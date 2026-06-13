"""
Reclassification traceability for enrichment stage (P4.3).

Function:
    Compares previous and current enrichment outputs and writes a compact
    change report for component-CVE records.

Connects to:
    - outputs/enrichment/*.json
    - outputs/reclassification/*.json
    - src/pipeline/__main__.py (calls this after each enrichment run)

Design reason:
    PoC update mechanism is rerun-based. This module gives deterministic
    traceability without adding orchestration complexity.

Traceability note:
    In addition to record diffs, this report captures Grype execution context
    from enrichment metadata (refresh/reuse trigger + cache file metadata).
"""

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any


TRACKED_FIELDS: tuple[str, ...] = (
    "component_name",
    "component_version",
    "purl",
    "cvss_score",
    "cvss_severity",
    "epss_score",
    "epss_level",
    "kev",
)


def load_json_if_exists(path: str | Path) -> dict[str, Any] | None:
    file_path = Path(path)
    if not file_path.exists():
        return None

    with file_path.open("r", encoding="utf-8") as file:
        return json.load(file)


def write_enrichment_change_report(report: dict[str, Any], output_path: str | Path) -> None:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=2)


def write_latest_and_versioned_change_reports(
    report: dict[str, Any],
    output_dir: str | Path,
    dataset: str,
) -> tuple[Path, Path]:
    """
    Write both:
    1) latest rolling file: <dataset>_enrichment_changes.json
    2) immutable timestamped file: <dataset>_enrichment_changes_<UTCSTAMP>.json
    """
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    latest_path = out_dir / f"{dataset}_enrichment_changes.json"

    ts = _timestamp_for_filename(report.get("generated_at_utc"))
    versioned_path = out_dir / f"{dataset}_enrichment_changes_{ts}.json"

    write_enrichment_change_report(report, latest_path)
    write_enrichment_change_report(report, versioned_path)

    return latest_path, versioned_path


def build_enrichment_change_report(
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

        if field_deltas:
            changed.append(
                {
                    "record_key": key,
                    "fields": field_deltas,
                }
            )

    unchanged_count = len(common_keys) - len(changed)

    previous_metadata = (previous_payload or {}).get("metadata", {})
    current_metadata = current_payload.get("metadata", {})

    grype_previous = previous_metadata.get("grype_execution")
    grype_current = current_metadata.get("grype_execution")
    grype_refreshed = bool(
        isinstance(grype_current, dict) and grype_current.get("refreshed")
    )

    return {
        "stage": "enrichment",
        "dataset": dataset,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "previous_record_count": len(previous_records),
            "current_record_count": len(current_records),
            "added": len(added_keys),
            "removed": len(removed_keys),
            "changed": len(changed),
            "unchanged": unchanged_count,
            "grype_refreshed": grype_refreshed,
        },
        "run_context": {
            "grype_execution_previous": grype_previous,
            "grype_execution_current": grype_current,
            "grype_execution_changed": grype_previous != grype_current,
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


def _timestamp_for_filename(generated_at_utc: Any) -> str:
    if not isinstance(generated_at_utc, str):
        return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")

    # Handles strings like: 2026-05-04T17:53:46.706658+00:00
    dt = datetime.fromisoformat(generated_at_utc)
    return dt.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
