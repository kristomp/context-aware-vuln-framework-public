"""
P4.8 evaluation data loading and alignment.

Function:
    Loads mode-specific decision outputs and aligns records by canonical
    component-CVE key so cross-mode comparisons are deterministic.

Design:
    - Reads decision outputs produced by P4.7 mode runs.
    - Uses component_id::cve as stable comparison key.
    - Enforces key intersection checks by default.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class DecisionRow:
    record_key: str
    component_id: str
    cve: str
    decision: str


def decision_output_path(
    decisions_root: str | Path,
    mode: str,
    dataset: str,
) -> Path:
    root = Path(decisions_root)
    return root / mode / f"{dataset}_{mode}_decision_records.json"


def load_mode_decision_rows(
    decisions_root: str | Path,
    mode: str,
    dataset: str,
) -> tuple[list[DecisionRow], dict[str, Any]]:
    path = decision_output_path(decisions_root, mode, dataset)
    if not path.exists():
        raise FileNotFoundError(f"Decision output not found for mode '{mode}': {path}")

    with path.open("r", encoding="utf-8") as file:
        payload = json.load(file)

    raw_records = payload.get("records", [])
    if not isinstance(raw_records, list):
        raise ValueError(f"Invalid decision payload at {path}: 'records' must be a list")

    rows: list[DecisionRow] = []
    for raw in raw_records:
        component_id = str(raw.get("component_id", ""))
        cve = str(raw.get("cve", ""))
        decision = str(raw.get("decision", "unknown"))

        if not component_id or not cve:
            raise ValueError(
                f"Invalid record in {path}: missing component_id/cve "
                f"(component_id={component_id!r}, cve={cve!r})"
            )

        rows.append(
            DecisionRow(
                record_key=f"{component_id}::{cve}",
                component_id=component_id,
                cve=cve,
                decision=decision,
            )
        )

    metadata = payload.get("metadata", {})
    return rows, metadata


def index_rows_by_key(rows: list[DecisionRow]) -> dict[str, DecisionRow]:
    indexed: dict[str, DecisionRow] = {}
    for row in rows:
        if row.record_key in indexed:
            raise ValueError(f"Duplicate record key detected: {row.record_key}")
        indexed[row.record_key] = row
    return indexed


def load_and_align_mode_rows(
    decisions_root: str | Path,
    dataset: str,
    modes: list[str],
    require_full_key_match: bool = True,
) -> tuple[dict[str, dict[str, DecisionRow]], dict[str, Any]]:
    if not modes:
        raise ValueError("At least one mode is required for evaluation loading.")

    mode_rows: dict[str, list[DecisionRow]] = {}
    mode_metadata: dict[str, dict[str, Any]] = {}
    mode_keys: dict[str, set[str]] = {}

    for mode in modes:
        rows, metadata = load_mode_decision_rows(decisions_root, mode, dataset)
        mode_rows[mode] = rows
        mode_metadata[mode] = metadata
        mode_keys[mode] = {row.record_key for row in rows}

    common_keys = set.intersection(*(keys for keys in mode_keys.values()))
    union_keys = set.union(*(keys for keys in mode_keys.values()))

    if require_full_key_match and common_keys != union_keys:
        missing_by_mode: dict[str, int] = {}
        for mode in modes:
            missing_by_mode[mode] = len(union_keys - mode_keys[mode])

        raise ValueError(
            "Mode decision outputs do not share identical key sets. "
            f"Common={len(common_keys)} Union={len(union_keys)} Missing={missing_by_mode}"
        )

    aligned_by_mode: dict[str, dict[str, DecisionRow]] = {}
    for mode in modes:
        indexed = index_rows_by_key(mode_rows[mode])
        aligned_by_mode[mode] = {key: indexed[key] for key in sorted(common_keys)}

    alignment_metadata: dict[str, Any] = {
        "dataset": dataset,
        "modes": modes,
        "common_record_count": len(common_keys),
        "union_record_count": len(union_keys),
        "require_full_key_match": require_full_key_match,
        "mode_record_counts": {mode: len(mode_rows[mode]) for mode in modes},
    }

    return aligned_by_mode, {
        "alignment": alignment_metadata,
        "mode_metadata": mode_metadata,
    }
