"""
P4.6/P4.7 VEX pipeline orchestration.

Function:
    Applies deterministic VEX status mapping to decision-stage component-CVE
    records and writes VEX-stage outputs for reporting and downstream analysis.

Connects to:
    - config/settings.yaml:
        Reads dataset selection and VEX output paths.
    - outputs/decisions/*.json:
        Reads decision-stage records when records are not passed directly.
    - src/vex/status_mapper.py:
        Applies deterministic VEX status mapping rules.
    - src/models.py:
        Uses ComponentCVERecord dataclass as canonical stage record.
    - src/pipeline/modes.py:
        Validates mode and supports mode-aware output/input routing.
    - src/pipeline/__main__.py:
        Called after decision stage in integrated pipeline runs.

Design reason:
    Keep VEX stage modular, deterministic, and inspectable, while supporting
    mode-specific evaluation outputs in P4.7.
"""

from __future__ import annotations

from dataclasses import asdict
from datetime import datetime, timezone
import json
import logging
from pathlib import Path
from typing import Any

from src.decision.pipeline import default_decision_output_path
from src.models import ComponentCVERecord
from src.pipeline.modes import validate_pipeline_mode
from src.vex.status_mapper import apply_vex_status


logger = logging.getLogger(__name__)


def run_vex_from_config(
    config: dict[str, Any],
    dataset: str | None = None,
    records: list[ComponentCVERecord] | None = None,
    mode_override: str | None = None,
) -> tuple[list[ComponentCVERecord], dict[str, Any]]:
    selected_dataset = dataset or config.get("pipeline", {}).get("dataset", "evaluation_main")
    selected_mode = validate_pipeline_mode(
        mode_override or config.get("pipeline", {}).get("mode")
    )

    upstream_decision_metadata: dict[str, Any] | None = None
    if records is None:
        decision_output_path = _resolve_decision_input_path(
            config=config,
            dataset=selected_dataset,
            mode=selected_mode,
        )
        records, upstream_decision_metadata = load_records_from_output(decision_output_path)
        logger.info("Loaded decision records from: %s", decision_output_path)

    logger.info("Running VEX stage for dataset=%s mode=%s", selected_dataset, selected_mode)

    vex_records: list[ComponentCVERecord] = []
    for record in records:
        vex_records.append(apply_vex_status(record))

    summary = summarize_vex_records(vex_records)

    metadata: dict[str, Any] = {
        "dataset": selected_dataset,
        "mode": selected_mode,
        "summary": summary,
        "vex_policy": {
            "type": "deterministic_context_aware_vex_mapping",
            "statuses": ["affected", "not_affected", "under_investigation"],
            "consistency_guard": "urgent_decisions_cannot_be_not_affected",
            "not_affected_burden": "strict",
        },
    }

    if upstream_decision_metadata is not None:
        metadata["upstream_decision_metadata"] = upstream_decision_metadata

    return vex_records, metadata


def write_vex_output(
    records: list[ComponentCVERecord],
    metadata: dict[str, Any],
    output_path: str | Path,
) -> None:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    payload = {
        "metadata": metadata,
        "records": [asdict(record) for record in records],
    }

    with path.open("w", encoding="utf-8") as file:
        json.dump(payload, file, indent=2)


def write_latest_and_versioned_vex_outputs(
    records: list[ComponentCVERecord],
    metadata: dict[str, Any],
    output_dir: str | Path,
    dataset: str,
) -> tuple[Path, Path]:
  
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    historical_dir = out_dir / "historical"
    historical_dir.mkdir(parents=True, exist_ok=True)

    latest_path = out_dir / f"{dataset}_vex_records.json"
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    versioned_path = historical_dir / f"{dataset}_vex_records_{timestamp}.json"

    write_vex_output(records, metadata, latest_path)
    write_vex_output(records, metadata, versioned_path)

    return latest_path, versioned_path


def default_vex_output_path(
    config: dict[str, Any],
    dataset: str,
    mode: str | None = None,
) -> Path:
    output_dir = Path(config["paths"]["outputs"]["vex"])

    if mode is not None:
        validated_mode = validate_pipeline_mode(mode)
        output_dir = output_dir / validated_mode

    return output_dir / f"{dataset}_vex_records.json"


def load_records_from_output(path: str | Path) -> tuple[list[ComponentCVERecord], dict[str, Any]]:
    payload_path = Path(path)
    if not payload_path.exists():
        raise FileNotFoundError(f"Expected stage output file not found: {payload_path}")

    with payload_path.open("r", encoding="utf-8") as file:
        payload = json.load(file)

    raw_records = payload.get("records", [])
    if not isinstance(raw_records, list):
        raise ValueError(f"Output payload must contain list field 'records': {payload_path}")

    records = [ComponentCVERecord(**raw) for raw in raw_records]
    metadata = payload.get("metadata", {})

    return records, metadata


def summarize_vex_records(records: list[ComponentCVERecord]) -> dict[str, Any]:
    vex_status_counts: dict[str, int] = {}
    decision_counts: dict[str, int] = {}

    for record in records:
        vex_status_counts[record.vex_status] = vex_status_counts.get(record.vex_status, 0) + 1
        decision_counts[record.decision] = decision_counts.get(record.decision, 0) + 1

    return {
        "total_component_cve_records": len(records),
        "vex_status_counts": dict(sorted(vex_status_counts.items())),
        "decision_counts": dict(sorted(decision_counts.items())),
    }


def _resolve_decision_input_path(
    config: dict[str, Any],
    dataset: str,
    mode: str,
) -> Path:
   
    decisions_root = Path(config["paths"]["outputs"]["decisions"])
    mode_path = decisions_root / mode / f"{dataset}_decision_records.json"
    if mode_path.exists():
        return mode_path

    return default_decision_output_path(config, dataset)
