"""
P4.4 context pipeline orchestration.

Function:
    Applies installation-specific context onto P4.3 enriched component-CVE
    records and writes contextualized output for downstream stages.

Connects to:
    - config/settings.yaml:
        Reads dataset selection, context input path, defaults, and output paths.
    - outputs/enrichment/*.json:
        Reads enriched component-CVE records from P4.3 when records are not
        passed directly from the caller.
    - src/context/loader.py:
        Loads/normalizes context snapshot and builds lookup maps.
    - src/context/integrator.py:
        Applies context to each component-CVE record.
    - src/models.py:
        Uses ComponentCVERecord and Context dataclasses.
    - src/pipeline/__main__.py:
        Can be called by main pipeline after enrichment.

Design reason:
    Keep P4.4 context integration testable and modular while preserving
    deterministic, inspectable stage outputs.
"""

from __future__ import annotations

from dataclasses import asdict
import json
import logging
from pathlib import Path
from typing import Any

from src.context.integrator import apply_context_to_records
from src.context.loader import (
    build_context_lookup,
    context_defaults_from_config,
    load_context_snapshot,
)
from src.enrichment.pipeline import default_enrichment_output_path
from src.models import ComponentCVERecord


logger = logging.getLogger(__name__)


def run_context_from_config(
    config: dict[str, Any],
    dataset: str | None = None,
    records: list[ComponentCVERecord] | None = None,
) -> tuple[list[ComponentCVERecord], dict[str, Any]]:
    
    selected_dataset = dataset or config.get("pipeline", {}).get("dataset", "evaluation_main")

    context_path = _resolve_dataset_path(config, "context", selected_dataset)
    defaults = context_defaults_from_config(config)

    logger.info("Running context integration for dataset: %s", selected_dataset)
    logger.info("Context path: %s", context_path)

    context_snapshot = load_context_snapshot(context_path)
    context_lookup = build_context_lookup(context_snapshot)

    enrichment_metadata: dict[str, Any] | None = None
    if records is None:
        enrichment_output_path = default_enrichment_output_path(config, selected_dataset)
        loaded_records, enrichment_metadata = load_records_from_output(enrichment_output_path)
        records = loaded_records
        logger.info("Loaded enrichment records from: %s", enrichment_output_path)

    contextualized_records, integration_summary = apply_context_to_records(
        records=records,
        context_lookup=context_lookup,
        defaults=defaults,
    )

    metadata = {
        "dataset": selected_dataset,
        "context_path": str(context_path),
        "context_snapshot": {
            "dataset": context_snapshot.get("dataset"),
            "snapshot_version": context_snapshot.get("snapshot_version"),
            "id_strategy": context_snapshot.get("id_strategy"),
        },
        "context_lookup_stats": context_lookup.get("stats", {}),
        "defaults": asdict(defaults),
        "integration_summary": integration_summary,
        "summary": summarize_contextualized_records(contextualized_records),
    }

    if enrichment_metadata is not None:
        metadata["upstream_enrichment_metadata"] = enrichment_metadata

    return contextualized_records, metadata


def write_context_output(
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


def default_context_output_path(config: dict[str, Any], dataset: str) -> Path:
    output_dir = Path(config["paths"]["outputs"]["context"])
    return output_dir / f"{dataset}_contextualized_records.json"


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


def summarize_contextualized_records(records: list[ComponentCVERecord]) -> dict[str, Any]:
    criticality_counts: dict[str, int] = {}
    exposure_counts: dict[str, int] = {}
    controls_counts: dict[str, int] = {}

    for record in records:
        criticality_counts[record.criticality] = criticality_counts.get(record.criticality, 0) + 1
        exposure_counts[record.exposure] = exposure_counts.get(record.exposure, 0) + 1
        controls_counts[record.controls] = controls_counts.get(record.controls, 0) + 1

    return {
        "total_component_cve_records": len(records),
        "criticality_counts": dict(sorted(criticality_counts.items())),
        "exposure_counts": dict(sorted(exposure_counts.items())),
        "controls_counts": dict(sorted(controls_counts.items())),
    }


def _resolve_dataset_path(config: dict[str, Any], path_group: str, dataset: str) -> Path:
    try:
        return Path(config["paths"][path_group][dataset])
    except KeyError as exc:
        raise KeyError(
            f"Dataset '{dataset}' is not configured under paths.{path_group}"
        ) from exc
