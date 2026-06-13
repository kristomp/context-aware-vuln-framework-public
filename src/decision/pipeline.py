"""
P4.5/P4.7 decision pipeline orchestration.

Function:
    Applies decision logic to component-CVE records with mode-aware policy
    selection:
    - full_context: SSVC-inspired decision rules on contextualized records
    - full_no_context: SSVC-inspired rules with neutral context values
    - cvss_only: CVSS-severity-only baseline decision mapping

Connects to:
    - config/settings.yaml:
        Reads dataset selection, mode, and output paths.
    - outputs/context/*.json:
        Reads contextualized records when mode requires context and records are
        not passed by caller.
    - outputs/enrichment/*.json:
        Reads enriched records for non-context modes when records are not passed.
    - src/decision/exploitation.py:
        Derives exploitation_state for SSVC-inspired policy.
    - src/decision/rules.py:
        Applies SSVC-inspired deterministic decision logic.
    - src/decision/cvss_only.py:
        Applies CVSS-only baseline decision logic.
    - src/pipeline/modes.py:
        Validates and interprets pipeline modes.
    - src/models.py:
        Uses ComponentCVERecord dataclass.
    - src/pipeline/__main__.py:
        Called by main pipeline orchestration.

Design reason:
    Keep decision behavior deterministic and auditable while enabling thesis
    evaluation modes without branching decision semantics across many modules.
"""

from __future__ import annotations

from dataclasses import asdict, replace
import json
import logging
from pathlib import Path
from typing import Any

from src.context.pipeline import default_context_output_path
from src.decision.cvss_only import (
    apply_cvss_only_decision,
    get_cvss_only_policy_metadata,
)
from src.decision.exploitation import apply_exploitation_state
from src.decision.rules import apply_decision, get_decision_rule_table
from src.enrichment.pipeline import default_enrichment_output_path
from src.models import ComponentCVERecord
from src.pipeline.modes import (
    MODE_FULL_NO_CONTEXT,
    is_context_enabled,
    is_cvss_only_mode,
    validate_pipeline_mode,
)

logger = logging.getLogger(__name__)


def run_decision_from_config(
    config: dict[str, Any],
    dataset: str | None = None,
    records: list[ComponentCVERecord] | None = None,
    mode_override: str | None = None,
) -> tuple[list[ComponentCVERecord], dict[str, Any]]:
    selected_dataset = dataset or config.get("pipeline", {}).get("dataset", "evaluation_main")
    selected_mode = validate_pipeline_mode(
        mode_override or config.get("pipeline", {}).get("mode")
    )

    upstream_context_metadata: dict[str, Any] | None = None
    upstream_enrichment_metadata: dict[str, Any] | None = None

    if records is None:
        if is_context_enabled(selected_mode):
            context_output_path = default_context_output_path(config, selected_dataset)
            records, upstream_context_metadata = load_records_from_output(context_output_path)
            logger.info("Loaded contextualized records from: %s", context_output_path)
        else:
            enrichment_output_path = default_enrichment_output_path(config, selected_dataset)
            records, upstream_enrichment_metadata = load_records_from_output(enrichment_output_path)
            logger.info("Loaded enriched records from: %s", enrichment_output_path)

    logger.info(
        "Running decision stage for dataset=%s mode=%s",
        selected_dataset,
        selected_mode,
    )

    decided_records: list[ComponentCVERecord] = []

    if is_cvss_only_mode(selected_mode):
        for record in records:
            with_decision = apply_cvss_only_decision(record)
            decided_records.append(with_decision)

        policy_metadata = get_cvss_only_policy_metadata()
        rule_stats = {
            "rule_hit_counts": {},
            "records_without_rule_id": 0,
            "unique_rules_hit": 0,
            "note": "Not applicable for cvss_only policy.",
        }
        rule_table: list[dict[str, str]] = []
    else:
        records_for_decision = records
        neutral_context_applied = False

        if selected_mode == MODE_FULL_NO_CONTEXT:
            records_for_decision = _apply_neutral_context_for_full_no_context(records)
            neutral_context_applied = True

        for record in records_for_decision:
            with_state = apply_exploitation_state(record)
            with_decision = apply_decision(with_state)
            decided_records.append(with_decision)

        rule_table = get_decision_rule_table()
        rule_stats = summarize_rule_hits(decided_records)

        policy_metadata = {
            "type": "ssvc_inspired_deterministic_rules",
            "rule_count": len(rule_table),
            "outputs": ["immediate", "out_of_cycle", "scheduled", "defer"],
            "unknown_handling": "conservative_fallback_in_decision_evaluation",
            "combination_space_note": "5x5x4x4x4 = 1600 normalized input combinations",
        }
        if neutral_context_applied:
            policy_metadata["full_no_context_neutralization"] = {
                "criticality": "medium",
                "exposure": "medium",
                "controls": "partial",
            }

    summary = summarize_decision_records(decided_records)

    metadata: dict[str, Any] = {
        "dataset": selected_dataset,
        "mode": selected_mode,
        "summary": summary,
        "decision_policy": policy_metadata,
        "decision_rule_table": rule_table,
        "rule_usage": rule_stats,
    }

    if upstream_context_metadata is not None:
        metadata["upstream_context_metadata"] = upstream_context_metadata
    if upstream_enrichment_metadata is not None:
        metadata["upstream_enrichment_metadata"] = upstream_enrichment_metadata

    return decided_records, metadata


def write_decision_output(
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


def default_decision_output_path(config: dict[str, Any], dataset: str) -> Path:
    output_dir = Path(config["paths"]["outputs"]["decisions"])
    return output_dir / f"{dataset}_decision_records.json"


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


def summarize_decision_records(records: list[ComponentCVERecord]) -> dict[str, Any]:
    decision_counts: dict[str, int] = {}
    exploitation_state_counts: dict[str, int] = {}

    for record in records:
        decision_counts[record.decision] = decision_counts.get(record.decision, 0) + 1
        exploitation_state_counts[record.exploitation_state] = (
            exploitation_state_counts.get(record.exploitation_state, 0) + 1
        )

    return {
        "total_component_cve_records": len(records),
        "decision_counts": dict(sorted(decision_counts.items())),
        "exploitation_state_counts": dict(sorted(exploitation_state_counts.items())),
    }


def summarize_rule_hits(records: list[ComponentCVERecord]) -> dict[str, Any]:
    rule_hit_counts: dict[str, int] = {}
    unmatched_records = 0

    for record in records:
        rule_id = _extract_rule_id_from_rationale(record.rationale)
        if rule_id is None:
            unmatched_records += 1
            continue
        rule_hit_counts[rule_id] = rule_hit_counts.get(rule_id, 0) + 1

    return {
        "rule_hit_counts": dict(sorted(rule_hit_counts.items())),
        "records_without_rule_id": unmatched_records,
        "unique_rules_hit": len(rule_hit_counts),
    }


def _extract_rule_id_from_rationale(rationale: list[str]) -> str | None:
    marker_prefix = "Decision rule "
    marker_mid = " matched:"

    for line in reversed(rationale):
        if line.startswith(marker_prefix) and marker_mid in line:
            remainder = line[len(marker_prefix):]
            return remainder.split(marker_mid, 1)[0].strip()

    return None


def _apply_neutral_context_for_full_no_context(
    records: list[ComponentCVERecord],
) -> list[ComponentCVERecord]:
   
    neutralized: list[ComponentCVERecord] = []

    for record in records:
        rationale = list(record.rationale)
        rationale.append(
            "full_no_context neutralization applied: "
            "criticality=medium, exposure=medium, controls=partial"
        )

        neutralized.append(
            replace(
                record,
                criticality="medium",
                exposure="medium",
                controls="partial",
                rationale=rationale,
            )
        )

    return neutralized
