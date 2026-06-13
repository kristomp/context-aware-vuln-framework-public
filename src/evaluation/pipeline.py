"""
P4.8 evaluation pipeline orchestration.

Function:
    Loads mode-specific decision outputs, computes comparison metrics, and
    writes evaluation artifacts to outputs/evaluation.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.evaluation.loader import load_and_align_mode_rows
from src.evaluation.metrics import build_evaluation_metrics
from src.evaluation.reporting import (
    build_evaluation_run_tag,
    write_evaluation_artifacts,
)


DEFAULT_EVALUATION_MODES: tuple[str, ...] = (
    "cvss_only",
    "full_no_context",
    "full_context",
)


def run_evaluation_from_config(
    config: dict[str, Any],
    dataset: str | None = None,
    modes: list[str] | None = None,
    run_tag: str | None = None,
    require_full_key_match: bool = True,
) -> tuple[dict[str, Any], dict[str, Any]]:
    selected_dataset = dataset or config.get("pipeline", {}).get("dataset", "evaluation_main")
    selected_modes = modes or list(DEFAULT_EVALUATION_MODES)

    decisions_root = Path(config["paths"]["outputs"]["decisions"])
    evaluation_root = Path(config["paths"]["outputs"]["evaluation"])

    aligned_by_mode, loader_metadata = load_and_align_mode_rows(
        decisions_root=decisions_root,
        dataset=selected_dataset,
        modes=selected_modes,
        require_full_key_match=require_full_key_match,
    )

    metrics = build_evaluation_metrics(aligned_by_mode)

    selected_run_tag = run_tag or build_evaluation_run_tag(selected_dataset)

    metadata: dict[str, Any] = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "dataset": selected_dataset,
        "modes": selected_modes,
        "paths": {
            "decisions_root": str(decisions_root),
            "evaluation_root": str(evaluation_root),
        },
        "loader": loader_metadata,
        "require_full_key_match": require_full_key_match,
    }

    written_paths = write_evaluation_artifacts(
        evaluation_root=evaluation_root,
        dataset=selected_dataset,
        run_tag=selected_run_tag,
        metadata=metadata,
        metrics=metrics,
    )

    summary = {
        "dataset": selected_dataset,
        "modes": selected_modes,
        "run_tag": selected_run_tag,
        "record_count": loader_metadata["alignment"]["common_record_count"],
        "written_paths": written_paths,
    }

    return summary, {
        "metadata": metadata,
        "metrics": metrics,
    }
