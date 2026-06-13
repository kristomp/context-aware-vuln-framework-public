"""
P4.8 evaluation artifact reporting.

Function:
    Writes evaluation-ready artifacts (JSON) from computed comparison metrics.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any


def build_evaluation_run_tag(dataset: str) -> str:
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{dataset}_{timestamp}"


def evaluation_output_dir(
    evaluation_root: str | Path,
    dataset: str,
    run_tag: str,
) -> Path:
    root = Path(evaluation_root)
    out_dir = root / dataset / run_tag
    out_dir.mkdir(parents=True, exist_ok=True)
    return out_dir


def write_json(payload: dict[str, Any], path: str | Path) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", encoding="utf-8") as file:
        json.dump(payload, file, indent=2)


def write_evaluation_artifacts(
    evaluation_root: str | Path,
    dataset: str,
    run_tag: str,
    metadata: dict[str, Any],
    metrics: dict[str, Any],
) -> dict[str, str]:
    out_dir = evaluation_output_dir(evaluation_root, dataset, run_tag)

    manifest_path = out_dir / "manifest.json"
    mode_summary_path = out_dir / "mode_summaries.json"
    pairwise_path = out_dir / "pairwise_comparisons.json"

    manifest_payload = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "dataset": dataset,
        "run_tag": run_tag,
        "metadata": metadata,
        "files": {
            "mode_summaries": str(mode_summary_path),
            "pairwise_comparisons": str(pairwise_path),
        },
    }

    write_json(manifest_payload, manifest_path)
    write_json(metrics.get("mode_summaries", {}), mode_summary_path)
    write_json(metrics.get("pairwise_comparisons", {}), pairwise_path)

    return {
        "output_dir": str(out_dir),
        "manifest": str(manifest_path),
        "mode_summaries": str(mode_summary_path),
        "pairwise_comparisons": str(pairwise_path),
    }
