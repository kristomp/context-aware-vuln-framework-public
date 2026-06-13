"""
Integration tests for P4.8 evaluation pipeline.

Covers:
- loading mode decision outputs from disk
- key alignment checks
- artifact writing in outputs/evaluation
"""

from dataclasses import asdict
import json
from pathlib import Path

from src.evaluation.pipeline import run_evaluation_from_config
from src.models import ComponentCVERecord


def _record(component_id: str, cve: str, decision: str) -> ComponentCVERecord:
    return ComponentCVERecord(
        component_id=component_id,
        component_name=component_id,
        component_version="1.0.0",
        purl=f"pkg:test/{component_id.lower()}@1.0.0",
        cve=cve,
        decision=decision,
    )


def _write_mode_decision_output(
    root: Path,
    mode: str,
    dataset: str,
    records: list[ComponentCVERecord],
) -> None:
    mode_dir = root / "outputs" / "decisions" / mode
    mode_dir.mkdir(parents=True, exist_ok=True)

    output_path = mode_dir / f"{dataset}_{mode}_decision_records.json"
    payload = {
        "metadata": {
            "dataset": dataset,
            "mode": mode,
            "summary": {
                "total_component_cve_records": len(records),
            },
        },
        "records": [asdict(r) for r in records],
    }
    output_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def _base_config(tmp_path: Path, dataset: str = "generated_test") -> dict:
    return {
        "pipeline": {"dataset": dataset},
        "paths": {
            "outputs": {
                "decisions": str(tmp_path / "outputs" / "decisions"),
                "evaluation": str(tmp_path / "outputs" / "evaluation"),
                "logs": str(tmp_path / "outputs" / "logs"),
            }
        },
    }


def test_run_evaluation_from_config_writes_artifacts(tmp_path: Path) -> None:
    dataset = "generated_test"

    keys = [
        ("SPDXRef-A", "CVE-1"),
        ("SPDXRef-A", "CVE-2"),
        ("SPDXRef-B", "CVE-3"),
    ]

    _write_mode_decision_output(
        tmp_path,
        "cvss_only",
        dataset,
        [
            _record(keys[0][0], keys[0][1], "immediate"),
            _record(keys[1][0], keys[1][1], "out_of_cycle"),
            _record(keys[2][0], keys[2][1], "scheduled"),
        ],
    )
    _write_mode_decision_output(
        tmp_path,
        "full_no_context",
        dataset,
        [
            _record(keys[0][0], keys[0][1], "out_of_cycle"),
            _record(keys[1][0], keys[1][1], "scheduled"),
            _record(keys[2][0], keys[2][1], "scheduled"),
        ],
    )
    _write_mode_decision_output(
        tmp_path,
        "full_context",
        dataset,
        [
            _record(keys[0][0], keys[0][1], "out_of_cycle"),
            _record(keys[1][0], keys[1][1], "defer"),
            _record(keys[2][0], keys[2][1], "defer"),
        ],
    )

    config = _base_config(tmp_path, dataset)
    summary, payload = run_evaluation_from_config(
        config=config,
        dataset=dataset,
        modes=["cvss_only", "full_no_context", "full_context"],
        run_tag="testrun",
        require_full_key_match=True,
    )

    assert summary["dataset"] == dataset
    assert summary["run_tag"] == "testrun"
    assert summary["record_count"] == 3

    written = summary["written_paths"]
    assert Path(written["manifest"]).exists()
    assert Path(written["mode_summaries"]).exists()
    assert Path(written["pairwise_comparisons"]).exists()

    assert "mode_summaries" in payload["metrics"]
    assert "pairwise_comparisons" in payload["metrics"]


def test_run_evaluation_from_config_rejects_key_mismatch_by_default(tmp_path: Path) -> None:
    dataset = "generated_test"

    _write_mode_decision_output(
        tmp_path,
        "cvss_only",
        dataset,
        [
            _record("SPDXRef-A", "CVE-1", "immediate"),
            _record("SPDXRef-A", "CVE-2", "scheduled"),
        ],
    )
    _write_mode_decision_output(
        tmp_path,
        "full_no_context",
        dataset,
        [
            _record("SPDXRef-A", "CVE-1", "scheduled"),
        ],
    )
    _write_mode_decision_output(
        tmp_path,
        "full_context",
        dataset,
        [
            _record("SPDXRef-A", "CVE-1", "defer"),
            _record("SPDXRef-A", "CVE-2", "defer"),
        ],
    )

    config = _base_config(tmp_path, dataset)

    try:
        run_evaluation_from_config(
            config=config,
            dataset=dataset,
            modes=["cvss_only", "full_no_context", "full_context"],
            run_tag="mismatch",
            require_full_key_match=True,
        )
        assert False, "Expected ValueError on key mismatch"
    except ValueError:
        pass


def test_run_evaluation_from_config_allows_key_mismatch_when_disabled(tmp_path: Path) -> None:
    dataset = "generated_test"

    _write_mode_decision_output(
        tmp_path,
        "cvss_only",
        dataset,
        [
            _record("SPDXRef-A", "CVE-1", "immediate"),
            _record("SPDXRef-A", "CVE-2", "scheduled"),
        ],
    )
    _write_mode_decision_output(
        tmp_path,
        "full_no_context",
        dataset,
        [
            _record("SPDXRef-A", "CVE-1", "scheduled"),
        ],
    )
    _write_mode_decision_output(
        tmp_path,
        "full_context",
        dataset,
        [
            _record("SPDXRef-A", "CVE-1", "defer"),
            _record("SPDXRef-A", "CVE-2", "defer"),
        ],
    )

    config = _base_config(tmp_path, dataset)

    summary, _ = run_evaluation_from_config(
        config=config,
        dataset=dataset,
        modes=["cvss_only", "full_no_context", "full_context"],
        run_tag="mismatch-allowed",
        require_full_key_match=False,
    )

    # Only one key is common across all three modes
    assert summary["record_count"] == 1
