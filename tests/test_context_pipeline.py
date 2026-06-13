"""
Tests for P4.4 context pipeline orchestration.

Covers:
- run_context_from_config with provided records
- context output write/read shape
- fallback to loading records from enrichment output
"""

from dataclasses import asdict
import json
from pathlib import Path

import yaml

from src.context.pipeline import (
    default_context_output_path,
    load_records_from_output,
    run_context_from_config,
    write_context_output,
)
from src.enrichment.pipeline import default_enrichment_output_path
from src.models import ComponentCVERecord


def _record(component_id: str, purl: str | None, cve: str) -> ComponentCVERecord:
    return ComponentCVERecord(
        component_id=component_id,
        component_name=component_id,
        component_version="1.0.0",
        purl=purl,
        cve=cve,
    )


def _write_yaml(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(payload, sort_keys=False), encoding="utf-8")


def _base_config(tmp_path: Path) -> dict:
    return {
        "pipeline": {"dataset": "generated_test"},
        "paths": {
            "context": {
                "generated_test": str(tmp_path / "data" / "context" / "ctx.yaml"),
            },
            "outputs": {
                "context": str(tmp_path / "outputs" / "context"),
                "enrichment": str(tmp_path / "outputs" / "enrichment"),
            },
        },
        "defaults": {
            "context": {
                "criticality": "unknown",
                "exposure": "unknown",
                "controls": "unknown",
            }
        },
    }


def test_run_context_from_config_with_direct_records(tmp_path: Path) -> None:
    config = _base_config(tmp_path)

    _write_yaml(
        Path(config["paths"]["context"]["generated_test"]),
        {
            "dataset": "generated_test",
            "snapshot_version": "v1",
            "entries": [
                {
                    "component_id": "SPDXRef-a",
                    "purl": "pkg:pypi/a@1.0.0",
                    "criticality": "high",
                    "exposure": "high",
                    "controls": "partial",
                }
            ],
        },
    )

    records = [
        _record("SPDXRef-a", "pkg:pypi/a@1.0.0", "CVE-1"),
        _record("SPDXRef-b", "pkg:pypi/b@1.0.0", "CVE-2"),
    ]

    contextualized, metadata = run_context_from_config(
        config=config,
        dataset="generated_test",
        records=records,
    )

    assert len(contextualized) == 2
    assert contextualized[0].criticality == "high"
    assert contextualized[1].criticality == "unknown"

    summary = metadata["integration_summary"]
    assert summary["total_records"] == 2
    assert summary["matched_component_id"] == 1
    assert summary["matched_purl"] == 0
    assert summary["defaulted"] == 1


def test_write_context_output_and_reload_records(tmp_path: Path) -> None:
    out_path = tmp_path / "outputs" / "context" / "test_contextualized_records.json"

    records = [_record("SPDXRef-a", "pkg:pypi/a@1.0.0", "CVE-1")]
    records[0].criticality = "high"
    records[0].exposure = "medium"
    records[0].controls = "strong"

    metadata = {"dataset": "generated_test", "summary": {"total_component_cve_records": 1}}
    write_context_output(records, metadata, out_path)

    loaded_records, loaded_metadata = load_records_from_output(out_path)

    assert len(loaded_records) == 1
    assert loaded_records[0].component_id == "SPDXRef-a"
    assert loaded_records[0].criticality == "high"
    assert loaded_metadata["dataset"] == "generated_test"


def test_run_context_from_config_loads_from_enrichment_output_when_records_not_passed(tmp_path: Path) -> None:
    config = _base_config(tmp_path)

    _write_yaml(
        Path(config["paths"]["context"]["generated_test"]),
        {
            "dataset": "generated_test",
            "snapshot_version": "v1",
            "entries": [
                {
                    "component_id": "SPDXRef-a",
                    "purl": "pkg:pypi/a@1.0.0",
                    "criticality": "high",
                    "exposure": "high",
                    "controls": "partial",
                }
            ],
        },
    )

    enrichment_output = default_enrichment_output_path(config, "generated_test")
    enrichment_output.parent.mkdir(parents=True, exist_ok=True)

    enrichment_records = [
        _record("SPDXRef-a", "pkg:pypi/a@1.0.0", "CVE-1"),
        _record("SPDXRef-z", "pkg:pypi/z@9.9.9", "CVE-9"),
    ]
    payload = {
        "metadata": {"dataset": "generated_test", "note": "upstream"},
        "records": [asdict(r) for r in enrichment_records],
    }
    enrichment_output.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    contextualized, metadata = run_context_from_config(
        config=config,
        dataset="generated_test",
        records=None,
    )

    assert len(contextualized) == 2
    assert contextualized[0].criticality == "high"
    assert contextualized[1].criticality == "unknown"

    assert "upstream_enrichment_metadata" in metadata
    assert metadata["upstream_enrichment_metadata"]["note"] == "upstream"

    # also verify default output path helper
    out_path = default_context_output_path(config, "generated_test")
    assert out_path.name == "generated_test_contextualized_records.json"
