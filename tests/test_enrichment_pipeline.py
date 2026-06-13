"""
Tests for P4.3 enrichment pipeline orchestration.

Function:
    Verifies that the enrichment pipeline runner can execute from config and
    produce records + metadata, and provides an inspectable integration test for
    cached Grype inputs.

Connects to:
    - src/enrichment/pipeline.py:
        Tests orchestration entry points and output writing.
    - config/settings.yaml:
        Uses dataset keys and path conventions.
    - src/enrichment/*:
        Indirectly exercises loader, KEV lookup, normalizers, and enricher.
    - data/mappings/*.json:
        Optional real-cache integration tests for evaluation_main and edge_cases.

Design reason:
    P4.3 should be validated as a runnable stage before wiring into the global
    pipeline CLI.
"""

import json
from pathlib import Path

import pytest

from src.enrichment.pipeline import (
    default_enrichment_output_path,
    run_enrichment_from_config,
    write_enrichment_output,
)
from src.utils.config import load_config


PROJECT_ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = PROJECT_ROOT / "config/settings.yaml"


def test_default_enrichment_output_path_uses_configured_output_dir() -> None:
    config = load_config(CONFIG_PATH)
    path = default_enrichment_output_path(config, "evaluation_main")
    assert str(path).endswith("outputs\\enrichment\\evaluation_main_enriched_records.json") or str(path).endswith("outputs/enrichment/evaluation_main_enriched_records.json")


def test_write_enrichment_output_creates_json_file(tmp_path: Path) -> None:
    payload_records = []
    payload_metadata = {"dataset": "unit-test", "summary": {"total_component_cve_records": 0}}
    output_path = tmp_path / "unit_test_enriched_records.json"

    write_enrichment_output(payload_records, payload_metadata, output_path)

    assert output_path.exists()
    data = json.loads(output_path.read_text(encoding="utf-8"))
    assert data["metadata"]["dataset"] == "unit-test"
    assert data["records"] == []


@pytest.mark.parametrize("dataset", ["evaluation_main", "edge_cases"])
def test_run_enrichment_from_config_with_cached_inputs(dataset: str) -> None:
    """
    Inspectable integration test.
    Requires cached Grype files for each dataset.
    """

    config = load_config(CONFIG_PATH)

    grype_path = Path(config["paths"]["grype"][dataset])
    if not grype_path.exists():
        pytest.skip(f"Missing cached Grype file for {dataset}: {grype_path}")

    records, metadata = run_enrichment_from_config(
        config=config,
        dataset=dataset,
        refresh_kev=False,
    )

    print(f"\nDataset: {dataset}")
    print(json.dumps(metadata["summary"], indent=2))

    assert isinstance(records, list)
    assert "summary" in metadata
    assert metadata["dataset"] == dataset
    assert metadata["summary"]["total_component_cve_records"] == len(records)
