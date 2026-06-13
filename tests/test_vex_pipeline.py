"""
Tests for P4.6 VEX pipeline orchestration.

Covers:
- run_vex_from_config with direct records
- load records from decision output when records are not passed
- VEX output writing
- latest + historical VEX output writing
"""

from dataclasses import asdict
import json
from pathlib import Path

from src.decision.pipeline import default_decision_output_path
from src.models import ComponentCVERecord
from src.vex.pipeline import (
    default_vex_output_path,
    run_vex_from_config,
    write_latest_and_versioned_vex_outputs,
    write_vex_output,
)


def _record(
    *,
    component_id: str,
    cve: str,
    decision: str,
    exposure: str,
    controls: str,
    exploitation_state: str,
) -> ComponentCVERecord:
    return ComponentCVERecord(
        component_id=component_id,
        component_name=component_id,
        component_version="1.0.0",
        purl=f"pkg:pypi/{component_id.lower()}@1.0.0",
        cve=cve,
        decision=decision,
        exposure=exposure,
        controls=controls,
        exploitation_state=exploitation_state,
    )


def _base_config(tmp_path: Path) -> dict:
    return {
        "pipeline": {"dataset": "generated_test"},
        "paths": {
            "outputs": {
                "decisions": str(tmp_path / "outputs" / "decisions"),
                "vex": str(tmp_path / "outputs" / "vex"),
            }
        },
    }


def test_run_vex_from_config_with_direct_records(tmp_path: Path) -> None:
    config = _base_config(tmp_path)
    records = [
        _record(
            component_id="SPDXRef-a",
            cve="CVE-1",
            decision="defer",
            exposure="low",
            controls="strong",
            exploitation_state="low",
        ),
        _record(
            component_id="SPDXRef-b",
            cve="CVE-2",
            decision="scheduled",
            exposure="high",
            controls="partial",
            exploitation_state="low",
        ),
    ]

    vex_records, metadata = run_vex_from_config(
        config=config,
        dataset="generated_test",
        records=records,
    )

    assert len(vex_records) == 2
    assert metadata["summary"]["total_component_cve_records"] == 2
    assert metadata["summary"]["vex_status_counts"] == {
        "affected": 1,
        "not_affected": 1,
    }
    # Verify actual mapped outcomes, not just shape.
    by_key = {f"{r.component_id}::{r.cve}": r.vex_status for r in vex_records}
    assert by_key["SPDXRef-a::CVE-1"] == "not_affected"
    assert by_key["SPDXRef-b::CVE-2"] == "affected"


def test_run_vex_from_config_loads_decision_output_when_records_missing(tmp_path: Path) -> None:
    config = _base_config(tmp_path)

    decision_records = [
        _record(
            component_id="SPDXRef-a",
            cve="CVE-1",
            decision="defer",
            exposure="low",
            controls="strong",
            exploitation_state="low",
        ),
        _record(
            component_id="SPDXRef-b",
            cve="CVE-2",
            decision="out_of_cycle",
            exposure="low",
            controls="strong",
            exploitation_state="low",
        ),
    ]

    decision_output_path = default_decision_output_path(config, "generated_test")
    decision_output_path.parent.mkdir(parents=True, exist_ok=True)
    decision_payload = {
        "metadata": {"dataset": "generated_test", "note": "upstream-decision"},
        "records": [asdict(r) for r in decision_records],
    }
    decision_output_path.write_text(json.dumps(decision_payload, indent=2), encoding="utf-8")

    vex_records, metadata = run_vex_from_config(
        config=config,
        dataset="generated_test",
        records=None,
    )

    assert len(vex_records) == 2
    assert metadata["upstream_decision_metadata"]["note"] == "upstream-decision"
    assert metadata["summary"]["total_component_cve_records"] == 2
    by_key = {f"{r.component_id}::{r.cve}": r.vex_status for r in vex_records}
    # defer + low + strong + low -> not_affected
    assert by_key["SPDXRef-a::CVE-1"] == "not_affected"
    # urgent guard
    assert by_key["SPDXRef-b::CVE-2"] == "affected"


def test_write_vex_output(tmp_path: Path) -> None:
    config = _base_config(tmp_path)
    out_path = default_vex_output_path(config, "generated_test")

    records = [
        _record(
            component_id="SPDXRef-a",
            cve="CVE-1",
            decision="defer",
            exposure="low",
            controls="strong",
            exploitation_state="low",
        ),
    ]
    vex_records, metadata = run_vex_from_config(config=config, dataset="generated_test", records=records)

    write_vex_output(vex_records, metadata, out_path)

    payload = json.loads(out_path.read_text(encoding="utf-8"))
    assert "metadata" in payload
    assert "records" in payload
    assert len(payload["records"]) == 1
    assert payload["records"][0]["vex_status"] == "not_affected"
    assert payload["metadata"]["summary"]["vex_status_counts"] == {"not_affected": 1}


def test_write_latest_and_versioned_vex_outputs(tmp_path: Path) -> None:
    config = _base_config(tmp_path)
    records = [
        _record(
            component_id="SPDXRef-a",
            cve="CVE-1",
            decision="defer",
            exposure="low",
            controls="strong",
            exploitation_state="low",
        ),
    ]
    vex_records, metadata = run_vex_from_config(config=config, dataset="generated_test", records=records)

    latest_path, versioned_path = write_latest_and_versioned_vex_outputs(
        records=vex_records,
        metadata=metadata,
        output_dir=Path(config["paths"]["outputs"]["vex"]),
        dataset="generated_test",
    )

    assert latest_path.exists()
    assert versioned_path.exists()
    assert latest_path.name == "generated_test_vex_records.json"
    assert versioned_path.parent.name == "historical"
    assert versioned_path.name.startswith("generated_test_vex_records_")
    latest_payload = json.loads(latest_path.read_text(encoding="utf-8"))
    versioned_payload = json.loads(versioned_path.read_text(encoding="utf-8"))
    # Historical snapshot should be an immutable copy of the same run payload.
    assert latest_payload == versioned_payload
