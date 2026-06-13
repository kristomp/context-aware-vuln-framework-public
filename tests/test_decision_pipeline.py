"""
Tests for P4.5 decision pipeline orchestration.

Covers:
- run_decision_from_config with direct records
- loading upstream context output when records are not provided
- decision output writing
"""

from dataclasses import asdict
import json
from pathlib import Path

from src.context.pipeline import default_context_output_path
from src.decision.pipeline import (
    default_decision_output_path,
    run_decision_from_config,
    write_decision_output,
)
from src.models import ComponentCVERecord


def _record(
    *,
    component_id: str,
    cve: str,
    cvss_severity: str,
    epss_level: str,
    kev: bool,
    criticality: str,
    exposure: str,
    controls: str,
) -> ComponentCVERecord:
    return ComponentCVERecord(
        component_id=component_id,
        component_name=component_id,
        component_version="1.0.0",
        purl=f"pkg:pypi/{component_id.lower()}@1.0.0",
        cve=cve,
        cvss_severity=cvss_severity,
        epss_level=epss_level,
        kev=kev,
        criticality=criticality,
        exposure=exposure,
        controls=controls,
    )


def _base_config(tmp_path: Path) -> dict:
    return {
        "pipeline": {"dataset": "generated_test"},
        "paths": {
            "outputs": {
                "context": str(tmp_path / "outputs" / "context"),
                "decisions": str(tmp_path / "outputs" / "decisions"),
            }
        },
    }


def test_run_decision_from_config_with_direct_records() -> None:
    records = [
        _record(
            component_id="SPDXRef-Package-a",
            cve="CVE-1",
            cvss_severity="critical",
            epss_level="high",
            kev=True,
            criticality="high",
            exposure="high",
            controls="partial",
        ),
        _record(
            component_id="SPDXRef-Package-b",
            cve="CVE-2",
            cvss_severity="medium",
            epss_level="low",
            kev=False,
            criticality="low",
            exposure="low",
            controls="strong",
        ),
    ]

    config = {
        "pipeline": {"dataset": "generated_test"},
        "paths": {"outputs": {"decisions": "outputs/decisions", "context": "outputs/context"}},
    }

    decided, metadata = run_decision_from_config(
        config=config,
        dataset="generated_test",
        records=records,
    )

    assert len(decided) == 2
    assert all(r.decision in {"immediate", "out_of_cycle", "scheduled", "defer"} for r in decided)
    assert all(r.exploitation_state in {"confirmed", "high", "medium", "low", "unknown"} for r in decided)
    assert metadata["summary"]["total_component_cve_records"] == 2
    assert metadata["rule_usage"]["records_without_rule_id"] == 0


def test_run_decision_from_config_loads_records_from_context_output(tmp_path: Path) -> None:
    config = _base_config(tmp_path)

    context_records = [
        _record(
            component_id="SPDXRef-Package-a",
            cve="CVE-1",
            cvss_severity="high",
            epss_level="high",
            kev=False,
            criticality="high",
            exposure="high",
            controls="partial",
        ),
        _record(
            component_id="SPDXRef-Package-b",
            cve="CVE-2",
            cvss_severity="medium",
            epss_level="low",
            kev=False,
            criticality="low",
            exposure="low",
            controls="strong",
        ),
    ]

    context_output_path = default_context_output_path(config, "generated_test")
    context_output_path.parent.mkdir(parents=True, exist_ok=True)
    context_payload = {
        "metadata": {"dataset": "generated_test", "note": "upstream-context"},
        "records": [asdict(r) for r in context_records],
    }
    context_output_path.write_text(json.dumps(context_payload, indent=2), encoding="utf-8")

    decided, metadata = run_decision_from_config(
        config=config,
        dataset="generated_test",
        records=None,
    )

    assert len(decided) == 2
    assert metadata["upstream_context_metadata"]["note"] == "upstream-context"
    assert metadata["summary"]["total_component_cve_records"] == 2


def test_write_decision_output(tmp_path: Path) -> None:
    config = _base_config(tmp_path)
    out_path = default_decision_output_path(config, "generated_test")

    records = [
        _record(
            component_id="SPDXRef-Package-a",
            cve="CVE-1",
            cvss_severity="high",
            epss_level="high",
            kev=False,
            criticality="high",
            exposure="high",
            controls="partial",
        )
    ]
    decided, metadata = run_decision_from_config(
        config=config,
        dataset="generated_test",
        records=records,
    )

    write_decision_output(decided, metadata, out_path)

    payload = json.loads(out_path.read_text(encoding="utf-8"))
    assert "metadata" in payload
    assert "records" in payload
    assert len(payload["records"]) == 1
    assert payload["records"][0]["decision"] in {"immediate", "out_of_cycle", "scheduled", "defer"}
