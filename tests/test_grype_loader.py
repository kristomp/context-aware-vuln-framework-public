"""
Tests and inspection helpers for the P4.3 Grype loader.

Function:
    Verifies that raw Grype JSON is translated into component-CVE records and
    provides an inspectable summary for real cached evaluation_main/edge-case Grype files.

Connects to:
    - src/enrichment/grype_loader.py:
        Tests and inspects Grype extraction behavior.
    - data/mappings/*.json:
        Optional cached Grype files generated manually from evaluation_main and
        edge-case SBOM files.
    - src/enrichment/enricher.py:
        The enricher depends on the loader output as its input.

Design reason:
    Grype's JSON structure does not directly match the thesis component-CVE
    unit. These tests make the translation visible and checkable instead of
    only relying on a green test result.

Before running the real-cache inspection tests, create caches from the project
root, for example:

    grype sbom:data/sboms/generated_spdx_evaluation_main.json -o json --file data/mappings/grype_generated_spdx_evaluation_main.json
"""

import json
from dataclasses import asdict
from pathlib import Path

import pytest

from src.enrichment.grype_loader import (
    extract_grype_component_cves,
    load_grype_component_cves,
    summarize_grype_component_cves,
)


PROJECT_ROOT = Path(__file__).resolve().parents[1]

GRYPE_CACHE_FILES = {
    "evaluation_main": PROJECT_ROOT / "data/mappings/grype_generated_spdx_evaluation_main.json",
    "edge_cases": PROJECT_ROOT / "data/mappings/grype_generated_spdx_edge_cases.json",
}


def test_extracts_component_cve_from_raw_grype_match() -> None:
    grype_data = {
        "matches": [
            {
                "artifact": {
                    "name": "example-package",
                    "version": "1.2.3",
                    "purl": "pkg:pypi/example-package@1.2.3",
                },
                "vulnerability": {
                    "id": "GHSA-xxxx-yyyy-zzzz",
                    "cvss": [
                        {
                            "type": "Secondary",
                            "version": "3.1",
                            "metrics": {"baseScore": 5.5},
                        }
                    ],
                    "epss": [
                        {
                            "cve": "CVE-2024-12345",
                            "epss": 0.25,
                            "percentile": 0.75,
                            "date": "2026-05-04",
                        }
                    ],
                },
                "relatedVulnerabilities": [
                    {
                        "id": "CVE-2024-12345",
                        "cvss": [
                            {
                                "source": "nvd@nist.gov",
                                "type": "Primary",
                                "version": "3.1",
                                "metrics": {"baseScore": 8.1},
                            }
                        ],
                    }
                ],
            }
        ]
    }

    records = extract_grype_component_cves(grype_data)

    assert len(records) == 1

    record = records[0]
    assert record.package_name == "example-package"
    assert record.package_version == "1.2.3"
    assert record.purl == "pkg:pypi/example-package@1.2.3"
    assert record.cve == "CVE-2024-12345"
    assert record.cvss_score == 8.1
    assert record.cvss_source == "nvd@nist.gov"
    assert record.cvss_type == "Primary"
    assert record.cvss_version == "3.1"
    assert record.epss_score == 0.25
    assert record.epss_percentile == 0.75
    assert record.epss_date == "2026-05-04"
    assert record.source_vulnerability_id == "GHSA-xxxx-yyyy-zzzz"


def test_skips_grype_match_without_cve() -> None:
    grype_data = {
        "matches": [
            {
                "artifact": {
                    "name": "example-package",
                    "version": "1.2.3",
                    "purl": "pkg:pypi/example-package@1.2.3",
                },
                "vulnerability": {
                    "id": "GHSA-no-cve-only",
                    "cvss": [],
                    "epss": [],
                },
                "relatedVulnerabilities": [],
            }
        ]
    }

    records = extract_grype_component_cves(grype_data)

    assert records == []


@pytest.mark.parametrize("dataset_name,cache_path", GRYPE_CACHE_FILES.items())
def test_cached_grype_file_can_be_inspected(
    dataset_name: str,
    cache_path: Path,
) -> None:
    if not cache_path.exists():
        pytest.skip(f"Missing Grype cache for {dataset_name}: {cache_path}")

    records = load_grype_component_cves(cache_path)
    summary = summarize_grype_component_cves(records)

    print(f"\nInspectable Grype loader summary for {dataset_name}:")
    print(json.dumps(summary, indent=2))

    assert isinstance(records, list)
    assert summary["total_component_cve_records"] == len(records)

    if records:
        first_record = asdict(records[0])
        print("\nFirst extracted component-CVE record:")
        print(json.dumps(first_record, indent=2))

        assert first_record["package_name"]
        assert first_record["cve"].startswith("CVE-")
