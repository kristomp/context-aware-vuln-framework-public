"""
Tests for P4.3 enrichment orchestration.

Function:
    Verifies that Grype component-CVE records are converted into canonical
    ComponentCVERecord objects with normalized CVSS/EPSS values and KEV status.

Connects to:
    - src/enrichment/enricher.py:
        Tests enrichment orchestration directly.
    - src/enrichment/grype_loader.py:
        Uses GrypeComponentCVE as the loader output shape.
    - src/models.py:
        Verifies that ComponentCVERecord is populated correctly.
    - config/settings.yaml:
        Mirrors the current EPSS thresholds used by the PoC.

Design reason:
    P4.3 must produce the component-CVE records used by context integration,
    decision logic, VEX output, and evaluation.
"""

from src.enrichment.enricher import (
    build_component_index,
    enrich_component_cves,
    find_matching_component,
    summarize_enriched_records,
)
from src.enrichment.grype_loader import GrypeComponentCVE
from src.models import Component


EPSS_LOW_UPPER = 0.1
EPSS_HIGH_LOWER = 0.5


def test_matches_component_by_purl_and_creates_enriched_record() -> None:
    components = [
        Component(
            component_id="SPDXRef-Package-example",
            name="example-package",
            version="1.2.3",
            purl="pkg:pypi/example-package@1.2.3",
        )
    ]

    grype_records = [
        GrypeComponentCVE(
            package_name="example-package",
            package_version="1.2.3",
            purl="pkg:pypi/example-package@1.2.3",
            cve="CVE-2024-12345",
            cvss_score=8.1,
            epss_score=0.25,
        )
    ]

    records = enrich_component_cves(
        components=components,
        grype_records=grype_records,
        kev_lookup={"CVE-2024-12345"},
        epss_low_upper=EPSS_LOW_UPPER,
        epss_high_lower=EPSS_HIGH_LOWER,
    )

    assert len(records) == 1

    record = records[0]
    assert record.component_id == "SPDXRef-Package-example"
    assert record.component_name == "example-package"
    assert record.component_version == "1.2.3"
    assert record.purl == "pkg:pypi/example-package@1.2.3"
    assert record.cve == "CVE-2024-12345"
    assert record.cvss_score == 8.1
    assert record.cvss_severity == "high"
    assert record.epss_score == 0.25
    assert record.epss_level == "medium"
    assert record.kev is True
    assert record.decision == "unknown"
    assert record.vex_status == "under_investigation"
    assert record.rationale


def test_falls_back_to_name_and_version_matching() -> None:
    components = [
        Component(
            component_id="SPDXRef-Package-without-purl",
            name="no-purl-package",
            version="2.0.0",
            purl=None,
        )
    ]

    grype_record = GrypeComponentCVE(
        package_name="no-purl-package",
        package_version="2.0.0",
        purl=None,
        cve="CVE-2024-22222",
        cvss_score=9.1,
        epss_score=0.75,
    )

    component_index = build_component_index(components)
    matched = find_matching_component(grype_record, component_index)

    assert matched == components[0]

    records = enrich_component_cves(
        components=components,
        grype_records=[grype_record],
        kev_lookup=set(),
        epss_low_upper=EPSS_LOW_UPPER,
        epss_high_lower=EPSS_HIGH_LOWER,
    )

    assert records[0].component_id == "SPDXRef-Package-without-purl"
    assert records[0].cvss_severity == "critical"
    assert records[0].epss_level == "high"
    assert records[0].kev is False


def test_keeps_unmatched_grype_record_for_inspection() -> None:
    grype_record = GrypeComponentCVE(
        package_name="unmatched-package",
        package_version="0.1.0",
        purl="pkg:pypi/unmatched-package@0.1.0",
        cve="CVE-2024-33333",
        cvss_score=None,
        epss_score=None,
    )

    records = enrich_component_cves(
        components=[],
        grype_records=[grype_record],
        kev_lookup=set(),
        epss_low_upper=EPSS_LOW_UPPER,
        epss_high_lower=EPSS_HIGH_LOWER,
    )

    assert len(records) == 1

    record = records[0]
    assert record.component_id == "pkg:pypi/unmatched-package@0.1.0"
    assert record.component_name == "unmatched-package"
    assert record.component_version == "0.1.0"
    assert record.purl == "pkg:pypi/unmatched-package@0.1.0"
    assert record.cvss_severity == "unknown"
    assert record.epss_level == "unknown"
    assert "No matching SBOM component found" in " ".join(record.rationale)


def test_summarize_enriched_records() -> None:
    components = [
        Component(
            component_id="SPDXRef-Package-example",
            name="example-package",
            version="1.2.3",
            purl="pkg:pypi/example-package@1.2.3",
        )
    ]

    grype_records = [
        GrypeComponentCVE(
            package_name="example-package",
            package_version="1.2.3",
            purl="pkg:pypi/example-package@1.2.3",
            cve="CVE-2024-12345",
            cvss_score=8.1,
            epss_score=0.25,
        ),
        GrypeComponentCVE(
            package_name="example-package",
            package_version="1.2.3",
            purl="pkg:pypi/example-package@1.2.3",
            cve="CVE-2024-22222",
            cvss_score=9.1,
            epss_score=0.75,
        ),
    ]

    records = enrich_component_cves(
        components=components,
        grype_records=grype_records,
        kev_lookup={"CVE-2024-12345"},
        epss_low_upper=EPSS_LOW_UPPER,
        epss_high_lower=EPSS_HIGH_LOWER,
    )

    summary = summarize_enriched_records(records)

    assert summary["total_component_cve_records"] == 2
    assert summary["unique_cves"] == 2
    assert summary["unique_components"] == 1
    assert summary["kev_true"] == 1
    assert summary["cvss_severity_counts"] == {"high": 1, "critical": 1}
    assert summary["epss_level_counts"] == {"medium": 1, "high": 1}
    assert len(summary["sample_records"]) == 2
