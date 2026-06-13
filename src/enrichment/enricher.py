"""
P4.3 enrichment orchestration.

Function:
    Converts Grype component-CVE extraction results into the pipeline's
    canonical ComponentCVERecord objects, adding normalized CVSS/EPSS values
    and KEV membership.

Connects to:
    - src/ingestion/spdx_parser.py:
        Uses the Component objects produced by P4.2 SBOM ingestion.
    - src/enrichment/grype_loader.py:
        Uses GrypeComponentCVE records extracted from cached raw Grype JSON.
    - src/enrichment/normalizers.py:
        Converts raw CVSS and EPSS values into decision-ready categories.
    - src/enrichment/kev.py:
        Checks whether each CVE is present in the KEV catalog.
    - src/models.py:
        Produces ComponentCVERecord objects, the pipeline unit used by later
        context, decision, VEX, and evaluation stages.
    - config/settings.yaml:
        EPSS thresholds are passed in from thresholds.epss.

Design reason:
    The thesis defines component-CVE pairs as the unit of analysis. This file
    creates that canonical representation while keeping vulnerability signals
    separate, explicit, and traceable.
"""

import logging
from typing import Any

from src.enrichment.grype_loader import GrypeComponentCVE
from src.enrichment.kev import is_cve_in_kev
from src.enrichment.normalizers import normalize_cvss_score, normalize_epss_score
from src.models import Component, ComponentCVERecord


logger = logging.getLogger(__name__)


def enrich_component_cves(
    components: list[Component],
    grype_records: list[GrypeComponentCVE],
    kev_lookup: set[str],
    epss_low_upper: float,
    epss_high_lower: float,
) -> list[ComponentCVERecord]:
 

    component_index = build_component_index(components)
    enriched_records: list[ComponentCVERecord] = []

    for grype_record in grype_records:
        component = find_matching_component(grype_record, component_index)

        if component is None:
            logger.warning(
                "No SBOM component match found for Grype record: %s %s %s",
                grype_record.package_name,
                grype_record.package_version,
                grype_record.purl,
            )

        component_id = _component_id_from_match(grype_record, component)
        component_name = component.name if component else grype_record.package_name
        component_version = component.version if component else grype_record.package_version
        purl = component.purl if component and component.purl else grype_record.purl

        kev = is_cve_in_kev(grype_record.cve, kev_lookup)
        cvss_severity = normalize_cvss_score(grype_record.cvss_score)
        epss_level = normalize_epss_score(
            grype_record.epss_score,
            low_upper=epss_low_upper,
            high_lower=epss_high_lower,
        )

        rationale = [
            f"CVSS normalized from {grype_record.cvss_score} to {cvss_severity}",
            f"EPSS normalized from {grype_record.epss_score} to {epss_level}",
            f"KEV membership set to {kev}",
        ]

        if component is None:
            rationale.append("No matching SBOM component found; used Grype package identity")

        enriched_records.append(
            ComponentCVERecord(
                component_id=component_id,
                component_name=component_name,
                component_version=component_version,
                purl=purl,
                cve=grype_record.cve,
                cvss_score=grype_record.cvss_score,
                cvss_severity=cvss_severity,
                epss_score=grype_record.epss_score,
                epss_level=epss_level,
                kev=kev,
                rationale=rationale,
            )
        )

    return enriched_records


def build_component_index(
    components: list[Component],
) -> dict[str, dict[tuple[Any, ...], Component]]:

    by_purl: dict[tuple[Any, ...], Component] = {}
    by_name_version: dict[tuple[Any, ...], Component] = {}

    for component in components:
        if component.purl:
            by_purl[(_normalize(component.purl),)] = component

        by_name_version[
            (_normalize(component.name), _normalize(component.version))
        ] = component

    return {
        "by_purl": by_purl,
        "by_name_version": by_name_version,
    }


def find_matching_component(
    grype_record: GrypeComponentCVE,
    component_index: dict[str, dict[tuple[Any, ...], Component]],
) -> Component | None:

    if grype_record.purl:
        match = component_index["by_purl"].get((_normalize(grype_record.purl),))
        if match is not None:
            return match

    return component_index["by_name_version"].get(
        (_normalize(grype_record.package_name), _normalize(grype_record.package_version))
    )


def summarize_enriched_records(
    records: list[ComponentCVERecord],
    sample_size: int = 5,
) -> dict[str, Any]:

    unique_cves = {record.cve for record in records}
    unique_components = {record.component_id for record in records}

    return {
        "total_component_cve_records": len(records),
        "unique_cves": len(unique_cves),
        "unique_components": len(unique_components),
        "missing_cvss": sum(1 for record in records if record.cvss_score is None),
        "missing_epss": sum(1 for record in records if record.epss_score is None),
        "kev_true": sum(1 for record in records if record.kev),
        "cvss_severity_counts": _count_values(record.cvss_severity for record in records),
        "epss_level_counts": _count_values(record.epss_level for record in records),
        "sample_records": [
            {
                "component_id": record.component_id,
                "component_name": record.component_name,
                "component_version": record.component_version,
                "purl": record.purl,
                "cve": record.cve,
                "cvss_score": record.cvss_score,
                "cvss_severity": record.cvss_severity,
                "epss_score": record.epss_score,
                "epss_level": record.epss_level,
                "kev": record.kev,
                "rationale": record.rationale,
            }
            for record in records[:sample_size]
        ],
    }


def _component_id_from_match(
    grype_record: GrypeComponentCVE,
    component: Component | None,
) -> str:
    if component is not None:
        return component.component_id

    if grype_record.purl:
        return grype_record.purl

    if grype_record.package_version:
        return f"{grype_record.package_name}@{grype_record.package_version}"

    return grype_record.package_name


def _normalize(value: Any) -> str | None:
    if value is None:
        return None

    text = str(value).strip().lower()

    if not text:
        return None

    return text


def _count_values(values: Any) -> dict[str, int]:
    counts: dict[str, int] = {}

    for value in values:
        key = str(value)
        counts[key] = counts.get(key, 0) + 1

    return counts
