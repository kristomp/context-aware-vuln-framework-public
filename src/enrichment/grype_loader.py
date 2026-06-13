"""
P4.3 Grype result loader.

Function:
    Loads cached raw Grype JSON output and extracts one intermediate record per
    component-CVE pair.

Connects to:
    - config/settings.yaml:
        Uses paths.grype.* as cached Grype result inputs for evaluation_main,
        generated_test, and edge_cases.
    - src/enrichment/enricher.py:
        The enricher converts these intermediate records into
        ComponentCVERecord objects and adds normalization plus KEV.
    - src/models.py:
        The extracted fields map to component identity and vulnerability fields
        on ComponentCVERecord.

Design reason:
    The thesis defines the component-CVE pair as the unit of analysis. Grype is
    used only for SBOM-to-vulnerability mapping and for extracting CVSS/EPSS
    values. Grype's derived risk score is intentionally ignored so the PoC keeps
    transparent, thesis-defined normalization and decision logic.

Required cached Grype files are created manually, for example:
    grype sbom:data/sboms/generated_spdx_evaluation_main.json -o json --file data/mappings/grype_generated_spdx_evaluation_main.json
"""

from dataclasses import asdict, dataclass
import json
import logging
from pathlib import Path
from typing import Any

from src.enrichment.kev import is_valid_cve_id, normalize_cve_id


logger = logging.getLogger(__name__)


@dataclass
class GrypeComponentCVE:
    package_name: str
    package_version: str | None
    purl: str | None
    cve: str
    cvss_score: float | None = None
    cvss_source: str | None = None
    cvss_type: str | None = None
    cvss_version: str | None = None
    epss_score: float | None = None
    epss_percentile: float | None = None
    epss_date: str | None = None
    source_vulnerability_id: str | None = None


def load_grype_json(path: str | Path) -> dict[str, Any]:

    result_path = Path(path)

    if not result_path.exists():
        raise FileNotFoundError(f"Grype result file not found: {result_path}")

    with result_path.open("r", encoding="utf-8") as file:
        data = json.load(file)

    if not isinstance(data, dict):
        raise ValueError(f"Grype result must be a JSON object: {result_path}")

    if "matches" not in data:
        raise ValueError(f"Grype result has no matches field: {result_path}")

    return data


def load_grype_component_cves(path: str | Path) -> list[GrypeComponentCVE]:

    data = load_grype_json(path)
    return extract_grype_component_cves(data)


def extract_grype_component_cves(data: dict[str, Any]) -> list[GrypeComponentCVE]:

    records: list[GrypeComponentCVE] = []

    for match in data.get("matches", []):
        if not isinstance(match, dict):
            logger.warning("Skipping non-object Grype match: %s", match)
            continue

        records.extend(_extract_match_component_cves(match))

    return records


def summarize_grype_component_cves(
    records: list[GrypeComponentCVE],
    sample_size: int = 5,
) -> dict[str, Any]:

    unique_cves = {record.cve for record in records}
    unique_components = {
        _component_key(record.package_name, record.package_version, record.purl)
        for record in records
    }

    return {
        "total_component_cve_records": len(records),
        "unique_cves": len(unique_cves),
        "unique_components": len(unique_components),
        "missing_cvss": sum(1 for record in records if record.cvss_score is None),
        "missing_epss": sum(1 for record in records if record.epss_score is None),
        "sample_records": [asdict(record) for record in records[:sample_size]],
    }


def _extract_match_component_cves(match: dict[str, Any]) -> list[GrypeComponentCVE]:
    artifact = match.get("artifact", {})
    vulnerability = match.get("vulnerability", {})
    related = match.get("relatedVulnerabilities", [])

    if not isinstance(artifact, dict) or not isinstance(vulnerability, dict):
        logger.warning("Skipping malformed Grype match without artifact/vulnerability")
        return []

    package_name = _clean_string(artifact.get("name"))
    package_version = _clean_string(artifact.get("version"))
    purl = _clean_string(artifact.get("purl"))
    source_vulnerability_id = _clean_string(vulnerability.get("id"))

    if package_name is None:
        logger.warning("Skipping Grype match without package name")
        return []

    cves = _extract_cves(vulnerability, related)

    if not cves:
        logger.info(
            "Skipping Grype match without usable CVE identifier: %s",
            source_vulnerability_id,
        )
        return []

    records: list[GrypeComponentCVE] = []

    for cve in cves:
        cvss_entry = _select_cvss_for_cve(cve, vulnerability, related)
        epss_entry = _select_epss_for_cve(cve, vulnerability)

        records.append(
            GrypeComponentCVE(
                package_name=package_name,
                package_version=package_version,
                purl=purl,
                cve=cve,
                cvss_score=_extract_cvss_score(cvss_entry),
                cvss_source=_clean_string(cvss_entry.get("source")) if cvss_entry else None,
                cvss_type=_clean_string(cvss_entry.get("type")) if cvss_entry else None,
                cvss_version=_clean_string(cvss_entry.get("version")) if cvss_entry else None,
                epss_score=_extract_epss_score(epss_entry),
                epss_percentile=_to_float(epss_entry.get("percentile")) if epss_entry else None,
                epss_date=_clean_string(epss_entry.get("date")) if epss_entry else None,
                source_vulnerability_id=source_vulnerability_id,
            )
        )

    return records


def _extract_cves(
    vulnerability: dict[str, Any],
    related_vulnerabilities: Any,
) -> list[str]:
    candidates: list[Any] = [vulnerability.get("id")]

    if isinstance(related_vulnerabilities, list):
        for related in related_vulnerabilities:
            if isinstance(related, dict):
                candidates.append(related.get("id"))

    epss_entries = vulnerability.get("epss", [])
    if isinstance(epss_entries, list):
        for epss_entry in epss_entries:
            if isinstance(epss_entry, dict):
                candidates.append(epss_entry.get("cve"))

    return _deduplicate_valid_cves(candidates)


def _deduplicate_valid_cves(candidates: list[Any]) -> list[str]:
    cves: list[str] = []
    seen: set[str] = set()

    for candidate in candidates:
        normalized = normalize_cve_id(candidate)

        if normalized is None:
            continue

        if not is_valid_cve_id(normalized):
            continue

        if normalized in seen:
            continue

        seen.add(normalized)
        cves.append(normalized)

    return cves


def _select_cvss_for_cve(
    cve: str,
    vulnerability: dict[str, Any],
    related_vulnerabilities: Any,
) -> dict[str, Any] | None:
    if isinstance(related_vulnerabilities, list):
        for related in related_vulnerabilities:
            if not isinstance(related, dict):
                continue

            if normalize_cve_id(related.get("id")) != cve:
                continue

            preferred = _choose_preferred_cvss_entry(related.get("cvss", []))
            if preferred is not None:
                return preferred

    return _choose_preferred_cvss_entry(vulnerability.get("cvss", []))


def _choose_preferred_cvss_entry(
    entries: Any,
) -> dict[str, Any] | None:
    if not isinstance(entries, list):
        return None

    valid_entries = [
        entry for entry in entries
        if isinstance(entry, dict) and _extract_cvss_score(entry) is not None
    ]

    if not valid_entries:
        return None

    for entry in valid_entries:
        if entry.get("source") == "nvd@nist.gov" and entry.get("type") == "Primary":
            return entry

    for entry in valid_entries:
        if entry.get("type") == "Primary":
            return entry

    for entry in valid_entries:
        if entry.get("source") == "nvd@nist.gov":
            return entry

    return valid_entries[0]


def _select_epss_for_cve(
    cve: str,
    vulnerability: dict[str, Any],
) -> dict[str, Any] | None:
    epss_entries = vulnerability.get("epss", [])

    if not isinstance(epss_entries, list):
        return None

    for entry in epss_entries:
        if not isinstance(entry, dict):
            continue

        if normalize_cve_id(entry.get("cve")) == cve:
            return entry

    return None


def _extract_cvss_score(entry: dict[str, Any] | None) -> float | None:
    if not entry:
        return None

    metrics = entry.get("metrics", {})
    if isinstance(metrics, dict):
        return _to_float(metrics.get("baseScore"))

    return None


def _extract_epss_score(entry: dict[str, Any] | None) -> float | None:
    if not entry:
        return None

    return _to_float(entry.get("epss"))


def _component_key(
    package_name: str,
    package_version: str | None,
    purl: str | None,
) -> tuple[str, str | None, str | None]:
    return (package_name, package_version, purl)


def _clean_string(value: Any) -> str | None:
    if value is None:
        return None

    text = str(value).strip()

    if not text:
        return None

    return text


def _to_float(value: Any) -> float | None:
    if value is None:
        return None

    if isinstance(value, bool):
        return None

    if isinstance(value, int | float):
        return float(value)

    if isinstance(value, str):
        text = value.strip()

        if not text:
            return None

        try:
            return float(text)
        except ValueError:
            return None

    return None
