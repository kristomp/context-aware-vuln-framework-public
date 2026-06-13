"""
P4.3 KEV enrichment support.

Function:
    Loads or fetches the CISA Known Exploited Vulnerabilities catalog and
    builds a lookup set for checking whether a CVE is listed in KEV.

Connects to:
    - config/settings.yaml:
        Uses paths.kev.cache as the local cached KEV catalog path.
    - src/enrichment/enricher.py:
        The enricher will use the KEV lookup to populate
        ComponentCVERecord.kev.
    - src/models.py:
        The lookup result maps to the boolean kev field on ComponentCVERecord.
    - tests/test_kev_lookup.py:
        Tests CVE normalization, validation, and KEV membership behavior.

Design reason:
    The thesis treats KEV as a strong binary signal for confirmed known
    exploitation. A CVE present in KEV should be marked True. A CVE absent from
    KEV should be marked False, but this must not be interpreted as proof that
    exploitation has never happened.
"""

import json
import logging
import re
from pathlib import Path
from typing import Any

import requests


logger = logging.getLogger(__name__)

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,7}$")


def normalize_cve_id(cve_id: Any) -> str | None:

    if cve_id is None:
        return None

    normalized = str(cve_id).strip().upper()

    if not normalized:
        return None

    return normalized


def is_valid_cve_id(cve_id: Any) -> bool:

    normalized = normalize_cve_id(cve_id)

    if normalized is None:
        return False

    return bool(CVE_PATTERN.match(normalized))


def fetch_kev_catalog(url: str = KEV_URL) -> dict[str, Any]:

    response = requests.get(url, timeout=30)
    response.raise_for_status()
    return response.json()


def load_kev_catalog(cache_path: str | Path) -> dict[str, Any]:

    path = Path(cache_path)

    if not path.exists():
        raise FileNotFoundError(f"KEV cache file not found: {path}")

    with path.open("r", encoding="utf-8") as file:
        data = json.load(file)

    if not isinstance(data, dict):
        raise ValueError(f"KEV cache file must contain a JSON object: {path}")

    return data


def save_kev_catalog(catalog: dict[str, Any], cache_path: str | Path) -> None:

    path = Path(cache_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("w", encoding="utf-8") as file:
        json.dump(catalog, file, indent=2)


def load_or_fetch_kev_catalog(
    cache_path: str | Path,
    refresh: bool = False,
) -> dict[str, Any]:

    path = Path(cache_path)

    if path.exists() and not refresh:
        logger.info("Loading KEV catalog from cache: %s", path)
        return load_kev_catalog(path)

    logger.info("Fetching KEV catalog from CISA")
    catalog = fetch_kev_catalog()
    save_kev_catalog(catalog, path)
    return catalog


def build_kev_lookup(catalog: dict[str, Any]) -> set[str]:

    lookup: set[str] = set()

    for vulnerability in catalog.get("vulnerabilities", []):
        cve_id = normalize_cve_id(vulnerability.get("cveID"))

        if cve_id is None:
            continue

        if not is_valid_cve_id(cve_id):
            logger.warning("Skipping invalid KEV CVE identifier: %s", cve_id)
            continue

        lookup.add(cve_id)

    return lookup


def is_cve_in_kev(cve_id: Any, kev_lookup: set[str]) -> bool:

    normalized = normalize_cve_id(cve_id)

    if normalized is None:
        return False

    if not is_valid_cve_id(normalized):
        return False

    return normalized in kev_lookup


def get_kev_metadata(catalog: dict[str, Any]) -> dict[str, Any]:

    vulnerabilities = catalog.get("vulnerabilities", [])

    return {
        "title": catalog.get("title"),
        "catalog_version": catalog.get("catalogVersion"),
        "date_released": catalog.get("dateReleased"),
        "count": catalog.get("count"),
        "actual_vulnerability_entries": len(vulnerabilities),
    }
