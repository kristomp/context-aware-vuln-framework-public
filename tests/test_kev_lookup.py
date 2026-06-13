"""
Tests for P4.3 KEV lookup behavior.

Function:
    Verifies CVE normalization, CVE format validation, KEV lookup behavior, and
    metadata extraction without calling the live CISA API.

Connects to:
    - src/enrichment/kev.py:
        Tests the KEV helper functions directly.
    - src/enrichment/enricher.py:
        The enricher will depend on these helpers to populate
        ComponentCVERecord.kev.
    - src/models.py:
        KEV lookup results map to the boolean kev field on ComponentCVERecord.

Design reason:
    KEV is a strong binary exploitation signal in the thesis design. These
    tests ensure that true/false KEV decisions are based on normalized CVE
    identifiers and cached catalog data.
"""

from src.enrichment.kev import (
    build_kev_lookup,
    get_kev_metadata,
    is_cve_in_kev,
    is_valid_cve_id,
    normalize_cve_id,
)


SAMPLE_KEV_CATALOG = {
    "title": "Known Exploited Vulnerabilities Catalog",
    "catalogVersion": "test-version",
    "dateReleased": "2026-05-04T00:00:00Z",
    "count": 2,
    "vulnerabilities": [
        {"cveID": "CVE-2021-44228"},
        {"cveID": "CVE-2017-0144"},
        {"cveID": "NOT-A-CVE"},
    ],
}


def test_normalize_cve_id() -> None:
    assert normalize_cve_id(" cve-2021-44228 ") == "CVE-2021-44228"
    assert normalize_cve_id("") is None
    assert normalize_cve_id(None) is None


def test_is_valid_cve_id() -> None:
    assert is_valid_cve_id("CVE-2021-44228")
    assert is_valid_cve_id(" cve-2021-44228 ")
    assert not is_valid_cve_id("CVE202144228")
    assert not is_valid_cve_id("NOT-A-CVE")
    assert not is_valid_cve_id(None)


def test_build_kev_lookup_skips_invalid_entries() -> None:
    lookup = build_kev_lookup(SAMPLE_KEV_CATALOG)

    assert lookup == {"CVE-2021-44228", "CVE-2017-0144"}


def test_is_cve_in_kev() -> None:
    lookup = build_kev_lookup(SAMPLE_KEV_CATALOG)

    assert is_cve_in_kev("CVE-2021-44228", lookup)
    assert is_cve_in_kev(" cve-2017-0144 ", lookup)
    assert not is_cve_in_kev("CVE-2021-21299", lookup)
    assert not is_cve_in_kev("NOT-A-CVE", lookup)
    assert not is_cve_in_kev(None, lookup)


def test_get_kev_metadata() -> None:
    metadata = get_kev_metadata(SAMPLE_KEV_CATALOG)

    assert metadata == {
        "title": "Known Exploited Vulnerabilities Catalog",
        "catalog_version": "test-version",
        "date_released": "2026-05-04T00:00:00Z",
        "count": 2,
        "actual_vulnerability_entries": 3,
    }
