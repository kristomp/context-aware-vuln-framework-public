
#Script used in P2.3.1


# Script used in P2.3.1

import json
import os
import time
import requests
from pathlib import Path
from typing import Any, Dict, List, Optional

NVD_CVE_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PROJECT_ROOT = Path(__file__).resolve().parents[2]
OUTPUT_DIR = PROJECT_ROOT / "data" / "enrichment" / "nvd"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)


def fetch_nvd_cve( cve_id: Optional[str] = None, results_per_page: int = 1, api_key: Optional[str] = None,) -> Dict[str, Any]:
    params: Dict[str, Any] = {"resultsPerPage": results_per_page}
    if cve_id:
        params["cveId"] = cve_id

    headers = {
        "User-Agent": "master-thesis-poc-nvd-test/0.1"
    }
    if api_key:
        headers["apiKey"] = api_key

    response = requests.get(NVD_CVE_API, params=params, headers=headers, timeout=30)
    response.raise_for_status()
    return response.json()


def save_raw_response(data: Dict[str, Any], filename: str) -> Path:
    path = OUTPUT_DIR / filename
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    return path


def get_first_vulnerability(data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    vulns = data.get("vulnerabilities", [])
    if not vulns:
        return None
    return vulns[0].get("cve")


def choose_preferred_cvss_entry(entries: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not entries:
        return None

    for entry in entries:
        if entry.get("source") == "nvd@nist.gov" and entry.get("type") == "Primary":
            return entry

    for entry in entries:
        if entry.get("type") == "Primary":
            return entry

    return entries[0]


def extract_cvss_summary(cve: Dict[str, Any]) -> Dict[str, Any]:
    metrics = cve.get("metrics", {})

    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key, [])
        if entries:
            preferred = choose_preferred_cvss_entry(entries)
            if not preferred:
                continue

            cvss_data = preferred.get("cvssData", {})
            return {
                "metric_key": key,
                "source": preferred.get("source"),
                "type": preferred.get("type"),
                "version": cvss_data.get("version"),
                "base_score": cvss_data.get("baseScore"),
                "base_severity": preferred.get("baseSeverity") or cvss_data.get("baseSeverity"),
                "vector_string": cvss_data.get("vectorString"),
                "attack_vector": cvss_data.get("attackVector") or cvss_data.get("accessVector"),
                "attack_complexity": cvss_data.get("attackComplexity") or cvss_data.get("accessComplexity"),
            }

    return {
        "metric_key": None,
        "source": None,
        "type": None,
        "version": None,
        "base_score": None,
        "base_severity": None,
        "vector_string": None,
        "attack_vector": None,
        "attack_complexity": None,
    }


def extract_description(cve: Dict[str, Any]) -> Optional[str]:
    descriptions = cve.get("descriptions", [])
    for desc in descriptions:
        if desc.get("lang") == "en":
            return desc.get("value")
    return descriptions[0].get("value") if descriptions else None


def extract_weaknesses(cve: Dict[str, Any]) -> List[str]:
    results: List[str] = []
    for weakness_block in cve.get("weaknesses", []):
        for desc in weakness_block.get("description", []):
            val = desc.get("value")
            if val:
                results.append(val)
    return results


def extract_references(cve: Dict[str, Any]) -> List[Dict[str, Any]]:
    refs = []
    for ref in cve.get("references", []):
        refs.append(
            {
                "url": ref.get("url"),
                "source": ref.get("source"),
                "tags": ref.get("tags", []),
            }
        )
    return refs


def extract_configurations_summary(cve: Dict[str, Any]) -> Dict[str, Any]:
    configurations = cve.get("configurations", [])
    nodes_count = 0
    cpe_match_count = 0
    sample_matches = []

    for config in configurations:
        nodes = config.get("nodes", [])
        nodes_count += len(nodes)
        for node in nodes:
            matches = node.get("cpeMatch", [])
            cpe_match_count += len(matches)
            for match in matches[:3]:
                sample_matches.append(
                    {
                        "criteria": match.get("criteria"),
                        "vulnerable": match.get("vulnerable"),
                        "versionStartIncluding": match.get("versionStartIncluding"),
                        "versionStartExcluding": match.get("versionStartExcluding"),
                        "versionEndIncluding": match.get("versionEndIncluding"),
                        "versionEndExcluding": match.get("versionEndExcluding"),
                    }
                )

    return {
        "configurations_count": len(configurations),
        "nodes_count": nodes_count,
        "cpe_match_count": cpe_match_count,
        "sample_cpe_matches": sample_matches[:5],
    }


def summarize_cve(cve: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "cve_id": cve.get("id"),
        "source_identifier": cve.get("sourceIdentifier"),
        "published": cve.get("published"),
        "last_modified": cve.get("lastModified"),
        "vuln_status": cve.get("vulnStatus"),
        "description": extract_description(cve),
        "cvss_summary": extract_cvss_summary(cve),
        "weaknesses": extract_weaknesses(cve),
        "references_count": len(cve.get("references", [])),
        "references_sample": extract_references(cve)[:3],
        "configurations_summary": extract_configurations_summary(cve),
    }


def save_summary(summary: Dict[str, Any], filename: str) -> Path:
    path = OUTPUT_DIR / filename
    with open(path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    return path


def main() -> None:
    api_key = os.getenv("NVD_API_KEY")

    test_cves = [
        "CVE-2021-44228",
        "CVE-2021-45046",
        "CVE-2021-21299"
    ]

    for cve_id in test_cves:
        print(f"Fetching {cve_id}")
        data = fetch_nvd_cve(cve_id=cve_id, api_key=api_key)
        raw_path = save_raw_response(data, f"{cve_id}.json")
        print(f"Saved raw response to: {raw_path}")

        cve = get_first_vulnerability(data)
        if not cve:
            print("No vulnerability returned.")
            continue

        summary = summarize_cve(cve)
        summary_path = save_summary(summary, f"{cve_id}_summary.json")
        print(f"Saved summary to: {summary_path}")
        print(json.dumps(summary, indent=2))

        time.sleep(7)


if __name__ == "__main__":
    main()