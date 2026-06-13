#Test scrip for fetching current EPSS data

import json
from pathlib import Path
from typing import Any, Dict, List
import requests

EPSS_API = "https://api.first.org/data/v1/epss"
OUTPUT_DIR = Path("data/enrichment/epss")
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

def fetch_epss(cves: List[str]) -> Dict[str, Any]:
    params = {"cve": ",".join(cves)}
    response = requests.get(EPSS_API, params=params, timeout=30)
    response.raise_for_status()
    return response.json()

def save_json(data: Dict[str, Any], path: Path) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def summarize_epss(data: Dict[str, Any]) -> Dict[str, Any]:
    records = data.get("data", [])
    return {
        "total": data.get("total"),
        "records": [
            {
                "cve": r.get("cve"),
                "epss": r.get("epss"),
                "percentile": r.get("percentile"),
                "date": r.get("date"),
            }
            for r in records
        ],
    }


def main() -> None:
    test_cves = ["CVE-2021-44228", "CVE-2021-45046",]
    raw = fetch_epss(test_cves)
    summary = summarize_epss(raw)

    save_json(raw, OUTPUT_DIR / "epss_raw_sample.json")
    save_json(summary, OUTPUT_DIR / "epss_summary_sample.json")

    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()