import json
from pathlib import Path
from typing import Any, Dict, List, Optional
import requests

EPSS_API = "https://api.first.org/data/v1/epss"
OUTPUT_DIR = Path("data")
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)


def fetch_epss(cves: List[str], date: Optional[str] = None) -> Dict[str, Any]:
    params = {"cve": ",".join(cves)}
    # Add date for historical data
    if date:
        params["date"] = date
    response = requests.get(EPSS_API, params=params, timeout=30)
    response.raise_for_status()
    return response.json()


def save_json(data: Dict[str, Any], path: Path) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def summarize_epss(data: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "status": data.get("status"),
        "version": data.get("version"),
        "total": data.get("total"),
        "records": [
            {
                "cve": r.get("cve"),
                "epss": r.get("epss"),
                "percentile": r.get("percentile"),
                "date": r.get("date"),
            }
            for r in data.get("data", [])
        ],
    }


def main() -> None:
    test_cves = ["CVE-2021-44228", "CVE-2021-45046"]
    historical_date = "2022-03-05"

    raw = fetch_epss(test_cves, date=historical_date)
    summary = summarize_epss(raw)

    save_json(raw, OUTPUT_DIR / "epss_historical_raw.json")
    save_json(summary, OUTPUT_DIR / "epss_historical_summary.json")

    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()