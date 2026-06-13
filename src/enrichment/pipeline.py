"""
P4.3 enrichment pipeline orchestration.

Function:
    Runs the P4.3 enrichment flow for one configured dataset:
    SPDX SBOM components + Grype results + cached/fetched KEV catalog
    become enriched ComponentCVERecord objects.

Connects to:
    - config/settings.yaml:
        Reads dataset selection, SBOM paths, Grype paths, KEV cache path, and
        EPSS thresholds.
    - src/ingestion/spdx_parser.py:
        Parses the configured SPDX SBOM into Component objects.
    - src/enrichment/grype_loader.py:
        Loads raw Grype results into GrypeComponentCVE records.
    - src/enrichment/kev.py:
        Loads or refreshes the KEV catalog and builds a lookup set.
    - src/enrichment/enricher.py:
        Produces enriched ComponentCVERecord objects.
    - src/pipeline/__main__.py:
        This module can be called from the main pipeline after P4.3 is verified.

Design reason:
    P4.3 should be testable before being wired into the full CLI pipeline. This
    module keeps enrichment orchestration separate from the final application
    entry point while still using the same config structure.

Automation note:
    Grype is auto-executed when the configured Grype JSON cache is missing, and
    can be forced with refresh_grype=True. This keeps the pipeline runnable
    end-to-end while still supporting cached deterministic reruns.
"""

from dataclasses import asdict
from datetime import datetime, timezone
import json
import logging
from pathlib import Path
import subprocess
from typing import Any

from src.enrichment.enricher import enrich_component_cves, summarize_enriched_records
from src.enrichment.grype_loader import load_grype_component_cves
from src.enrichment.kev import (
    build_kev_lookup,
    get_kev_metadata,
    load_or_fetch_kev_catalog,
)
from src.ingestion.spdx_parser import parse_spdx_json
from src.models import ComponentCVERecord


logger = logging.getLogger(__name__)


def run_enrichment_from_config(
    config: dict[str, Any],
    dataset: str | None = None,
    refresh_kev: bool = False,
    refresh_grype: bool = False,
) -> tuple[list[ComponentCVERecord], dict[str, Any]]:
    """Run P4.3 enrichment for one configured dataset."""

    selected_dataset = dataset or config.get("pipeline", {}).get("dataset", "evaluation_main")

    sbom_path = _resolve_dataset_path(config, "sboms", selected_dataset)
    grype_path = _resolve_dataset_path(config, "grype", selected_dataset)
    kev_cache_path = Path(config["paths"]["kev"]["cache"])

    grype_command = str(
        config.get("tools", {}).get("grype", {}).get("command", "grype")
    )

    epss_thresholds = config["thresholds"]["epss"]
    epss_low_upper = float(epss_thresholds["low_upper"])
    epss_high_lower = float(epss_thresholds["high_lower"])

    logger.info("Running P4.3 enrichment for dataset: %s", selected_dataset)
    logger.info("SBOM path: %s", sbom_path)
    logger.info("Grype path: %s", grype_path)
    logger.info("KEV cache path: %s", kev_cache_path)

    components = parse_spdx_json(sbom_path)

    grype_execution = _ensure_grype_results(
        sbom_path=sbom_path,
        grype_path=grype_path,
        refresh_grype=refresh_grype,
        grype_command=grype_command,
    )

    grype_records = load_grype_component_cves(grype_path)

    kev_catalog = load_or_fetch_kev_catalog(
        cache_path=kev_cache_path,
        refresh=refresh_kev,
    )
    kev_lookup = build_kev_lookup(kev_catalog)

    enriched_records = enrich_component_cves(
        components=components,
        grype_records=grype_records,
        kev_lookup=kev_lookup,
        epss_low_upper=epss_low_upper,
        epss_high_lower=epss_high_lower,
    )

    summary = summarize_enriched_records(enriched_records)
    metadata = {
        "dataset": selected_dataset,
        "sbom_path": str(sbom_path),
        "grype_path": str(grype_path),
        "grype_execution": grype_execution,
        "kev_cache_path": str(kev_cache_path),
        "kev_metadata": get_kev_metadata(kev_catalog),
        "epss_thresholds": {
            "low_upper": epss_low_upper,
            "high_lower": epss_high_lower,
        },
        "summary": summary,
    }

    return enriched_records, metadata


def write_enrichment_output(
    records: list[ComponentCVERecord],
    metadata: dict[str, Any],
    output_path: str | Path,
) -> None:
    """Write enriched records and metadata as inspectable JSON."""

    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    payload = {
        "metadata": metadata,
        "records": [asdict(record) for record in records],
    }

    with path.open("w", encoding="utf-8") as file:
        json.dump(payload, file, indent=2)


def default_enrichment_output_path(
    config: dict[str, Any],
    dataset: str,
) -> Path:

    output_dir = Path(config["paths"]["outputs"]["enrichment"])
    return output_dir / f"{dataset}_enriched_records.json"


def _resolve_dataset_path(
    config: dict[str, Any],
    path_group: str,
    dataset: str,
) -> Path:
    try:
        return Path(config["paths"][path_group][dataset])
    except KeyError as exc:
        raise KeyError(
            f"Dataset '{dataset}' is not configured under paths.{path_group}"
        ) from exc


def _ensure_grype_results(
    sbom_path: Path,
    grype_path: Path,
    refresh_grype: bool,
    grype_command: str,
) -> dict[str, Any]:

    if refresh_grype:
        trigger = "refresh_flag"
        refreshed = True
        _run_grype_for_sbom(sbom_path, grype_path, grype_command)
    elif not grype_path.exists():
        trigger = "missing_cache"
        refreshed = True
        _run_grype_for_sbom(sbom_path, grype_path, grype_command)
    else:
        trigger = "reuse_cache"
        refreshed = False

    if not grype_path.exists():
        raise RuntimeError(
            f"Expected Grype output file to exist after ensure step: {grype_path}"
        )

    stats = grype_path.stat()
    generated_at_utc = datetime.fromtimestamp(
        stats.st_mtime,
        tz=timezone.utc,
    ).isoformat()

    return {
        "refreshed": refreshed,
        "trigger": trigger,
        "grype_command": grype_command,
        "output_path": str(grype_path),
        "output_generated_at_utc": generated_at_utc,
        "output_size_bytes": stats.st_size,
    }


def _run_grype_for_sbom(
    sbom_path: Path,
    grype_path: Path,
    grype_command: str,
) -> None:
    grype_path.parent.mkdir(parents=True, exist_ok=True)

    cmd = [
        grype_command,
        f"sbom:{sbom_path}",
        "-o",
        "json",
        "--file",
        str(grype_path),
    ]

    logger.info("Running Grype to produce mapping cache: %s", grype_path)

    try:
        completed = subprocess.run(
            cmd,
            check=False,
            capture_output=True,
            text=True,
        )
    except FileNotFoundError as exc:
        raise RuntimeError(
            f"Grype command not found: '{grype_command}'. "
            "Install Grype or set tools.grype.command in settings."
        ) from exc

    if completed.returncode != 0:
        stderr = (completed.stderr or "").strip()
        stdout = (completed.stdout or "").strip()
        detail = stderr if stderr else stdout
        raise RuntimeError(
            "Grype execution failed.\n"
            f"Command: {' '.join(cmd)}\n"
            f"Exit code: {completed.returncode}\n"
            f"Output: {detail}"
        )

    if completed.stderr and completed.stderr.strip():
        logger.warning("Grype stderr: %s", completed.stderr.strip())
