"""
Main CLI entry point for the context-aware vulnerability assessment pipeline.

Function:
    Supports:
    - run: execute pipeline stages for one mode/dataset
    - evaluate: compute cross-mode evaluation artifacts from existing outputs

Design reason:
    Keep one reproducible CLI entrypoint for both production of mode outputs
    and P4.8 evaluation-ready comparison artifacts.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import logging
from pathlib import Path
from typing import Any

from src.context.pipeline import run_context_from_config, write_context_output
from src.decision.pipeline import run_decision_from_config, write_decision_output
from src.enrichment.pipeline import run_enrichment_from_config, write_enrichment_output
from src.evaluation.pipeline import run_evaluation_from_config
from src.ingestion.spdx_parser import parse_spdx_json
from src.pipeline.modes import (
    MODE_FULL_CONTEXT,
    validate_pipeline_mode,
)
from src.reclassification.context_changes import build_context_change_report
from src.reclassification.decision_changes import build_decision_change_report
from src.reclassification.enrichment_changes import (
    build_enrichment_change_report,
    load_json_if_exists,
    write_enrichment_change_report,
)
from src.reclassification.vex_changes import build_vex_change_report
from src.utils.config import load_config
from src.utils.logging import setup_logging
from src.vex.pipeline import run_vex_from_config, write_latest_and_versioned_vex_outputs


logger = logging.getLogger(__name__)


def run_pipeline(
    config_path: str,
    dataset_override: str | None = None,
    mode_override: str | None = None,
    refresh_kev: bool = False,
    refresh_grype: bool = False,
    write_enrichment: bool = True,
    write_context: bool = True,
    write_decision: bool = True,
    write_vex: bool = True,
) -> None:
    config = load_config(config_path)

    logs_dir = config["paths"]["outputs"]["logs"]
    setup_logging(logs_dir)

    dataset = dataset_override or config.get("pipeline", {}).get("dataset", "evaluation_main")
    mode = validate_pipeline_mode(mode_override or config.get("pipeline", {}).get("mode"))

    run_timestamp_utc = datetime.now(timezone.utc).isoformat()
    dataset_mode_tag = f"{dataset}_{mode}"

    logger.info("Pipeline initialized")
    logger.info("Configuration loaded from: %s", Path(config_path))
    logger.info("Pipeline mode: %s", mode)
    logger.info("Dataset: %s", dataset)

    print("Pipeline initialized successfully.")
    print(f"Mode: {mode}")
    print(f"Dataset: {dataset}")

    sbom_path = _resolve_sbom_path(config, dataset)
    components = parse_spdx_json(sbom_path)

    logger.info("SBOM ingestion completed")
    logger.info("SBOM path: %s", sbom_path)
    logger.info("Number of parsed components: %d", len(components))

    print(f"Parsed {len(components)} components from SBOM: {sbom_path}")

    outputs_cfg = config["paths"]["outputs"]
    enrichment_dir = _mode_output_dir(outputs_cfg["enrichment"], mode)
    context_dir = _mode_output_dir(outputs_cfg["context"], mode)
    decisions_dir = _mode_output_dir(outputs_cfg["decisions"], mode)
    vex_dir = _mode_output_dir(outputs_cfg["vex"], mode)
    reclassification_dir = _mode_output_dir(outputs_cfg["reclassification"], mode)

    enrichment_output_path = enrichment_dir / f"{dataset_mode_tag}_enriched_records.json"
    context_output_path = context_dir / f"{dataset_mode_tag}_contextualized_records.json"
    decision_output_path = decisions_dir / f"{dataset_mode_tag}_decision_records.json"
    vex_output_path = vex_dir / f"{dataset_mode_tag}_vex_records.json"

    # P4.3 enrichment stage
    enriched_records, enrichment_metadata = run_enrichment_from_config(
        config=config,
        dataset=dataset,
        refresh_kev=refresh_kev,
        refresh_grype=refresh_grype,
    )
    _attach_run_metadata(
        enrichment_metadata,
        mode=mode,
        dataset=dataset,
        config_path=config_path,
        run_timestamp_utc=run_timestamp_utc,
    )

    enrichment_summary = enrichment_metadata["summary"]
    logger.info("Enrichment completed")
    logger.info(
        "Total component-CVE records: %d",
        enrichment_summary["total_component_cve_records"],
    )
    logger.info("Unique CVEs: %d", enrichment_summary["unique_cves"])
    logger.info("Unique components: %d", enrichment_summary["unique_components"])

    print("Enrichment completed.")
    print(f"  - Total component-CVE records: {enrichment_summary['total_component_cve_records']}")
    print(f"  - Unique CVEs: {enrichment_summary['unique_cves']}")
    print(f"  - Unique components: {enrichment_summary['unique_components']}")
    print(f"  - KEV true: {enrichment_summary['kev_true']}")

    if write_enrichment:
        previous_enrichment_payload = load_json_if_exists(enrichment_output_path)
        write_enrichment_output(enriched_records, enrichment_metadata, enrichment_output_path)

        logger.info("Wrote enrichment output: %s", enrichment_output_path)
        print(f"Wrote enrichment output: {enrichment_output_path}")

        current_enrichment_payload = load_json_if_exists(enrichment_output_path)
        if current_enrichment_payload is None:
            raise RuntimeError(f"Expected enrichment output to exist: {enrichment_output_path}")

        enrichment_report = build_enrichment_change_report(
            dataset=dataset,
            previous_payload=previous_enrichment_payload,
            current_payload=current_enrichment_payload,
        )
        _write_stage_change_reports(
            report=enrichment_report,
            output_dir=reclassification_dir,
            dataset_tag=dataset_mode_tag,
            stage="enrichment",
        )

    # P4.4 context stage (full_context only)
    contextualized_records = enriched_records
    context_metadata: dict[str, Any] | None = None

    if mode == MODE_FULL_CONTEXT:
        contextualized_records, context_metadata = run_context_from_config(
            config=config,
            dataset=dataset,
            records=enriched_records,
        )
        _attach_run_metadata(
            context_metadata,
            mode=mode,
            dataset=dataset,
            config_path=config_path,
            run_timestamp_utc=run_timestamp_utc,
        )

        context_summary = context_metadata["summary"]
        integration_summary = context_metadata["integration_summary"]

        logger.info("Context integration completed")
        logger.info(
            "Contextualized component-CVE records: %d",
            context_summary["total_component_cve_records"],
        )
        logger.info(
            "Context matches - component_id: %d, purl: %d, defaulted: %d",
            integration_summary["matched_component_id"],
            integration_summary["matched_purl"],
            integration_summary["defaulted"],
        )

        print("Context integration completed.")
        print(f"  - Contextualized component-CVE records: {context_summary['total_component_cve_records']}")
        print(
            "  - Match summary: "
            f"component_id={integration_summary['matched_component_id']}, "
            f"purl={integration_summary['matched_purl']}, "
            f"defaulted={integration_summary['defaulted']}"
        )

        if write_context:
            previous_context_payload = load_json_if_exists(context_output_path)
            write_context_output(contextualized_records, context_metadata, context_output_path)

            logger.info("Wrote context output: %s", context_output_path)
            print(f"Wrote context output: {context_output_path}")

            current_context_payload = load_json_if_exists(context_output_path)
            if current_context_payload is None:
                raise RuntimeError(f"Expected context output to exist: {context_output_path}")

            context_report = build_context_change_report(
                dataset=dataset,
                previous_payload=previous_context_payload,
                current_payload=current_context_payload,
            )
            _write_stage_change_reports(
                report=context_report,
                output_dir=reclassification_dir,
                dataset_tag=dataset_mode_tag,
                stage="context",
            )
    else:
        logger.info("Context stage bypassed for mode: %s", mode)
        print(f"Context stage bypassed for mode: {mode}")

    # P4.5/P4.7 decision stage 
    decision_input_records = contextualized_records if mode == MODE_FULL_CONTEXT else enriched_records
    decided_records, decision_metadata = run_decision_from_config(
        config=config,
        dataset=dataset,
        records=decision_input_records,
        mode_override=mode,
    )
    _attach_run_metadata(
        decision_metadata,
        mode=mode,
        dataset=dataset,
        config_path=config_path,
        run_timestamp_utc=run_timestamp_utc,
    )

    decision_summary = decision_metadata["summary"]
    logger.info("Decision stage completed")
    logger.info("Decision records: %d", decision_summary["total_component_cve_records"])

    print("Decision stage completed.")
    print(f"  - Decision records: {decision_summary['total_component_cve_records']}")
    print(f"  - Decision counts: {decision_summary['decision_counts']}")

    if write_decision:
        previous_decision_payload = load_json_if_exists(decision_output_path)
        write_decision_output(decided_records, decision_metadata, decision_output_path)

        logger.info("Wrote decision output: %s", decision_output_path)
        print(f"Wrote decision output: {decision_output_path}")

        current_decision_payload = load_json_if_exists(decision_output_path)
        if current_decision_payload is None:
            raise RuntimeError(f"Expected decision output to exist: {decision_output_path}")

        decision_report = build_decision_change_report(
            dataset=dataset,
            previous_payload=previous_decision_payload,
            current_payload=current_decision_payload,
        )
        _write_stage_change_reports(
            report=decision_report,
            output_dir=reclassification_dir,
            dataset_tag=dataset_mode_tag,
            stage="decision",
        )

    # P4.6 VEX stage 
    vex_records, vex_metadata = run_vex_from_config(
        config=config,
        dataset=dataset,
        records=decided_records,
        mode_override=mode,
    )
    _attach_run_metadata(
        vex_metadata,
        mode=mode,
        dataset=dataset,
        config_path=config_path,
        run_timestamp_utc=run_timestamp_utc,
    )

    vex_summary = vex_metadata["summary"]
    logger.info("VEX stage completed")
    logger.info("VEX records: %d", vex_summary["total_component_cve_records"])

    print("VEX stage completed.")
    print(f"  - VEX records: {vex_summary['total_component_cve_records']}")
    print(f"  - VEX status counts: {vex_summary['vex_status_counts']}")

    if write_vex:
        previous_vex_payload = load_json_if_exists(vex_output_path)
        latest_vex_path, versioned_vex_path = write_latest_and_versioned_vex_outputs(
            records=vex_records,
            metadata=vex_metadata,
            output_dir=vex_dir,
            dataset=dataset_mode_tag,
        )

        logger.info("Wrote VEX output (latest): %s", latest_vex_path)
        logger.info("Wrote VEX output (versioned): %s", versioned_vex_path)
        print(f"Wrote VEX output (latest): {latest_vex_path}")
        print(f"Wrote VEX output (versioned): {versioned_vex_path}")

        current_vex_payload = load_json_if_exists(vex_output_path)
        if current_vex_payload is None:
            raise RuntimeError(f"Expected VEX output to exist: {vex_output_path}")

        vex_report = build_vex_change_report(
            dataset=dataset,
            previous_payload=previous_vex_payload,
            current_payload=current_vex_payload,
        )
        _write_stage_change_reports(
            report=vex_report,
            output_dir=reclassification_dir,
            dataset_tag=dataset_mode_tag,
            stage="vex",
        )


def run_evaluation_command(
    config_path: str,
    dataset_override: str | None = None,
    modes_csv: str | None = None,
    eval_run_tag: str | None = None,
    allow_key_mismatch: bool = False,
) -> None:
    config = load_config(config_path)

    logs_dir = config["paths"]["outputs"]["logs"]
    setup_logging(logs_dir)

    dataset = dataset_override or config.get("pipeline", {}).get("dataset", "evaluation_main")
    modes = _parse_modes_csv(modes_csv)

    logger.info("Evaluation command initialized")
    logger.info("Configuration loaded from: %s", Path(config_path))
    logger.info("Dataset: %s", dataset)
    logger.info("Modes: %s", modes if modes is not None else "default")

    summary, _ = run_evaluation_from_config(
        config=config,
        dataset=dataset,
        modes=modes,
        run_tag=eval_run_tag,
        require_full_key_match=not allow_key_mismatch,
    )

    print("Evaluation completed.")
    print(f"Dataset: {summary['dataset']}")
    print(f"Modes: {summary['modes']}")
    print(f"Run tag: {summary['run_tag']}")
    print(f"Common aligned records: {summary['record_count']}")
    print("Artifacts:")
    for name, path in summary["written_paths"].items():
        print(f"  - {name}: {path}")


def _parse_modes_csv(modes_csv: str | None) -> list[str] | None:
    if modes_csv is None:
        return None

    cleaned = [part.strip() for part in modes_csv.split(",") if part.strip()]
    return cleaned or None


def _mode_output_dir(base_dir: str | Path, mode: str) -> Path:
    path = Path(base_dir) / mode
    path.mkdir(parents=True, exist_ok=True)
    return path


def _write_stage_change_reports(
    report: dict[str, Any],
    output_dir: str | Path,
    dataset_tag: str,
    stage: str,
) -> tuple[Path, Path]:
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    latest_path = out_dir / f"{dataset_tag}_{stage}_changes.json"
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    versioned_path = out_dir / f"{dataset_tag}_{stage}_changes_{timestamp}.json"

    write_enrichment_change_report(report, latest_path)
    write_enrichment_change_report(report, versioned_path)

    logger.info("Wrote %s change report (latest): %s", stage, latest_path)
    logger.info("Wrote %s change report (versioned): %s", stage, versioned_path)
    print(f"Wrote {stage} change report (latest): {latest_path}")
    print(f"Wrote {stage} change report (versioned): {versioned_path}")

    return latest_path, versioned_path


def _attach_run_metadata(
    metadata: dict[str, Any],
    mode: str,
    dataset: str,
    config_path: str,
    run_timestamp_utc: str,
) -> None:
    metadata["generated_at_utc"] = run_timestamp_utc
    metadata["run"] = {
        "mode": mode,
        "dataset": dataset,
        "config_path": str(Path(config_path)),
        "generated_at_utc": run_timestamp_utc,
    }


def _resolve_sbom_path(config: dict, dataset: str) -> str:
    sboms = config.get("paths", {}).get("sboms", {})
    if dataset in sboms:
        return sboms[dataset]
    return config["paths"]["sbom"]


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Context-aware vulnerability assessment pipeline"
    )

    parser.add_argument(
        "command",
        help="Command to run: run or evaluate",
    )

    parser.add_argument(
        "--config",
        default="config/settings.yaml",
        help="Path to pipeline configuration file",
    )

    parser.add_argument(
        "--dataset",
        default=None,
        help="Dataset key from config paths (evaluation_main, edge_cases, generated_test)",
    )

    parser.add_argument(
        "--mode",
        default=None,
        help="Pipeline mode override for run command: cvss_only, full_no_context, full_context",
    )

    parser.add_argument(
        "--modes",
        default=None,
        help="Comma-separated mode list for evaluate command (defaults to all)",
    )

    parser.add_argument(
        "--eval-run-tag",
        default=None,
        help="Optional run tag override for evaluate command output folder",
    )

    parser.add_argument(
        "--allow-key-mismatch",
        action="store_true",
        help="Allow evaluate command to proceed with mode key intersections only",
    )

    parser.add_argument(
        "--refresh-kev",
        action="store_true",
        help="Refresh KEV cache from CISA before enrichment",
    )

    parser.add_argument(
        "--refresh-grype",
        action="store_true",
        help="Force rerun of Grype for the selected dataset before enrichment",
    )

    parser.add_argument(
        "--write-enrichment-output",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Write enrichment output JSON (default: true)",
    )

    parser.add_argument(
        "--write-context-output",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Write context output JSON (default: true)",
    )

    parser.add_argument(
        "--write-decision-output",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Write decision output JSON (default: true)",
    )

    parser.add_argument(
        "--write-vex-output",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Write VEX output JSON (default: true)",
    )

    args = parser.parse_args()

    if args.command == "run":
        run_pipeline(
            config_path=args.config,
            dataset_override=args.dataset,
            mode_override=args.mode,
            refresh_kev=args.refresh_kev,
            refresh_grype=args.refresh_grype,
            write_enrichment=args.write_enrichment_output,
            write_context=args.write_context_output,
            write_decision=args.write_decision_output,
            write_vex=args.write_vex_output,
        )
        return

    if args.command == "evaluate":
        run_evaluation_command(
            config_path=args.config,
            dataset_override=args.dataset,
            modes_csv=args.modes,
            eval_run_tag=args.eval_run_tag,
            allow_key_mismatch=args.allow_key_mismatch,
        )
        return

    raise ValueError("Unsupported command. Use 'run' or 'evaluate'.")


if __name__ == "__main__":
    main()
