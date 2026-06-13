"""
Tests for P4.4 context loader.

Covers:
- snapshot loading and normalization
- lookup construction
- default-context normalization from config
"""

from pathlib import Path

import yaml

from src.context.loader import (
    build_context_lookup,
    context_defaults_from_config,
    load_context_snapshot,
)


def _write_yaml(path: Path, payload: dict) -> None:
    path.write_text(yaml.safe_dump(payload, sort_keys=False), encoding="utf-8")


def test_load_context_snapshot_normalizes_aliases_and_skips_invalid(tmp_path: Path) -> None:
    context_file = tmp_path / "context.yaml"
    _write_yaml(
        context_file,
        {
            "dataset": "test_ds",
            "snapshot_version": "v1",
            "entries": [
                {
                    "component_id": "SPDXRef-Package-a",
                    "purl": "pkg:pypi/a@1.0.0",
                    "criticality": "mission_critical",  # -> high
                    "exposure": "internet",             # -> high
                    "controls": "weak",                 # -> partial
                },
                {
                    # valid via purl fallback even without component_id
                    "purl": "pkg:npm/b@2.0.0",
                    "criticality": "moderate",          # -> medium
                    "exposure": "restricted",           # -> low
                    "controls": "none",                 # -> absent
                },
                {
                    # invalid entry, should be skipped
                    "criticality": "high",
                    "exposure": "high",
                    "controls": "strong",
                },
            ],
        },
    )

    snapshot = load_context_snapshot(context_file)

    assert snapshot["dataset"] == "test_ds"
    assert snapshot["snapshot_version"] == "v1"
    assert len(snapshot["entries"]) == 2

    first = snapshot["entries"][0]["context"]
    assert first.criticality == "high"
    assert first.exposure == "high"
    assert first.controls == "partial"

    second = snapshot["entries"][1]["context"]
    assert second.criticality == "medium"
    assert second.exposure == "low"
    assert second.controls == "absent"


def test_build_context_lookup_tracks_counts_and_duplicates(tmp_path: Path) -> None:
    context_file = tmp_path / "context.yaml"
    _write_yaml(
        context_file,
        {
            "dataset": "test_ds",
            "snapshot_version": "v1",
            "entries": [
                {
                    "component_id": "SPDXRef-Package-a",
                    "purl": "pkg:pypi/a@1.0.0",
                    "criticality": "high",
                    "exposure": "high",
                    "controls": "partial",
                },
                {
                    # duplicate component_id + purl to exercise duplicate stats
                    "component_id": "SPDXRef-Package-a",
                    "purl": "pkg:pypi/a@1.0.0",
                    "criticality": "low",
                    "exposure": "low",
                    "controls": "strong",
                },
            ],
        },
    )

    snapshot = load_context_snapshot(context_file)
    lookup = build_context_lookup(snapshot)

    assert lookup["stats"]["entries_total"] == 2
    assert lookup["stats"]["component_id_keys"] == 1
    assert lookup["stats"]["purl_keys"] == 1
    assert lookup["stats"]["duplicate_component_ids"] == 1
    assert lookup["stats"]["duplicate_purls"] == 1

    # last value wins on duplicate key
    ctx = lookup["by_component_id"]["SPDXRef-Package-a"]
    assert ctx.criticality == "low"
    assert ctx.exposure == "low"
    assert ctx.controls == "strong"


def test_context_defaults_from_config_normalizes_values() -> None:
    config = {
        "defaults": {
            "context": {
                "criticality": "business_critical",  
                "exposure": "internal",              
                "controls": "moderate",             
            }
        }
    }

    defaults = context_defaults_from_config(config)

    assert defaults.criticality == "high"
    assert defaults.exposure == "medium"
    assert defaults.controls == "partial"
