"""
Context loader for P4.4.

Function:
    Loads installation-specific context input (YAML/JSON), normalizes values to
    canonical categories, and builds lookup maps for context integration.

Connects to:
    - config/settings.yaml:
        Uses defaults.context and context dataset path keys.
    - data/context/*.yaml / *.json:
        Source context snapshots (v1/v2/v3).
    - src/models.py:
        Uses Context dataclass as canonical context object.
    - src/context/integrator.py:
        Provides by_component_id/by_purl maps for record enrichment.

Design reason:
    Keep context representation explicit, configurable, deterministic, and
    traceable for reclassification runs.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import yaml

from src.models import Context

logger = logging.getLogger(__name__)

CANONICAL_CRITICALITY = {"low", "medium", "high", "unknown"}
CANONICAL_EXPOSURE = {"low", "medium", "high", "unknown"}
CANONICAL_CONTROLS = {"absent", "partial", "strong", "unknown"}


# Examples of how values in a context spesific system might encode context

CRITICALITY_ALIASES = {
    "critical": "high",
    "mission_critical": "high",
    "business_critical": "high",
    "moderate": "medium",
    "none": "unknown",
    "n/a": "unknown",
    "na": "unknown",
}

EXPOSURE_ALIASES = {
    "external": "high",
    "internet": "high",
    "public": "high",
    "internal": "medium",
    "intranet": "medium",
    "restricted": "low",
    "isolated": "low",
    "none": "unknown",
    "n/a": "unknown",
    "na": "unknown",
}

CONTROLS_ALIASES = {
    "none": "absent",
    "weak": "partial",
    "moderate": "partial",
    "compensating": "partial",
    "good": "strong",
    "robust": "strong",
    "n/a": "unknown",
    "na": "unknown",
}


def load_context_snapshot(context_path: str | Path) -> dict[str, Any]:
    path = Path(context_path)
    payload = _load_structured_file(path)

    raw_entries = payload.get("entries", [])
    if not isinstance(raw_entries, list):
        raise ValueError(f"Context file must contain list field 'entries': {path}")

    entries: list[dict[str, Any]] = []

    for raw in raw_entries:
        if not isinstance(raw, dict):
            logger.warning("Skipping invalid context entry (not object): %r", raw)
            continue

        component_id = _clean_text(raw.get("component_id"))
        purl = _clean_text(raw.get("purl"))

        if not component_id and not purl:
            logger.warning(
                "Skipping context entry without component_id and purl: %r",
                raw,
            )
            continue

        context = Context(
            criticality=normalize_criticality(raw.get("criticality")),
            exposure=normalize_exposure(raw.get("exposure")),
            controls=normalize_controls(raw.get("controls")),
        )

        entries.append(
            {
                "component_id": component_id,
                "purl": purl,
                "context": context,
            }
        )

    return {
        "dataset": payload.get("dataset"),
        "snapshot_version": payload.get("snapshot_version"),
        "id_strategy": payload.get("id_strategy", "component_id_primary_purl_fallback"),
        "entries": entries,
    }


def build_context_lookup(snapshot: dict[str, Any]) -> dict[str, Any]:
    by_component_id: dict[str, Context] = {}
    by_purl: dict[str, Context] = {}

    duplicate_component_ids = 0
    duplicate_purls = 0

    for entry in snapshot.get("entries", []):
        component_id = entry["component_id"]
        purl = entry["purl"]
        context = entry["context"]

        if component_id:
            if component_id in by_component_id:
                duplicate_component_ids += 1
            by_component_id[component_id] = context

        if purl:
            if purl in by_purl:
                duplicate_purls += 1
            by_purl[purl] = context

    return {
        "dataset": snapshot.get("dataset"),
        "snapshot_version": snapshot.get("snapshot_version"),
        "id_strategy": snapshot.get("id_strategy"),
        "by_component_id": by_component_id,
        "by_purl": by_purl,
        "stats": {
            "entries_total": len(snapshot.get("entries", [])),
            "component_id_keys": len(by_component_id),
            "purl_keys": len(by_purl),
            "duplicate_component_ids": duplicate_component_ids,
            "duplicate_purls": duplicate_purls,
        },
    }


def context_defaults_from_config(config: dict[str, Any]) -> Context:
    defaults = config.get("defaults", {}).get("context", {})
    return Context(
        criticality=normalize_criticality(defaults.get("criticality")),
        exposure=normalize_exposure(defaults.get("exposure")),
        controls=normalize_controls(defaults.get("controls")),
    )


def normalize_criticality(value: Any) -> str:
    return _normalize(value, CANONICAL_CRITICALITY, CRITICALITY_ALIASES)


def normalize_exposure(value: Any) -> str:
    return _normalize(value, CANONICAL_EXPOSURE, EXPOSURE_ALIASES)


def normalize_controls(value: Any) -> str:
    return _normalize(value, CANONICAL_CONTROLS, CONTROLS_ALIASES)


def _normalize(value: Any, allowed: set[str], aliases: dict[str, str]) -> str:
    text = _clean_text(value)
    if not text:
        return "unknown"

    lowered = text.lower()
    canonical = aliases.get(lowered, lowered)
    return canonical if canonical in allowed else "unknown"


def _load_structured_file(path: Path) -> dict[str, Any]:
    if not path.exists():
        raise FileNotFoundError(f"Context file not found: {path}")

    text = path.read_text(encoding="utf-8")
    suffix = path.suffix.lower()

    if suffix in {".yaml", ".yml"}:
        payload = yaml.safe_load(text)
    elif suffix == ".json":
        payload = json.loads(text)
    else:
        raise ValueError(f"Unsupported context file extension: {suffix}")

    if not isinstance(payload, dict):
        raise ValueError(f"Context file root must be an object: {path}")

    return payload


def _clean_text(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text or text.upper() == "NOASSERTION":
        return None
    return text
