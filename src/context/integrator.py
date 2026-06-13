"""
P4.4 context integration logic.

Function:
    Applies component-level context onto component-CVE records using a stable
    join strategy (component_id primary, purl fallback, then defaults).

Connects to:
    - src/context/loader.py:
        Uses lookup maps built from normalized context snapshots.
    - src/models.py:
        Consumes and returns ComponentCVERecord and Context objects.
    - src/context/pipeline.py:
        Called by stage orchestration to produce contextualized records.

Design reason:
    Keep context application deterministic and traceable while preserving
    component-CVE records as the pipeline source of truth.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any

from src.models import ComponentCVERecord, Context


def apply_context_to_records(
    records: list[ComponentCVERecord],
    context_lookup: dict[str, Any],
    defaults: Context,
) -> tuple[list[ComponentCVERecord], dict[str, int]]:
 
    by_component_id: dict[str, Context] = context_lookup.get("by_component_id", {})
    by_purl: dict[str, Context] = context_lookup.get("by_purl", {})

    updated_records: list[ComponentCVERecord] = []

    matched_component_id = 0
    matched_purl = 0
    defaulted = 0

    for record in records:
        context = by_component_id.get(record.component_id)
        match_source = "component_id"

        if context is None and record.purl:
            context = by_purl.get(record.purl)
            match_source = "purl"

        if context is None:
            context = defaults
            match_source = "default"

        updated = replace(
            record,
            criticality=context.criticality,
            exposure=context.exposure,
            controls=context.controls,
        )

        updated_records.append(updated)

        if match_source == "component_id":
            matched_component_id += 1
        elif match_source == "purl":
            matched_purl += 1
        else:
            defaulted += 1

    summary = {
        "total_records": len(records),
        "matched_component_id": matched_component_id,
        "matched_purl": matched_purl,
        "defaulted": defaulted,
    }

    return updated_records, summary
