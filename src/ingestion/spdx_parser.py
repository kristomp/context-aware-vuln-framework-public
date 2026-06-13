"""
SPDX SBOM parser.

This module parses SPDX JSON documents and extracts software components into
the pipeline's Component model.

The parser is intentionally scoped to the SPDX JSON structure observed in the
JFrog Xray SBOM exports used in this thesis. It extracts only the fields needed
for later vulnerability mapping and prioritization.
"""

import json
import logging
from pathlib import Path
from typing import Any

from src.models import Component


logger = logging.getLogger(__name__)


def parse_spdx_json(sbom_path: str | Path) -> list[Component]:

    path = Path(sbom_path)

    if not path.exists():
        raise FileNotFoundError(f"SBOM file not found: {path}")

    with path.open("r", encoding="utf-8") as file:
        data = json.load(file)

    packages = data.get("packages", [])

    if not packages:
        logger.warning("No packages found in SBOM: %s", path)
        return []

    components: list[Component] = []
    seen_component_ids: set[str] = set()

    for package in packages:
        component = _package_to_component(package)

        if component is None:
            continue

        if component.component_id in seen_component_ids:
            logger.warning(
                "Duplicate component_id found and skipped: %s",
                component.component_id,
            )
            continue

        seen_component_ids.add(component.component_id)
        components.append(component)

    logger.info("Parsed %d components from SBOM: %s", len(components), path)
    return components


def _package_to_component(package: dict[str, Any]) -> Component | None: 
    name = _clean_optional_value(package.get("name"))
    version = _clean_optional_value(package.get("versionInfo"))
    spdx_id = _clean_optional_value(package.get("SPDXID"))
    purl = _extract_purl(package.get("externalRefs", []))

    if name is None:
        logger.warning("Skipping package without name: %s", package)
        return None

    component_id = spdx_id or _fallback_component_id(name, version)

    if spdx_id is None:
        logger.warning(
            "Package missing SPDXID. Using fallback component_id: %s",
            component_id,
        )

    if version is None:
        logger.warning("Package %s has no versionInfo", component_id)

    if purl is None:
        logger.warning("Package %s has no purl external reference", component_id)

    return Component(
        component_id=component_id,
        name=name,
        version=version,
        purl=purl,
    )


def _extract_purl(external_refs: list[dict[str, Any]]) -> str | None:
    purls: list[str] = []

    for ref in external_refs:
        reference_type = str(ref.get("referenceType", "")).lower()

        if reference_type == "purl":
            locator = _clean_optional_value(ref.get("referenceLocator"))

            if locator is not None:
                purls.append(locator)

    if len(purls) > 1:
        logger.warning(
            "Multiple purl references found. Using first purl: %s",
            purls[0],
        )

    return purls[0] if purls else None


def _clean_optional_value(value: Any) -> str | None:

    if value is None:
        return None

    value_str = str(value).strip()

    if value_str == "" or value_str.upper() == "NOASSERTION":
        return None

    return value_str


def _fallback_component_id(name: str, version: str | None) -> str:
    if version:
        return f"{name}@{version}"

    return name