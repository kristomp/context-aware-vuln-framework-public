"""
Configuration loading utilities.

The pipeline uses YAML configuration files for human-edited settings such as
input paths, output paths, thresholds, defaults, and execution mode.

Using one central configuration loader helps keep the implementation
reproducible and avoids hardcoded paths across modules.
"""

from pathlib import Path
from typing import Any

import yaml


def load_config(config_path: str | Path) -> dict[str, Any]:
  
    path = Path(config_path)

    if not path.exists():
        raise FileNotFoundError(f"Configuration file not found: {path}")

    with path.open("r", encoding="utf-8") as file:
        config = yaml.safe_load(file)

    if config is None:
        raise ValueError(f"Configuration file is empty: {path}")

    return config