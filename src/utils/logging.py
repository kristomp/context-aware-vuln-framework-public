"""
Logging utilities for the context-aware vulnerability assessment pipeline.

The pipeline writes logs both to the console and to a file. This supports
debugging, reproducibility, and later documentation of pipeline behavior.

Logging is intentionally centralized so that individual modules do not each
define their own logging configuration.
"""

import logging
from pathlib import Path


def setup_logging(log_dir: str | Path, log_file: str = "pipeline.log") -> None:
    
    log_path = Path(log_dir)
    log_path.mkdir(parents=True, exist_ok=True)

    file_path = log_path / log_file

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
        handlers=[
            logging.FileHandler(file_path, encoding="utf-8"),
            logging.StreamHandler(),
        ],
        force=True,
    )