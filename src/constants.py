"""
Shared constants for the context-aware vulnerability assessment pipeline.

This module centralizes all categorical values used across the pipeline.
Keeping these values in one place prevents inconsistent strings such as
"High", "HIGH", and "high" from appearing in different modules.

"""

# Context categories

CRITICALITY_LEVELS = ["low", "medium", "high", "unknown"]

EXPOSURE_LEVELS = ["low", "medium", "high", "unknown"]

CONTROL_LEVELS = ["absent", "partial", "strong", "unknown"]


# CVSS severity categories

CVSS_SEVERITIES = [
    "low",
    "medium",
    "high",
    "critical",
    "unknown",
]


# EPSS likelihood categories

EPSS_LEVELS = [
    "low",
    "medium",
    "high",
    "unknown",
]


# KEV status

KEV_PRESENT = True
KEV_NOT_PRESENT = False


# Derived exploitation state

EXPLOITATION_STATES = [
    "confirmed_exploited",
    "likely_exploitable",
    "low_or_moderate_exploitability",
    "unknown",
]


# Prioritization decision categories

DECISION_IMMEDIATE = "Immediate"
DECISION_OUT_OF_CYCLE = "Out-of-cycle"
DECISION_SCHEDULED = "Scheduled"
DECISION_DEFER = "Defer"
DECISION_UNKNOWN = "Unknown"

DECISION_CATEGORIES = [
    DECISION_IMMEDIATE,
    DECISION_OUT_OF_CYCLE,
    DECISION_SCHEDULED,
    DECISION_DEFER,
    DECISION_UNKNOWN,
]


# VEX status categories

VEX_AFFECTED = "affected"
VEX_NOT_AFFECTED = "not_affected"
VEX_UNDER_INVESTIGATION = "under_investigation"

VEX_STATUSES = [
    VEX_AFFECTED,
    VEX_NOT_AFFECTED,
    VEX_UNDER_INVESTIGATION,
]


# Pipeline execution modes

MODE_CVSS_ONLY = "cvss_only"
MODE_ENRICHMENT_ONLY = "enrichment_only"
MODE_FULL_CONTEXT = "full_context"

PIPELINE_MODES = [
    MODE_CVSS_ONLY,
    MODE_ENRICHMENT_ONLY,
    MODE_FULL_CONTEXT,
]


# Evaluation mapping

# These decisions are interpreted as "action required" during binary evaluation.

ACTION_REQUIRED_DECISIONS = [
    DECISION_IMMEDIATE,
    DECISION_OUT_OF_CYCLE,
    DECISION_SCHEDULED,
]

# These decisions are interpreted as "no immediate action required".
NO_ACTION_DECISIONS = [
    DECISION_DEFER,
]