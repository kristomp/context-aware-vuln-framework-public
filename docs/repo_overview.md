# Repository Overview

This repository implements a proof-of-concept framework for context-aware
vulnerability assessment and reclassification.

## Pipeline at a glance

The pipeline follows a stable sequence:

1. SBOM input is loaded and normalized.
2. Vulnerability data is enriched with external signals.
3. Installation-specific context is applied.
4. Decision logic produces prioritization outcomes.
5. VEX output is generated from the decision results.
6. Evaluation bundles compare the configured modes and scenarios.

The thesis evaluates three main modes:

- `cvss_only`: a baseline that uses severity-oriented decision logic
- `full_no_context`: the full pipeline with neutralized context
- `full_context`: the full pipeline with installation-specific context

## Main datasets

The repository keeps multiple dataset variants because they support different
parts of the thesis:

- `evaluation_main`: the primary dataset used in the reported results
- `generated_test`: a supporting dataset used for feasibility and consistency checks
- `edge_cases`: a small robustness dataset used for defensive behavior checks

## Output areas

Frozen outputs are organized by stage:

- `outputs/enrichment/`: normalized enrichment artifacts
- `outputs/context/`: contextualized records
- `outputs/decisions/`: decision-stage records
- `outputs/vex/`: VEX records and outputs
- `outputs/reclassification/`: change artifacts for update and consistency checks
- `outputs/evaluation/`: comparison bundles and thesis figures/tables
- `outputs/logs/`: general runtime logs

## Notes for external readers

The thesis text is the main narrative source. The repository is intended to
support reproduction and traceability, not to preserve the internal development
journal that existed during implementation.

