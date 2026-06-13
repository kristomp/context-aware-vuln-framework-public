# Reproduction Note

The thesis evaluation is centered on the `evaluation_main` dataset and three
pipeline modes:

- `cvss_only`
- `full_no_context`
- `full_context`

Supporting datasets are kept for validation and robustness checks:

- `generated_test`
- `edge_cases`

The main frozen outputs are stored under `outputs/`:

- `outputs/enrichment/`: enriched component-vulnerability records
- `outputs/context/`: contextualized records for full-context runs
- `outputs/decisions/`: decision-stage records
- `outputs/vex/`: VEX records and outputs
- `outputs/reclassification/`: update and consistency evidence
- `outputs/evaluation/`: comparison bundles used in the thesis
- `outputs/logs/`: general runtime logs

The most important evaluation bundles are under `outputs/evaluation/evaluation_main/`.
Those folders contain the frozen data used for the thesis figures, tables, and
claim-to-artifact mapping.

The repository intentionally omits the internal working notes used during
development. The thesis text and the frozen outputs are the authoritative
sources for the final submission.

