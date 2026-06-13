# RQ3 Context Robustness Evidence Freeze

Date frozen: 2026-05-26

Purpose:
- preserve the exact artifacts used for the RQ3 context-input robustness sanity check
- avoid drift from mutable live outputs/logs

Run timestamp in copied stage artifacts:
- `2026-05-26T09:52:19.701938+00:00`

## Frozen inputs

- `inputs/evaluation_main_context_error.yaml`

## Frozen output artifacts

- `artifacts/evaluation_main_full_context_contextualized_records.json`
- `artifacts/evaluation_main_full_context_decision_records.json`
- `artifacts/evaluation_main_full_context_vex_records.json`
- `artifacts/evaluation_main_full_context_context_changes.json`

## Frozen logs

- `logs/pipeline.log`

Notes:
- Warnings for malformed entries are captured in the pipeline log.
- Invalid categorical and blank values are verified via normalized `unknown` values in contextualized output and conservative fallback rationale in decision output.
