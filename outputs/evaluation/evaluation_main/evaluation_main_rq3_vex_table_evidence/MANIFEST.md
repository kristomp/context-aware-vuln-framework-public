# RQ3 VEX Table Evidence Freeze

Date frozen: 2026-05-26

Purpose:
- freeze the exact artifacts used for the RQ3 VEX consistency table
- avoid dependence on rolling `outputs/vex/full_context/*` and `outputs/decisions/full_context/*` files

## Frozen artifacts

Primary (`evaluation_main`):
- `artifacts/evaluation_main_full_context_decision_records_evidence_current.json`
- `artifacts/evaluation_main_full_context_vex_records_evidence_20260522T110701Z.json`

Supporting (`generated_test`):
- `artifacts/generated_test_full_context_decision_records_evidence_current.json`
- `artifacts/generated_test_full_context_vex_records_evidence_20260526T150823Z.json`

Source snapshots copied for provenance:
- `sources/evaluation_main_vex_historical_source_20260522T110701Z.json`
- `sources/generated_test_vex_historical_source_20260526T150823Z.json`

## Validated table values

`evaluation_main`:
- decision counts: `defer=30`, `immediate=7`, `out_of_cycle=18`, `scheduled=221`
- VEX counts: `affected=246`, `not_affected=30`
- consistency checks: `missing_in_vex=0`, `missing_in_decision=0`, `decision_field_mismatches=0`, `urgent_to_not_affected_violations=0`

`generated_test`:
- decision counts: `defer=59`, `out_of_cycle=5`, `scheduled=11`, `immediate=0`
- VEX counts: `affected=65`, `not_affected=10`
- consistency checks: `missing_in_vex=0`, `missing_in_decision=0`, `decision_field_mismatches=0`, `urgent_to_not_affected_violations=0`

Notes:
- `evaluation_main` VEX evidence intentionally uses the historical baseline artifact (`20260522T110701Z`) to avoid contamination from later branch-trigger runs that introduced `under_investigation`.
- This bundle is the preferred citation source for the thesis VEX consistency table.
