"""
P4.8 evaluation metrics over aligned decision rows.

Function:
    Computes deterministic comparison metrics for mode outputs:
    - per-mode decision counts
    - per-mode binary (positive/negative) counts
    - pairwise decision transition matrices
    - pairwise binary transition matrices
"""

from __future__ import annotations

from itertools import combinations
from typing import Any

from src.evaluation.labels import decision_to_binary_label
from src.evaluation.loader import DecisionRow


def summarize_mode_counts(
    aligned_by_mode: dict[str, dict[str, DecisionRow]],
) -> dict[str, dict[str, Any]]:
    summary: dict[str, dict[str, Any]] = {}

    for mode, keyed_rows in aligned_by_mode.items():
        decision_counts: dict[str, int] = {}
        binary_counts: dict[str, int] = {"positive": 0, "negative": 0}

        for row in keyed_rows.values():
            decision = row.decision
            decision_counts[decision] = decision_counts.get(decision, 0) + 1

            label = decision_to_binary_label(decision)
            binary_counts[label] += 1

        summary[mode] = {
            "record_count": len(keyed_rows),
            "decision_counts": dict(sorted(decision_counts.items())),
            "binary_counts": binary_counts,
        }

    return summary


def build_pairwise_transition_matrices(
    aligned_by_mode: dict[str, dict[str, DecisionRow]],
) -> dict[str, dict[str, Any]]:
    mode_names = sorted(aligned_by_mode.keys())
    pairwise: dict[str, dict[str, Any]] = {}

    for left_mode, right_mode in combinations(mode_names, 2):
        left_rows = aligned_by_mode[left_mode]
        right_rows = aligned_by_mode[right_mode]

        common_keys = sorted(set(left_rows.keys()) & set(right_rows.keys()))

        decision_transition_counts: dict[str, int] = {}
        binary_transition_counts: dict[str, int] = {}
        changed_decision_count = 0
        changed_binary_count = 0

        for key in common_keys:
            left_decision = left_rows[key].decision
            right_decision = right_rows[key].decision

            decision_pair = f"{left_decision}->{right_decision}"
            decision_transition_counts[decision_pair] = (
                decision_transition_counts.get(decision_pair, 0) + 1
            )

            left_binary = decision_to_binary_label(left_decision)
            right_binary = decision_to_binary_label(right_decision)

            binary_pair = f"{left_binary}->{right_binary}"
            binary_transition_counts[binary_pair] = (
                binary_transition_counts.get(binary_pair, 0) + 1
            )

            if left_decision != right_decision:
                changed_decision_count += 1
            if left_binary != right_binary:
                changed_binary_count += 1

        comparison_key = f"{left_mode}__vs__{right_mode}"
        pairwise[comparison_key] = {
            "left_mode": left_mode,
            "right_mode": right_mode,
            "record_count": len(common_keys),
            "changed_decision_count": changed_decision_count,
            "changed_binary_count": changed_binary_count,
            "decision_transition_counts": dict(sorted(decision_transition_counts.items())),
            "binary_transition_counts": dict(sorted(binary_transition_counts.items())),
        }

    return pairwise


def build_evaluation_metrics(
    aligned_by_mode: dict[str, dict[str, DecisionRow]],
) -> dict[str, Any]:
    mode_summaries = summarize_mode_counts(aligned_by_mode)
    pairwise = build_pairwise_transition_matrices(aligned_by_mode)

    return {
        "mode_summaries": mode_summaries,
        "pairwise_comparisons": pairwise,
    }
