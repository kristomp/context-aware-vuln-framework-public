"""
Tests for P4.8 evaluation metrics and label mapping.
"""

from src.evaluation.labels import decision_to_binary_label
from src.evaluation.loader import DecisionRow
from src.evaluation.metrics import (
    build_evaluation_metrics,
    build_pairwise_transition_matrices,
    summarize_mode_counts,
)


def _row(key: str, decision: str) -> DecisionRow:
    component_id, cve = key.split("::", 1)
    return DecisionRow(
        record_key=key,
        component_id=component_id,
        cve=cve,
        decision=decision,
    )


def _aligned_fixture() -> dict[str, dict[str, DecisionRow]]:
    keys = [
        "SPDXRef-A::CVE-1",
        "SPDXRef-A::CVE-2",
        "SPDXRef-B::CVE-3",
        "SPDXRef-C::CVE-4",
    ]

    return {
        "cvss_only": {
            keys[0]: _row(keys[0], "immediate"),
            keys[1]: _row(keys[1], "out_of_cycle"),
            keys[2]: _row(keys[2], "scheduled"),
            keys[3]: _row(keys[3], "defer"),
        },
        "full_no_context": {
            keys[0]: _row(keys[0], "out_of_cycle"),
            keys[1]: _row(keys[1], "scheduled"),
            keys[2]: _row(keys[2], "scheduled"),
            keys[3]: _row(keys[3], "scheduled"),
        },
        "full_context": {
            keys[0]: _row(keys[0], "out_of_cycle"),
            keys[1]: _row(keys[1], "defer"),
            keys[2]: _row(keys[2], "defer"),
            keys[3]: _row(keys[3], "defer"),
        },
    }


def test_decision_to_binary_label_mapping() -> None:
    assert decision_to_binary_label("immediate") == "positive"
    assert decision_to_binary_label("out_of_cycle") == "positive"
    assert decision_to_binary_label("scheduled") == "positive"
    assert decision_to_binary_label("defer") == "negative"


def test_decision_to_binary_label_invalid_raises() -> None:
    try:
        decision_to_binary_label("unknown")
        assert False, "Expected ValueError for unsupported decision"
    except ValueError:
        pass


def test_summarize_mode_counts() -> None:
    aligned = _aligned_fixture()
    summary = summarize_mode_counts(aligned)

    assert summary["cvss_only"]["record_count"] == 4
    assert summary["cvss_only"]["decision_counts"] == {
        "defer": 1,
        "immediate": 1,
        "out_of_cycle": 1,
        "scheduled": 1,
    }
    assert summary["cvss_only"]["binary_counts"] == {"positive": 3, "negative": 1}

    assert summary["full_context"]["binary_counts"] == {"positive": 1, "negative": 3}


def test_pairwise_transition_matrices() -> None:
    aligned = _aligned_fixture()
    pairwise = build_pairwise_transition_matrices(aligned)

    key = "cvss_only__vs__full_no_context"
    assert key in pairwise
    matrix = pairwise[key]

    assert matrix["record_count"] == 4
    assert matrix["changed_decision_count"] == 3
    assert matrix["changed_binary_count"] == 1

    # Ensure directional transition encoding is stable
    assert matrix["decision_transition_counts"]["immediate->out_of_cycle"] == 1
    assert matrix["decision_transition_counts"]["defer->scheduled"] == 1
    assert matrix["binary_transition_counts"]["negative->positive"] == 1


def test_build_evaluation_metrics_shape() -> None:
    aligned = _aligned_fixture()
    result = build_evaluation_metrics(aligned)

    assert "mode_summaries" in result
    assert "pairwise_comparisons" in result
    assert "cvss_only" in result["mode_summaries"]
    assert "cvss_only__vs__full_context" in result["pairwise_comparisons"]
