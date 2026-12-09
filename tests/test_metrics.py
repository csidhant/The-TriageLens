import math

import pytest

from triage import metrics


def test_majority():
    assert metrics.majority(["genuine", "genuine", "false_positive"]) == "genuine"
    assert metrics.majority(["genuine", "false_positive", "uncertain"]) == "uncertain"
    assert metrics.majority(["genuine", None, None]) == "uncertain"


def test_classification_counts_uncertain_as_wrong():
    m = metrics.classification([("genuine", "genuine"), ("false_positive", "false_positive"),
                                ("false_positive", "uncertain"), ("genuine", "false_positive")])
    assert m.accuracy == 0.5 and m.abstained == 0.25
    assert m.precision_fp == 0.5 and m.recall_fp == 0.5
    assert m.confusion["false_positive"]["uncertain"] == 1


def test_mcnemar_exact_known_value():
    # b=1, c=6: two-sided exact p = 2 * (1 + 7) / 128 = 0.125
    x = [True] * 1 + [False] * 6 + [True] * 5
    y = [False] * 1 + [True] * 6 + [True] * 5
    r = metrics.mcnemar_exact(x, y)
    assert (r["b_x_only"], r["c_y_only"]) == (1, 6)
    assert r["p_value"] == pytest.approx(0.125)


def test_mcnemar_no_discordant_pairs():
    assert metrics.mcnemar_exact([True, False], [True, False])["p_value"] == 1.0


def test_wilcoxon_direction_and_effect():
    x = [0.5, 0.4, 0.6, 0.3, 0.5, 0.7, 0.2, 0.4]
    y = [0.1, 0.0, 0.2, 0.1, 0.0, 0.3, 0.0, 0.1]
    r = metrics.wilcoxon_signed_rank(x, y)
    assert r["rank_biserial"] == -1.0 and r["p_value"] < 0.05


def test_wilcoxon_all_equal():
    assert metrics.wilcoxon_signed_rank([1, 2], [1, 2])["p_value"] == 1.0


def test_kappa():
    assert metrics.cohen_kappa([0, 1, 2, 2], [0, 1, 2, 2]) == 1.0
    assert metrics.cohen_kappa([0, 1, 0, 1], [1, 0, 1, 0]) < 0
    assert math.isnan(metrics.cohen_kappa([], []))


def test_bootstrap_ci_brackets_mean():
    lo, hi = metrics.bootstrap_ci([1.0] * 30 + [0.0] * 30, reps=2000)
    assert lo < 0.5 < hi
