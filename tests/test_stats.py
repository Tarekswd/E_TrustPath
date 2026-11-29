import pytest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "experiments"))
from stats_as import holm, signflip_p  # noqa: E402


def test_signflip_exact_small_sample():
    # all 4 differences positive: only the all-positive and all-negative sign patterns reach |sum| = 4 -> 2/16
    assert signflip_p([1.0, 1.0, 1.0, 1.0]) == 2 / 16
    assert signflip_p([0.0, 0.0, 0.0]) == 1.0
    assert signflip_p([1.0, -1.0, 1.0, -1.0]) == 1.0  # observed sum 0: every pattern is at least as extreme


def test_signflip_large_sample_is_seeded_and_small_for_clear_effects():
    d = [0.01 + 0.001 * i for i in range(30)]
    p = signflip_p(d)
    assert p == signflip_p(d) and p < 0.001


def test_holm():
    assert holm([0.01, 0.04, 0.03]) == pytest.approx([0.03, 0.06, 0.06])  # 0.01*3, 0.03*2, max(0.06, 0.04*1)
    assert holm([0.5]) == [0.5]
