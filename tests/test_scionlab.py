import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "experiments"))
from scionlab import Counted  # noqa: E402
from trustpath.certify import Ledger  # noqa: E402


def test_counted_ledger_equals_the_ledger():
    rng = random.Random(5)
    for cover in (0, 1, 2):
        a, b = Ledger(0.05, 0.05, 0, 12, cover), Counted(0.05, 0.05, 0, 12, cover)
        for _ in range(60):
            who, path, good, bad = rng.randint(1, 3), rng.sample(range(8), 3), rng.randint(0, 6), rng.choice((0, 0, 1, 4))
            b.add(who, path, good, bad)
            for _ in range(good):
                a.record(who, path, [])
            for _ in range(bad):
                a.record(who, [], path)
        for x in range(8):
            assert abs(a.wealth(x, frozenset({x + 1})) - b.wealth(x, frozenset({x + 1}))) < 1e-9
            assert a.guilty(x, set()) == b.guilty(x, set())
