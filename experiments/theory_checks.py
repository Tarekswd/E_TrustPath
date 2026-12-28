"""Numerical checks of docs/THEORY.md. Stdlib + the simulator's greedy. Prints a table; any failure raises.

    python experiments/theory_checks.py > results/theory_checks.txt
"""
import itertools
import math
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from trustpath.assim import greedy_receipts  # noqa: E402


def kl(p, q):
    return sum(a * math.log(a / b) for a, b in ((p, q), (1 - p, 1 - q)) if a > 0)


def best_error(n, q0, q1):
    """Smallest false-positive + false-negative rate of any test on n packets (exact, likelihood ratio)."""
    return sum(math.comb(n, k) * min(q0**k * (1 - q0) ** (n - k), q1**k * (1 - q1) ** (n - k)) for k in range(n + 1))


print("Theorem 1: error sum of the best possible test vs the bound (q0 = 0.0055, d = 0.8)")
print("eps     n  exact   bound   packets the bound demands for error sum 0.05 / exact need")
q0, d = 0.0055, 0.8
for eps in (0.0, 0.01, 0.05, 0.2, 1.0):
    q = q0 + eps * (1 - q0) * d
    k = kl(q0, q)
    need = math.log(1 / 0.1) / k if k else math.inf
    exact = next((n for n in range(1, 1000) if best_error(n, q0, q) <= 0.05), None) if k else math.inf
    for n in (10, 100, 500):
        e, b = best_error(n, q0, q), 0.5 * math.exp(-n * k)
        assert e >= b - 1e-12 and (eps > 0 or abs(e - 1) < 1e-9)
        print(f"{eps:<5} {n:>4}  {e:.4f}  {b:.4f}  {need:8.1f} / {exact}")
    assert exact is None or exact >= need

print("\nProposition 2: simulated pooled failure share vs the law (200,000 flows)")
rng = random.Random(1)
for p, d, s in ((0.5, 0.8, 1.0), (5 / 3, 0.8, 1.0), (4.0, 0.8, 1.0), (1.0, 0.8, 0.5), (4.0, 0.4, 1.0)):
    good = bad = 0.0
    for _ in range(200_000):
        good += 1
        for _ in range(int(p) + (rng.random() < p % 1)):
            if rng.random() < d:
                bad += s
            else:
                good += 1
    law = p * d * s / (1 + p * (1 - d) + p * d * s)
    print(f"p={p:.2f} d={d} s={s}: simulated {bad / (good + bad):.4f}, law {law:.4f}")
    assert abs(bad / (good + bad) - law) < 0.005

print("\nProposition 4: greedy vs best placement on 300 random small instances")


def cost(paths, chosen):
    t = 0
    for p in paths:
        cuts = sorted({1, len(p) - 1} | {i for i in range(1, len(p) - 1) if p[i] in chosen})
        t += sum((b - a) ** 2 for a, b in zip(cuts, cuts[1:]))
    return t


worst = 1.0
for _ in range(300):
    paths = [tuple(rng.sample(range(9), rng.randint(3, 7))) for _ in range(5)]
    ases = sorted({a for p in paths for a in p[1:-1]})
    n = rng.randint(1, 3)
    none = cost(paths, ())
    best = none - min(cost(paths, c) for c in itertools.combinations(ases, min(n, len(ases))))
    if best:
        worst = min(worst, (none - cost(paths, greedy_receipts(paths, n))) / best)
print(f"worst ratio greedy / optimum: {worst:.3f} (guarantee {1 - 1 / math.e:.3f})")
assert worst >= 1 - 1 / math.e

print("\nTheorem 5: worst drop rule on 2,000 random pairs of view laws obeys h_A >= e^-eps (h_N - delta)")
rng = random.Random(5)
gap = math.inf
for _ in range(2000):
    pa, pn = ([x / sum(v) for x in v] for v in ([rng.random() + 0.02 for _ in range(6)] for _ in range(2)))
    eps = rng.choice((0.0, 0.2, 0.5))
    delta = sum(max(0.0, n - math.exp(eps) * a) for a, n in zip(pa, pn))
    for f in itertools.product((0.0, 0.8), repeat=6):  # extreme rules are enough: the bound is linear in f
        ha, hn = sum(a * x for a, x in zip(pa, f)), sum(n * x for n, x in zip(pn, f))
        gap = min(gap, ha - math.exp(-eps) * (hn - delta))
assert gap >= -1e-12
print(f"smallest margin {gap:.2e}")

print("\nProposition 6: flows before the first deviation, simulated vs (1 - r)/r")
for r in (0.1, 0.5, 0.9):
    tot = 0
    for _ in range(100_000):
        while rng.random() >= r:
            tot += 1
    print(f"r={r}: {tot / 100_000:.3f} vs {(1 - r) / r:.3f}")
    assert abs(tot / 100_000 - (1 - r) / r) < 0.1

print("\nTheorem 7: k of n sources silent at random, worst case (half the sources dropped always, half never)")
n, h = 112, [1.0] * 56 + [0.0] * 56
for k in (10, 37, 75):
    means = [sum(rng.sample(h, k)) / k for _ in range(50_000)]
    for t in (0.1, 0.2):
        freq, bound = sum(x <= 0.5 - t for x in means) / len(means), math.exp(-2 * k * t * t)
        print(f"k={k} t={t}: mean {sum(means) / len(means):.4f}, P(<= mean - t) {freq:.4f} <= {bound:.4f}")
        assert freq <= bound and abs(sum(means) / len(means) - 0.5) < 0.005
