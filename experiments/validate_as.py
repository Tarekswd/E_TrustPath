"""Sanity checks of the AS-level simulator, reported in the paper's validation paragraph.

    python experiments/validate_as.py [seeds=10] > results/validate_as.txt

1. Paths: on the CAIDA subsample, every candidate path of random (s, d) pairs is valley-free, loop-free, starts at s,
   ends at d, and at most K are kept.
2. No attackers: delivery matches the analytic expectation prod(1 - loss) over the shortest candidate (the
   non-adopters' choice), and trust-aware choice neither helps nor hurts adopters (gain ~ 0).
3. Placebo: top-degree "attackers" with drop = 0 give the same delivery as no attackers.
"""
import math
import random
import statistics as st
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from trustpath import astopo  # noqa: E402
from trustpath.assim import DATA, ASConfig, _topology, run  # noqa: E402


def ci(v):
    return 2.262 * st.stdev(v) / math.sqrt(len(v)) if len(v) == 10 else 1.96 * st.stdev(v) / math.sqrt(len(v))


def link_loss(seed, a, b):  # identical to assim.run's lazily drawn per-link loss
    return random.Random(f"{seed}-{min(a, b)}-{max(a, b)}").uniform(0.001, 0.01)


def check_paths(seed=1, pairs=3000, k=8):
    g, pf = _topology(str(DATA), 300, 1000, seed, k)
    nodes = [a for a in g.nodes if pf.up_segments(a)]
    rng = random.Random(seed)
    n_paths = bad = with2 = empty = 0
    for _ in range(pairs):
        s, d = rng.sample(nodes, 2)
        ps = pf.paths(s, d)
        empty += not ps
        with2 += len(ps) >= 2
        n_paths += len(ps)
        bad += sum(not (astopo.valley_free(g, p) and p[0] == s and p[-1] == d and len(set(p)) == len(p)) for p in ps)
        assert len(ps) <= k
    print(f"1. paths (seed {seed}, {pairs} random pairs): {n_paths} candidates, invalid {bad}, "
          f"pairs without a path {empty}, pairs with >= 2 candidates {with2 / pairs:.3f}, "
          f"mean candidates {n_paths / pairs:.2f}")
    return bad == 0


def expected_delivery(seed, samples=4000):
    """Analytic delivery of the shortest candidate with per-link loss only, averaged over random (s, d)."""
    g, pf = _topology(str(DATA), 300, 1000, seed, 8)
    nodes = [a for a in g.nodes if pf.up_segments(a)]
    rng = random.Random(seed + 10_000)
    vals = []
    while len(vals) < samples:
        s, d = rng.sample(nodes, 2)
        ps = pf.paths(s, d)
        if ps:
            vals.append(math.prod(1 - link_loss(seed, a, b) for a, b in zip(ps[0], ps[0][1:])))
    return st.fmean(vals)


def main(n=10):
    ok = check_paths()
    seeds = range(1, n + 1)
    none = [run(ASConfig(seed=s, mal_frac=0.0, adopt_frac=0.5)) for s in seeds]
    plac = [run(ASConfig(seed=s, mal_frac=0.05, mal_placement="top", drop=0.0, adopt_frac=0.5)) for s in seeds]
    exp = [expected_delivery(s) for s in seeds]
    oth = [r["delivery_others"] for r in none]
    gain = [r["delivery_adopters"] - r["delivery_others"] for r in none]
    diff = [p["delivery_all"] - r["delivery_all"] for p, r in zip(plac, none)]
    sim_exp = [o - e for o, e in zip(oth, exp)]
    print(f"2. no attackers ({n} seeds, f = 0.5): non-adopter delivery {st.fmean(oth):.4f} +/- {ci(oth):.4f}, "
          f"analytic {st.fmean(exp):.4f}; simulated - analytic {st.fmean(sim_exp):+.4f} +/- {ci(sim_exp):.4f}; "
          f"adopter gain {st.fmean(gain):+.4f} +/- {ci(gain):.4f}")
    print(f"3. placebo (top 5 %, drop 0) - no attackers, overall delivery: {st.fmean(diff):+.4f} +/- {ci(diff):.4f}")
    print("paths valid:", ok)


if __name__ == "__main__":
    main(*map(int, sys.argv[1:]))
