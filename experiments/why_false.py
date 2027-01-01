"""Grid W or X: repeats the runs in which certify convicted an honest AS with no more liars than it tolerates, and counts the attackers, not convicted at that time,
among the suspects of the failures left. Theorem 15 allows one.

    python experiments/why_false.py [W|X]
"""
import csv
import math
import random
import sys
from dataclasses import asdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "experiments")]
import run_as  # noqa: E402
from trustpath import assim, certify  # noqa: E402

found = []


class Ledger(certify.Ledger):
    def guilty(self, x, convicted):
        verdict = super().guilty(x, convicted)
        if verdict:
            found.append((x, [s for v in self.bad[x].values() for s in v if convicted.isdisjoint(s)]))
        return verdict


def attackers(c):
    """As run() draws them (weighted placement)."""
    g, pf = assim._topology(str(assim.DATA), c.n_transit, c.n_stubs, c.seed, c.k_paths)
    transit = [a for a in g.nodes if pf.up_segments(a) and g.customers[a] and a not in g.core]
    rng = random.Random(c.seed * 7919 + 15)
    key = {a: math.log(1 - rng.random()) / len(g.customers[a]) for a in transit}
    return set(sorted(transit, key=lambda a: (-key[a], a))[:round(c.mal_frac * len(transit))])


def main(grid="W"):
    assim.Ledger = Ledger
    bad_runs = [r for r in csv.DictReader(open(ROOT / f"results/as-{grid}-30seeds/raw.csv", newline=""))
                if r["certify"] == "0.05" and float(r["liar_frac"]) < 0.1 and int(r["convicted_false"]) > 0]
    for c in run_as.grid(grid, range(1, 31)):
        mine = {k: str(v) for k, v in asdict(c).items()}
        if any(all(mine[k] == r[k] for k in mine.keys() & r.keys()) for r in bad_runs):
            found.clear()
            assim.run(c)
            bad = attackers(c)
            more = f", drop {c.drop}, aim {c.aim} {c.aim_at}, eyes {c.eyes}, roam {c.roam}, L {c.certify_liars}, liars {c.liar_frac}" if grid == "X" else ""
            for x, sets in found:
                if x not in bad:
                    print(f"seed {c.seed}, m {c.mal_frac}, receipts {c.receipt_frac}, destinations {c.victim_dests}{more}: honest AS convicted on {len(sets)} failures, "
                          f"{len({y for s in sets for y in s} & bad)} attackers among their suspects", flush=True)


if __name__ == "__main__":
    main(*sys.argv[1:])
