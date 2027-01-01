"""Grid W: repeats the runs in which certify convicted an honest AS without liars, and counts the attackers, not convicted at that time,
among the suspects of the failures left. Theorem 15 allows one.

    python experiments/why_false.py
"""
import csv
import math
import random
import sys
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


def main():
    assim.Ledger = Ledger
    bad_runs = {r["seed"] + r["mal_frac"] + r["receipt_frac"] + r["victim_dests"] + r["drop"] + r["victims"] + r["congest"]
                for r in csv.DictReader(open(ROOT / "results/as-W-30seeds/raw.csv", newline=""))
                if r["certify"] == "0.05" and r["certify_liars"] == "0" and r["liar_frac"] == "0.0" and int(r["convicted_false"]) > 0}
    for c in run_as.grid("W", range(1, 31)):
        if c.certify == 0.05 and not c.certify_liars and not c.liar_frac and "".join(
                str(v) for v in (c.seed, c.mal_frac, c.receipt_frac, c.victim_dests, c.drop, c.victims, c.congest)) in bad_runs:
            found.clear()
            assim.run(c)
            bad = attackers(c)
            for x, sets in found:
                if x not in bad:
                    print(f"seed {c.seed}, m {c.mal_frac}, receipts {c.receipt_frac}, destinations {c.victim_dests}: honest AS convicted on {len(sets)} failures, "
                          f"{len({y for s in sets for y in s} & bad)} attackers among their suspects")


if __name__ == "__main__":
    main()
