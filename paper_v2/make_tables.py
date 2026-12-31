"""The two large tables of the paper, from ../results (read-only), printed as LaTeX rows to paste into main.tex.
    python make_tables.py
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "experiments"))
from run_as import ATTACKS, CHANGES, SYSTEMS  # noqa: E402
from stats_as import by_seed, load  # noqa: E402
from stats_realism import PLACE, at  # noqa: E402

DO, DA, ALL, C, F = "delivery_others", "delivery_adopters", "delivery_all", "convicted_true", "convicted_false"
SHOWN = (("none", "none"), ("switching", r"path switching~\cite{acr}"), ("stealth probing", r"stealth probing~\cite{stealth}"),
         ("requested 5 %", r"requested, top 5\,\%"), ("requested 100 %", r"requested, all ASes~\cite{faultprints,securefl}"),
         ("transit", r"transit receipts only~\cite{vpm}"), ("silent", "silent adopters (ours)"), ("probes", "disguised probes (ours)"),
         ("silent + transit", "silent + transit (ours)"))


def cell(rows, where, metric, digits):
    v = [x for x in by_seed(rows, where, metric).values() if x == x]
    if not v:
        return "---"
    assert len(v) == 30, (where, metric, len(v))
    return f"{sum(v) / 30:.{digits}f}"


def systems():
    out = []
    for g, name in (("CW", "Attackers drawn in proportion to customer degree"), ("CT", "Attackers at the highest degrees")):
        rows = load(HERE.parent / f"results/as-{g}-30seeds/raw.csv")
        out.append(rf"\multicolumn{{9}}{{@{{}}l}}{{\emph{{{name}}}}} \\")
        for s, label in SHOWN:
            def w(a):
                return at(0.1, dict(mal_placement=PLACE[g]), SYSTEMS[s], ATTACKS[a])  # noqa: B023
            a, i = w("always"), w("infer 0.3")
            out.append(" & ".join([label, cell(rows, a, C, 1), cell(rows, a, F, 1), cell(rows, a, DO, 3), cell(rows, i, C, 1), cell(rows, i, F, 1),
                                   cell(rows, i, DO, 3), cell(rows, i, DA, 3), cell(rows, i, ALL, 3)]) + r" \\")
        out.append(r"\midrule" if g == "CW" else r"\bottomrule")
    print("\n".join(out))


def robustness():
    label = {"natural 0": "non-adopters never deviate", "natural 0.5": "non-adopters deviate often", "congestion": "bursts of congestion", "links down": "links fail",
             "term 5": "convictions expire", "enforce 0.5": "half of convictions ignored", "exposed 0.25": r"25\,\% of silent known", "exposed 0.5": r"50\,\% of silent known",
             "top placement": "highest-degree attackers"}
    both = [r for g in ("CW", "R") for r in load(HERE.parent / f"results/as-{g}-30seeds/raw.csv")]
    cases = [("base case", both, {})] + [(label[c], both, q) for c, q in CHANGES.items()]
    cases += [(f"topology of {y}", load(HERE.parent / f"results/as-RS-{y}0101-30seeds/raw.csv"), dict(snapshot=f"{y}0101")) for y in (2021, 2024)]
    cases += [("all 81,130 ASes", load(HERE.parent / "results/as-FULL3-30seeds/raw.csv"), dict(mal_count=14))]
    out = []
    for name, rows, q in cases:
        def v(s, metric, digits):
            return "---" if s == "probes" and "exposed" in q else cell(rows, at(0.05, SYSTEMS[s], ATTACKS["infer 0.3"], q), metric, digits)  # noqa: B023
        no = cell(rows, at(0.05, SYSTEMS["none"], ATTACKS["infer 0.3"], {} if "exposed" in q else q), DO, 3)
        out.append(" & ".join([name, no, v("silent", DO, 3), v("silent", C, 1), v("silent", F, 2), v("probes", DO, 3), v("probes", C, 1)]) + r" \\")
    print("\n".join(out))


if __name__ == "__main__":
    systems()
    robustness()
