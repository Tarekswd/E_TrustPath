"""Figures for the TNSM paper, from the TrustPath result folders (read-only). Run from this folder:
    python make_figs.py
"""
import csv
import math
import re
import statistics as st
from collections import defaultdict
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

R = Path(__file__).resolve().parent.parent / "results"  # the repository's results/ folder
OUT = Path(__file__).resolve().parent / "figs"
OUT.mkdir(exist_ok=True)
plt.rcParams.update({"font.size": 8, "font.family": "serif", "axes.linewidth": 0.6})
T = {29: 2.045, 9: 2.262}
STYLE = {"local": ("#1f77b4", "o", "local"), "shared": ("#d62728", "s", "shared"),
         "agreement": ("#2ca02c", "^", "agreement")}


def ci(v):
    return T.get(len(v) - 1, 1.96) * st.stdev(v) / math.sqrt(len(v))


def fig_adoption():
    g = defaultdict(list)
    for r in csv.DictReader(open(R / "as-T1-30seeds" / "raw.csv", newline="")):
        d = float(r["delivery_adopters"]) - float(r["delivery_others"])
        if r["attacker"] == "always" and r["adopt_frac"] != "1.0" and not math.isnan(d):
            g[(r["mal_placement"], r["mal_frac"], r["policy"], float(r["adopt_frac"]))].append(d)
    fig, axes = plt.subplots(1, 2, figsize=(3.5, 1.75), sharey=True)
    for ax, place in zip(axes, ("top", "random")):
        for pol, (c, mk, lab) in STYLE.items():
            fs = sorted(f for (p, m, q, f) in g if p == place and m == "0.05" and q == pol)
            ys = [st.fmean(g[(place, "0.05", pol, f)]) for f in fs]
            es = [ci(g[(place, "0.05", pol, f)]) for f in fs]
            ax.errorbar(fs, ys, yerr=es, color=c, marker=mk, ms=3, lw=0.8, capsize=1.5, label=lab)
        ax.axhline(0, color="grey", lw=0.5, ls=":")
        ax.set_title(f"{place}-degree attackers" if place == "top" else "random attackers", fontsize=8)
        ax.set_xlabel("adoption fraction $f$")
    axes[0].set_ylabel("adopter gain (delivery)")
    axes[1].legend(fontsize=6, frameon=False, loc="upper right")
    fig.tight_layout(pad=0.3)
    fig.savefig(OUT / "adoption.pdf")


def fig_receipts():
    txt = (R / "hypothesis_t3.txt").read_text()
    sec = txt.split("## loc_auc_mle")[0]
    pat = re.compile(r"attackers (top|random)\s+always\s+drop=0\.2 \| receipts (top|random)\s*\| (.*)")
    fig, axes = plt.subplots(1, 2, figsize=(3.5, 1.75), sharey=True)
    for line in sec.splitlines():
        m = pat.match(line)
        if not m:
            continue
        att, rec, rest = m.groups()
        pts = [(float(a), float(b)) for a, b in re.findall(r"g=([\d.]+): ([\d.]+)", rest)]
        ax = axes[0 if att == "top" else 1]
        c, mk = ("#d62728", "s") if rec == "top" else ("#1f77b4", "o")
        xs = [max(x, 0.003) for x, _ in pts]  # log axis: g = 0 drawn at 0.003
        ax.plot(xs, [y for _, y in pts], color=c, marker=mk, ms=3, lw=0.8,
                label="receipts at top-degree ASes" if rec == "top" else "receipts at random ASes")
        ax.set_title(f"{att}-degree attackers" if att == "top" else "random attackers", fontsize=8)
    for ax in axes:
        ax.set_xscale("log")
        ax.set_xticks([0.003, 0.01, 0.05, 0.25, 1.0])
        ax.minorticks_off()
        ax.set_xticklabels(["0", "0.01", "0.05", "0.25", "1"])
        ax.set_xlabel("receipt fraction $g$")
    axes[0].set_ylabel("localisation AUC")
    h, lab = axes[0].get_legend_handles_labels()
    fig.legend(h, lab, fontsize=6, frameon=False, loc="upper center", ncol=2)
    fig.tight_layout(pad=0.3, rect=(0, 0, 1, 0.9))
    fig.savefig(OUT / "receipts.pdf")


def fig_t2():
    """Left: localisation AUC by attacker strategy vs a drop-0 placebo. Right: delivery, always vs adopter-aware."""
    t2 = list(csv.DictReader(open(R / "as-T2-30seeds" / "raw.csv", newline="")))
    auc = list(csv.DictReader(open(R / "as-AUC-10seeds" / "raw.csv", newline="")))
    sel = lambda rows, **w: [r for r in rows if all(r[k] == v for k, v in w.items())]  # noqa: E731
    base = dict(policy="local", adopt_frac="0.5")
    names = [("always", "always"), ("on_off", "on-off"), ("conflicting", "conflicting"), ("adopter_aware", "adopter-aware")]
    vals = [[float(r["loc_auc"]) for r in sel(t2, attacker=a, **base)] for a, _ in names]
    vals.append([float(r["loc_auc"]) for r in sel(auc, attacker="always", drop="0.0", mal_placement="top", **base)])
    labels = [n for _, n in names] + ["placebo"]
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(3.5, 1.8), gridspec_kw={"width_ratios": [1.8, 1]})
    cols = ["#7f7f7f"] * 3 + ["#d62728", "#1f77b4"]
    a1.bar(range(5), [st.fmean(v) for v in vals], yerr=[ci(v) for v in vals], color=cols, width=0.65, capsize=2,
           error_kw={"lw": 0.7})
    a1.set_xticks(range(5))
    a1.set_xticklabels(labels, fontsize=5.5, rotation=30, ha="right")
    a1.set_ylabel("localisation AUC")
    a1.axhline(0.5, color="grey", lw=0.5, ls=":")
    a1.set_ylim(0, 1.05)
    x = [0, 1]
    for off, grp, c, lab in ((-0.17, "delivery_adopters", "#2ca02c", "adopters"),
                             (0.17, "delivery_others", "#9467bd", "non-adopters")):
        v = [[float(r[grp]) for r in sel(t2, attacker=a, **base)] for a in ("always", "adopter_aware")]
        a2.bar([i + off for i in x], [st.fmean(z) for z in v], yerr=[ci(z) for z in v], width=0.34, color=c,
               label=lab, capsize=2, error_kw={"lw": 0.7})
    a2.set_xticks(x)
    a2.set_xticklabels(["always", "adopter-aware"], fontsize=5.5, rotation=30, ha="right")
    a2.set_ylim(0.7, 1.0)
    a2.set_ylabel("delivery")
    h, lab = a2.get_legend_handles_labels()
    fig.legend(h, lab, fontsize=5.5, frameon=False, loc="upper right", ncol=2)
    fig.tight_layout(pad=0.3, rect=(0, 0, 1, 0.92))
    fig.savefig(OUT / "adopter_aware.pdf")


def fig_model():
    """Schematic of the setting: candidate paths, attacker, receipting AS, adopter vs non-adopter choice."""
    fig, ax = plt.subplots(figsize=(3.5, 1.55))
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 4.3)
    ax.axis("off")
    pos = {"S": (0.6, 2.0), "D": (9.4, 2.0), "A": (3.2, 2.0), "B": (6.4, 2.0), "C": (3.2, 3.5), "E": (6.4, 3.5),
           "F": (3.2, 0.5), "G": (6.4, 0.5)}
    paths = [("S", "A", "B", "D"), ("S", "C", "E", "D"), ("S", "F", "G", "D")]
    for p, style in zip(paths, ("-", "-", "-")):
        for u, v in zip(p, p[1:]):
            ax.plot(*zip(pos[u], pos[v]), color="#bbbbbb", lw=1.0, ls=style, zorder=1)
    for u, v in zip(paths[1], paths[1][1:]):
        ax.plot(*zip(pos[u], pos[v]), color="#2ca02c", lw=2.0, zorder=2)
    for u, v in zip(paths[0], paths[0][1:]):
        ax.plot(*zip(pos[u], pos[v]), color="#9467bd", lw=1.4, ls="--", zorder=2)
    style = {"S": ("#ffffff", "src"), "D": ("#ffffff", "dst"), "A": ("#d62728", "X"), "B": ("#ffffff", ""),
             "C": ("#ffffff", ""), "E": ("#fdd49e", "R"), "F": ("#ffffff", ""), "G": ("#ffffff", "")}
    for k, (x, y) in pos.items():
        fc, t = style[k]
        ax.add_patch(plt.Circle((x, y), 0.36, fc=fc, ec="black", lw=0.7, zorder=3))
        ax.text(x, y, t, ha="center", va="center", fontsize=6, zorder=4,
                color="white" if k == "A" else "black")
    ax.text(4.8, 2.25, "shortest candidate", fontsize=5.5, ha="center", color="#9467bd")
    ax.text(4.8, 3.05, "adopter: learned trust", fontsize=5.5, ha="center", color="#2ca02c")
    ax.text(4.8, 0.72, "other candidates ($K$ = 8)", fontsize=5.5, ha="center", color="#777777")
    ax.text(3.2, 1.35, "attacker", fontsize=5.5, ha="center", color="#d62728")
    ax.text(6.4, 4.05, "receipting AS", fontsize=5.5, ha="center", color="#a0522d")
    fig.tight_layout(pad=0.1)
    fig.savefig(OUT / "model.pdf")


if __name__ == "__main__":
    fig_adoption()
    fig_receipts()
    fig_t2()
    fig_model()
    print("wrote", sorted(p.name for p in OUT.iterdir()))
