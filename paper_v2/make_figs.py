"""Figures of the revised paper, from ../results (read-only). model.pdf and receipts.pdf come from ../paper/make_figs.py.
    python make_figs.py
"""
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "experiments"))
from run_as import ATTACKS, SYSTEMS  # noqa: E402
from stats_aim import AIM, BASE as AIMED, CERT  # noqa: E402
from stats_as import by_seed, describe, load  # noqa: E402
from stats_cover import BASE as COVER, J  # noqa: E402
from stats_ideas import convicted, p_star  # noqa: E402
from stats_realism import PLACE, at  # noqa: E402

plt.rcParams.update({"font.size": 8, "font.family": "serif", "axes.linewidth": 0.6})
R = HERE.parent / "results"


def m_ci(rows, where, metric):
    m, h, _, _ = describe(list(by_seed(rows, where, metric).values()))
    return m, h


def fig_infer():
    """Each attacker (one per flagging threshold) as a point: how visible it is vs. how much non-adopters receive."""
    rows = load(R / "as-E1-30seeds/raw.csv")
    fig, axes = plt.subplots(1, 2, figsize=(3.5, 1.9), sharey=True)
    for ax, m in zip(axes, ("0.05", "0.1")):
        for b, c, mk, lab in (("0.0", "#d62728", "s", "no bluffing"), ("0.2", "#1f77b4", "o", "20 % bluffing")):
            pts = [dict(attacker="infer", theta=t) for t in ("0.0", "0.15", "0.3", "0.5")] + [dict(attacker="always", drop="0.8")]
            xy = [(m_ci(rows, dict(w, mal_frac=m, bluff=b), "loc_auc")[0], *m_ci(rows, dict(w, mal_frac=m, bluff=b), "delivery_others")) for w in pts]
            ax.errorbar([x for x, _, _ in xy], [y for _, y, _ in xy], yerr=[e for _, _, e in xy], color=c, marker=mk, ms=3,
                        lw=0.8, capsize=1.5, label=lab)
        x0 = m_ci(rows, dict(mal_frac=m, attacker="always", drop="0.0"), "loc_auc")[0]
        ax.axvline(x0, color="grey", lw=0.6, ls=":")
        ax.text(x0 + 0.02, 0.655, "never\ndrops", fontsize=5.5, color="grey")
        ax.set_title(f"{float(m):.0%} attackers".replace("%", " %"), fontsize=8)
        ax.set_xlabel("localization AUC")
        ax.set_xlim(0.12, 1.03)
        ax.set_ylim(0.64, 1.0)
    axes[0].set_ylabel("non-adopters' delivery")
    h, lab = axes[0].get_legend_handles_labels()
    fig.legend(h, lab, fontsize=6, frameon=False, loc="upper center", ncol=2)
    fig.tight_layout(pad=0.3, rect=(0, 0, 1, 0.92))
    fig.savefig(HERE / "figs/infer.pdf")


def fig_dilution():
    rows = load(R / "as-E3-30seeds/raw.csv")
    fig, ax = plt.subplots(figsize=(3.5, 1.7))
    for tau, ps, c in (("0.5", ("0.5", "1.0", "2.5", "4.0"), "#d62728"), ("0.2", ("0.1", "0.25", "0.5", "1.0"), "#1f77b4")):
        for m, mk, ls in (("0.05", "s", "-"), ("0.1", "o", "--")):
            v = [m_ci(rows, dict(mal_frac=m, convict_tau=tau, drop="0.8", probes=p), convicted) for p in ps]
            ax.errorbar([float(p) / p_star(float(tau), 0.8) for p in ps], [a for a, _ in v], yerr=[e for _, e in v], color=c,
                        marker=mk, ls=ls, ms=3, lw=0.8, capsize=1.5, label=f"$\\tau$ = {tau}, {float(m):.0%}".replace("%", " %"))
    ax.axvline(1, color="grey", lw=0.6, ls=":")
    ax.set_xlabel("probes per flow / predicted threshold $p^*$")
    ax.set_ylabel("attackers convicted")
    ax.legend(fontsize=6, frameon=False, loc="lower right")
    fig.tight_layout(pad=0.3)
    fig.savefig(HERE / "figs/dilution.pdf")


def fig_systems():
    """Table II as dots: each system against attackers that drop from everybody and attackers that spare observers."""
    rows = load(R / "as-CW-30seeds/raw.csv")
    shown = (("none", "no defense"), ("stealth probing", "stealth probing"), ("requested 100 %", "requested, all ASes"),
             ("transit", "transit receipts"), ("silent", "silent adopters (ours)"), ("probes", "disguised probes (ours)"))
    fig, axes = plt.subplots(1, 2, figsize=(3.5, 1.9), sharey=True)
    for ax, metric, xlabel in zip(axes, ("convicted_true", "delivery_others"), ("attackers convicted", "others' delivery")):
        ends = []
        for a, c, mk, lab in (("always", "#1f77b4", "o", "drop from everybody"), ("infer 0.3", "#d62728", "s", "spare observers")):
            v = [m_ci(rows, at(0.1, dict(mal_placement=PLACE["CW"]), SYSTEMS[s], ATTACKS[a]), metric) for s, _ in shown]
            ax.errorbar([x for x, _ in v], range(len(v)), xerr=[e for _, e in v], color=c, marker=mk, ms=4, mec="white", mew=0.5, lw=0, elinewidth=0.8, label=lab, zorder=3)
            ends.append([x for x, _ in v])
        ax.hlines(range(len(shown)), *ends, color="0.75", lw=1.2, zorder=1)
        ax.set_xlabel(xlabel)
        ax.spines[["top", "right"]].set_visible(False)
    axes[0].set_yticks(range(len(shown)), [n for _, n in shown], fontsize=7)
    axes[0].invert_yaxis()
    h, lab = axes[0].get_legend_handles_labels()
    fig.legend(h, lab, fontsize=6.5, frameon=False, loc="upper center", ncol=2)
    fig.tight_layout(pad=0.3, rect=(0, 0, 1, 0.92))
    fig.savefig(HERE / "figs/systems.pdf")


def fig_price():
    """Convictions of the certified rule, with and without aiming: by J (grid J) and by what the attackers watch (grid X)."""
    cover, aimed = load(R / "as-J-30seeds/raw.csv"), load(R / "as-X-30seeds/raw.csv")
    cover = [r for r in cover if int(r["seed"]) <= 510]
    fig, axes = plt.subplots(1, 2, figsize=(3.5, 1.8), sharey=True)
    js = (1, 2, 3, 99)
    for a, c, mk, lab in (("suspects 3", "#1f77b4", "o", "aiming"), ("none", "#d62728", "s", "not aiming")):
        for ax, v in ((axes[0], [m_ci(cover, {**COVER, **J(j), "aim": "3" if a != "none" else "0", "mal_frac": "0.1"}, "convicted_true") for j in js]),
                      (axes[1], [m_ci(aimed, {**AIMED, **CERT, **AIM[a], "eyes": e, "mal_frac": "0.1"}, "convicted_true") for e in ("0", "10")])):
            ax.errorbar(range(len(v)), [x for x, _ in v], yerr=[e for _, e in v], color=c, marker=mk, ms=4, mec="white", mew=0.5, lw=1.2, elinewidth=0.8, label=lab)
    axes[0].set_xticks(range(4), ["1", "2", "3", "all"])
    axes[0].set_xlabel("co-suspects tolerated, $J$")
    axes[1].set_xticks(range(2), ["nothing", "more than 10\ndestinations"])
    axes[1].set_xlim(-0.4, 1.4)
    axes[1].set_xlabel("attackers watch for")
    axes[0].set_ylabel("attackers convicted")
    axes[0].set_ylim(0, None)
    for ax in axes:
        ax.spines[["top", "right"]].set_visible(False)
    h, lab = axes[0].get_legend_handles_labels()
    fig.legend(h, lab, fontsize=6.5, frameon=False, loc="upper center", ncol=2)
    fig.tight_layout(pad=0.3, rect=(0, 0, 1, 0.92))
    fig.savefig(HERE / "figs/price.pdf")


if __name__ == "__main__":
    fig_infer()
    fig_dilution()
    fig_systems()
    fig_price()
