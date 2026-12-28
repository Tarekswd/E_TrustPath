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
from stats_as import by_seed, describe, load  # noqa: E402
from stats_ideas import convicted, p_star  # noqa: E402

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


if __name__ == "__main__":
    fig_infer()
    fig_dilution()
