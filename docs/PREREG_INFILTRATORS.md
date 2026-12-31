# Pre-registration: infiltrators among the adopters (grid L)

Written 2026-12-31, before implementation and before any run of grid L, after grid V was read and while the other grids of PREREG_REALISM.md were running. It tests one of the limits of the model: attackers that join the
defence and report failures that did not happen. **New seeds 271-300.** Method as in PREREG_REALISM.md; same common base (weighted attackers, natural sources, infer 0.3), silent 0.5.

- `liar_frac` b: this share of all adopters, silent ones included, reports a drop at one of the five honest transit ASes with the most customers whenever its packet crosses one. A receipt of a later AS refutes the report, as in PREREG_NOVEL.md.
- New rule `median`: an AS is convicted only if, in addition to the pooled test, at least half of the reporters with evidence on it see a failure share of at least tau themselves. A minority of liars cannot reach this if honest reporters cross the same AS.

Grid L: b in {0, 0.1, 0.3} x rule {pooled, median} x receipts {free, none} x m in {5, 10} %; 24 cells, 720 runs.

Hypotheses (receipts none, where nothing refutes a lie; each for both m):
- H-L1: b = 0.3 raises false convictions under the pooled rule, against b = 0.
- H-L2: at b = 0.3 the median rule gives fewer false convictions than the pooled rule.
- H-L3 (two-sided, no prediction): at b = 0, true convictions, median minus pooled.
- H-L4 (two-sided): at b = 0.3, non-adopters' delivery, median minus pooled.
False convictions cost nothing in the simulator, so delivery does not show their harm; they are reported by number.

## Results (2026-12-31, results/stats_infiltrators.md; * = significant after Holm; m = 5 % and 10 %)
- H-L1 confirmed*: 30 % liars raise false convictions by 3.2 per run at both m (0.7 to 3.9, 0.8 to 4.0). 10 % liars already give 2.3 and 2.4.
- H-L2 confirmed*, but the rule is only a partial remedy: -1.4 and -1.1, leaving 2.6 and 3.0.
- H-L3 (no prediction): +0.03 and -0.37 true convictions without liars, n.s. H-L4*: the rule costs 0.002 and 0.006 of delivery.
- With receipts at the top 5 %, about a third of the lies are refuted; 3.1 and 3.2 false convictions remain at 30 % liars under the pooled rule.
