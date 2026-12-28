# Pre-registration: attackers that combine their tricks (H-F1 to H-F5)

Written 2026-12-28, after H-E1..H-E9 and before any run of this grid, and committed first. Method as in
PREREG_IDEAS.md: 30 seeds per cell, paired by seed, two-sided sign-flip test, Holm correction, adjusted p < 0.05.
**Seeds 91-120, never used before.** No pilot. The simulator is not changed; only the grid and its analysis are new.

## Setting
Top-degree attackers, m in {5, 10} %, f = 0.5, local evidence, attackers start at epoch 10.
Defence, always on: receipts at the top 5 % of ASes, silent receipting ASes suspected (blame_silent), disguised probes
(0.5 per adopter flow) judged apart, conviction after 20 observations. Two choices: threshold tau in {0.5, 0.2} and
bluffing b in {0, 0.2}.
Attackers, against each of the four defences:
- infer adopters with theta in {0, 0.3} x withhold {no, yes} x drop rate d in {0.4, 0.6, 0.8} (12 arms). "Combined" means
  infer + withhold;
- always-dropping with d = 0.8, honest receipts; placebo (d = 0).
Reference without any defence (no receipts, probes, conviction or bluffing): always and infer (theta = 0), d = 0.8.
2 x (4 x 14 + 2) = 116 cells, 3,480 runs.

## Prediction from docs/THEORY.md
Judged apart, an attacker is safe in the long run while d < tau / (tau + s (1 - tau)). With honest receipts next to it
s = 1, so the limit is tau. An attacker that withholds shares the blame with the AS before it, so s = 1/2 where that AS
receipts too: the limit rises from 0.5 to 0.67 at tau = 0.5, and from 0.2 to 0.33 at tau = 0.2.

## Hypotheses (theta = 0 and b = 0 unless stated)
- H-F1: tau = 0.5, d = 0.6: withholding lowers true convictions.
- H-F2: tau = 0.5: the combined attacker with d = 0.6 leaves non-adopters with lower delivery than infer alone with d = 0.8.
- H-F3: tau = 0.2 instead of 0.5 raises non-adopters' delivery against the combined attacker, for d = 0.4 and d = 0.6.
- H-F4 (two-sided): false convictions at tau = 0.2 minus tau = 0.5, combined attacker, d = 0.6 and 0.8. A withholding
  attacker pushes blame on its honest neighbour, so a low threshold may convict it.
- H-F5 (two-sided): bluffing (b = 0.2 vs 0) at tau = 0.2 against the combined attacker with d = 0.6, theta = 0 and 0.3:
  non-adopters' delivery.
Descriptive: for each defence, the attacker arm that leaves non-adopters with the lowest mean delivery (worst case).
All five hypotheses form one Holm family. Results are reported whichever way they fall.

## Deviations and additions
(none yet)
