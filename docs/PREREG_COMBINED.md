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
None: 3,480 runs as registered, 30 seeds in each of 116 cells, code of 2e9a91e.

## Results (2026-12-28, results/stats_combined.md)
- **H-F1 not supported.** Withholding changes true convictions by -0.07 / -0.13 (n.s.). There was nothing left to lower: at
  tau = 0.5, d = 0.6 an attacker with honest receipts is convicted 0.3 / 0.4 times per run.
- **H-F2 not supported; significant in the opposite direction** (+0.037 / +0.058). At tau = 0.5 the defence hardly convicts
  anyone, so the attacker that drops more does more harm.
- **H-F3 supported** in all four comparisons: +0.022 / +0.030 (d = 0.4), +0.065 / +0.083 (d = 0.6).
- **H-F4:** 0.07 to 0.17 more false convictions per run at tau = 0.2, never significant. None occur with honest receipts
  or in the placebo.
- **H-F5:** bluffing helps at tau = 0.2: +0.064 / +0.138 (theta = 0), +0.014 / +0.014 (theta = 0.3).
- **Worst case for non-adopters:** 0.799 / 0.683 without defence; 0.80 to 0.81 / 0.69 at tau = 0.5; 0.902 / 0.809 at
  tau = 0.2; 0.917 / 0.851 at tau = 0.2 with bluffing. Placebo 0.98.

**Not foreseen:** at tau = 0.5 even the always-dropping attacker is convicted only 3.5 of 14 and 6.2 of 27 to 28 times, against
about 9 and 17 in H-E5. The difference is the start: here all attackers forward everything until epoch 10. The conviction
rule counts evidence since epoch 0, so the good record of the quiet phase dilutes the later drops.

# Follow-up: the quiet phase as a shield (H-G1 to H-G3)

Written after the results above and before implementation and any run of this grid, and committed first. **New seeds
121-150.** The hypotheses come from the grid F results; the seeds do not.

Arithmetic: with n0 quiet epochs and equal traffic, the judged-apart failure share after T epochs of dropping is
d T / (n0 + T). It reaches tau = 0.5 at T = n0 tau / (d - tau): 17 epochs for d = 0.8 and 50 for d = 0.6 (n0 = 10; 20 epochs
remain in a run). If the probe table keeps a share g of its evidence per epoch, old successes fade: with g = 0.9 the times
are about 7 and 14 epochs. Forgetting also shrinks the count, which must reach 20, so a small g can prevent convictions.

New parameter `probe_decay` g (1 = as before): multiplies the evidence of the judged-apart probe table once per epoch.
Defence as in grid F with tau = 0.5, b = 0. m in {5, 10} %. Cells: always-dropping, d = 0.8, starting at epoch 0 (g = 1);
and, starting at epoch 10, g in {1, 0.9, 0.8} x {always d = 0.8, combined theta = 0 d = 0.8, combined theta = 0 d = 0.6,
placebo}. 2 x 13 = 26 cells, 780 runs.
- H-G1: g = 1, always: starting at epoch 10 instead of 0 lowers true convictions.
- H-G2: g = 0.9 instead of 1 raises true convictions against the combined attacker, for d = 0.8 and d = 0.6.
- H-G3: the same comparison raises non-adopters' delivery.
g = 0.8 and false convictions are reported descriptively. One Holm family.

## Deviations and additions (follow-up)
The grid is called F2: the name G was taken by an earlier grid, noticed before any run of this one.
Otherwise none: 780 runs, 30 seeds in each of 26 cells, code of 4a6d40f.

## Results of the follow-up (2026-12-28, results/stats_quiet.md)
- **H-G1 supported.** Ten quiet epochs cut true convictions of an always-dropping attacker from 8.9 to 4.2 (m = 5 %) and from
  16.9 to 6.5 (10 %).
- **H-G2 supported for d = 0.6 only** (+1.7 / +2.9, from 0.2 / 0.4). For d = 0.8 the change is +0.2 / -0.5 (n.s.).
  Likely reason, not tested: forgetting also shrinks the count, so fewer attackers reach 20 observations.
- **H-G3 supported** in all four comparisons: others +0.029 / +0.028 (d = 0.8), +0.009 / +0.013 (d = 0.6). This is a small part
  of the loss: others stay at 0.82 / 0.73 against 0.98 in the placebo.
- g = 0.8 is worse than 0.9 in every attacked cell. No false convictions with forgetting.
Limit: a run ends 20 epochs after the attack starts. The quiet phase delays convictions; it need not prevent them for ever.
