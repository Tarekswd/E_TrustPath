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

# Second follow-up: detect the change instead of counting everything (H-I1 to H-I6)

Written 2026-12-28, after the results of F2 and before implementation and any run of this grid, and committed first. **New seeds
151-180**, grid name F3. No pilot.

**Not a new idea.** Sequential change detection against attackers of reputation systems is known: Li and Wang, "Quickest
Attack Detection in Multi-Agent Reputation Systems", IEEE JSTSP 2014 (doi 10.1109/JSTSP.2014.2309943), and a Bernoulli CUSUM for
trust fraud in rating networks, Butt, arXiv 2606.05090 (preprint). The question here is only whether it repairs the quiet-phase
weakness of this conviction rule, with disguised probes, shared blame and partial deployment.

## Detector
New parameter `cusum_h` (0 = off = as before). When on, it replaces the cumulative test on the judged-apart probe table. For
each transit AS and each probe that yields evidence about it, with success weight a and blame weight b,
S = max(0, S + b (1 - k) - a k). The AS is convicted at the end of an epoch once S has reached h and it has at least 20 probe
observations, the same minimum as before. The reference value k is the threshold tau, so both tests have the same long-run limit
on the failure share and differ only in what a good past is worth. h = 10 (1 - k), that is ten fully blamed failures in a
row: h = 5 for k = 0.5 and h = 8 for k = 0.2. Fixed by this rule, not tuned. The other conviction test, on ordinary traffic, is unchanged.

Arithmetic. For independent full-weight outcomes with an honest failure share of 0.05, the chance that one excursion reaches h is at
most 2e-13 (k = 0.5) and 3e-10 (k = 0.2); at 0.15 it is 3e-8 and 5e-3. Expected probe observations to conviction after the
change, whatever the length of the quiet phase: d = 0.8 with honest receipts 17 (k = 0.5) and 13 (k = 0.2); withholding, blame
shared by two, d = 0.8: 50 and 29; d = 0.6: never and 50; d = 0.4: never and 200. The honest neighbour that shares the blame gets
the same drift on that path, so false convictions are a real risk.

## Grid
Defence as in grid F with b = 0. m in {5, 10} %. Detectors: cumulative tau = 0.5; cumulative tau = 0.2; cumulative tau = 0.5 with
forgetting g = 0.9; CUSUM k = 0.5; CUSUM k = 0.2.
Attackers, start at epoch 10: always d = 0.8; combined (theta = 0, withholding) d = 0.8, 0.6, 0.4; on-off d = 0.8 (two epochs on,
two off, honest receipts); placebo (d = 0).
Control without a quiet phase (start at epoch 0): always and combined, d = 0.8, cumulative tau = 0.5 against CUSUM k = 0.5.
2 x (5 x 6 + 4) = 68 cells, 2,040 runs.

## Hypotheses (each for m = 5 % and 10 %; one Holm family; two-sided sign-flip tests)
- H-I1: k = tau = 0.5: CUSUM raises true convictions over the cumulative test, for always and combined, d = 0.8.
- H-I2: k = tau = 0.2: the same, for combined d = 0.6 and d = 0.4.
- H-I3: in the same four comparisons CUSUM raises non-adopters' delivery.
- H-I4 (two-sided): false convictions, CUSUM minus cumulative at 0.2, combined d = 0.8 and 0.6.
- H-I5 (two-sided): on-off attacker: true convictions, CUSUM minus cumulative, at 0.5 and at 0.2.
- H-I6 (two-sided): CUSUM k = 0.5 against forgetting g = 0.9, combined d = 0.8: non-adopters' delivery.
Descriptive: the control without a quiet phase (if CUSUM gains as much there, the gain is not about the quiet phase); false
convictions in the placebo; for each detector the worst attacker arm for non-adopters.
Results are reported whichever way they fall.

## Deviations and additions (second follow-up)
None: 2,040 runs, 30 seeds in each of 68 cells, code of 1e581d8.
Prior work found after the registration and before the results: Parhizkar et al., "Using Change Detection to Adapt to Dynamically
Changing Trustees", Canadian AI 2022 (doi 10.21428/594757db.760cf870), adds the Page-Hinkley test to a Beta reputation system
in place of forgetting, which is the same idea; Dromard et al., "Adaptive CUSUM Algorithm to Detect Malicious Behaviors in Wireless
Mesh Networks", 2014 (doi 10.1007/978-3-662-43862-6_3). The detector is therefore not claimed as new.

## Results of the second follow-up (2026-12-28, results/stats_change.md; m = 5 % / 10 %)
- **H-I1 supported.** At 0.5, CUSUM convicts more attackers: +3.8 / +6.0 (always), +3.4 / +5.6 (combined), d = 0.8.
- **H-I2 not supported; significant in the opposite direction.** At 0.2, CUSUM convicts fewer: -2.1 / -3.0 (d = 0.6),
  -3.0 / -4.8 (d = 0.4).
- **H-I3 split the same way.** Non-adopters' delivery: +0.058 / +0.075 and +0.057 / +0.074 at 0.5; -0.022 / -0.034 and
  -0.010 / -0.018 at 0.2, all significant.
- **H-I4:** 0.17 to 0.20 fewer false convictions per run, never significant.
- **H-I5:** on-off attackers are hardly ever convicted at 0.5 by either test (at most 0.07 per run). At 0.2, CUSUM convicts
  0.5 (n.s.) / 1.3 fewer.
- **H-I6:** CUSUM at 0.5 beats forgetting with g = 0.9: +0.030 / +0.042.
- **Control without a quiet phase:** no gain (always: identical; combined: 0.8 fewer convictions in both). The gain at 0.5 is
  thus about the quiet phase.
- No false convictions in the placebo with any detector.
- **Worst arm for non-adopters:** count 0.5: 0.807 / 0.695; forgetting: 0.834 / 0.728; CUSUM 0.5: 0.855 / 0.770; CUSUM 0.2:
  0.880 / 0.789; **count 0.2: 0.902 / 0.824**. Plain counting with a low threshold is the best of the five.
Likely reason for the loss at 0.2, not tested: counting can convict on 20 observations with a few failures, whereas CUSUM
always needs h = 8 units of net evidence. h was fixed by rule and not varied, so another h may do better.
