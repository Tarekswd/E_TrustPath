# Pre-registration: nine follow-up ideas (H-E1 to H-E9)

Written 2026-12-28, before implementation and before any run of these grids, and committed first. Method as in
PREREG_ALLBAD.md: CAIDA subsample, 30 seeds per cell, paired by seed, two-sided sign-flip test, Holm correction within
each family, significant = adjusted p < 0.05. **Seeds 61-90, never used before in this repository.** Unless stated:
top-degree attackers, m in {5, 10} %, drop 0.8, adoption f = 0.5, local evidence. All new mechanisms are off by default,
and with them off the published runs must reproduce exactly. Every result is reported whichever way it falls.

**Not blind:** H-E1 follows an exploratory pilot of the same day (seeds 1-30 and 1-20, m = 5 %, scratch copy of the
simulator). In it, inferring attackers hid almost completely and bluffing helped against careless attackers only. H-E1
is therefore a confirmation on new seeds. No pilot was run for H-E2 to H-E9.

Metrics: AUC = `loc_auc` (adopters' combined evidence; shifted by placement, so compared with a placebo whose attackers
never drop), others = delivery of non-adopters, adopters = delivery of adopters.

## H-E1 Attackers can infer who adopted; bluffing makes them choose between hiding and harm
Attacker "infer": knows nobody's status at the start. Colluding attackers watch until epoch 10. For each source they
count the flows crossing them and the share that is not on the shortest candidate, and flag a source as adopter when it
deviated at least once and the share exceeds theta. From epoch 10 on they drop only flows of unflagged sources, still
updating the flags. Assumption: the attacker sees source, destination and path, and can compute the shortest candidate.
Bluffing: a non-adopter sends a flow on a uniformly random candidate with probability b.
Cells: theta in {0, 0.15, 0.3, 0.5} x b in {0, 0.2}; "always" with b in {0, 0.2}; adopter_aware; placebo (drop 0).
"always" also starts at epoch 10, so the arms differ only in who is dropped.
- (a) b = 0: AUC of infer (theta = 0) is below "always".
- (b) b = 0.2 raises others against theta = 0 and theta = 0.15.
- (c) b = 0: AUC at theta = 0.5 is above theta = 0 (being careful costs the attacker its cover).
- (d) two-sided: b = 0.2 vs 0 for others at theta = 0.3 and 0.5, and under "always" (the price of bluffing).

## H-E2 When adopters' evidence cannot identify the attacker
Theorem and proof in docs/THEORY.md: if the attacker treats adopters' flows exactly as an honest AS does, no test on
adopters' evidence beats guessing, whatever the path choices and sample size; if it slips on a share eps of them, the
evidence needed grows as 1 / KL. Checks: (i) numerical, exact binomial tests against the bound; (ii) in the simulator,
AUC of adopter_aware equals the placebo's: the 95 % interval of the paired difference lies within +/- 0.05.

## H-E3 Evidence dilution law (explains the failure of H-B1)
Adopters' real flows through an adopter-aware attacker succeed and dilute the pooled probe failures. With p probes per
flow, attribution share s and threshold tau, the expected pooled failure share is
  p d s / (1 + p (1 - d) + p d s), which reaches tau at p* = tau / (d s (1 - tau) - tau (1 - d)),
and never if that denominator is <= 0. Receipts everywhere (s = 1), pooled probes, conviction with 20 observations.
Cells (p): tau = 0.5, d = 0.8 (p* = 1.67): 0.5, 1, 2.5, 4. tau = 0.2, d = 0.8 (p* = 0.33): 0.1, 0.25, 0.5, 1.
tau = 0.5, d = 0.4 (never): 1, 4.
Metric: attackers convicted / attackers with at least 20 observations.
- (a) for each tau at d = 0.8, the convicted share at both p > p* cells exceeds both p < p* cells.
- (b) for d = 0.4 the convicted share is below 0.1. Levels are reported against the law. Noise at 20 observations can
  convict below p*, because the test is repeated every epoch; this is a known limit of the law, not a reason to adjust it.

## H-E4 Maximum undetected damage
An always-dropping attacker lowers its rate d to stay unconvicted. In the long run it stays under tau only if
d < d* = tau / (tau + s (1 - tau)); with receipts everywhere d* = tau. Cells: receipts everywhere, tau in {0.2, 0.5},
d / tau in {0.5, 0.8, 1.25, 1.6}, and a placebo (d = 0) per tau. Damage = placebo others - others.
- (a) damage at d = 0.8 tau exceeds damage at d = 1.6 tau (the greedy attacker is convicted and does less harm).
- (b) damage at 0.8 tau exceeds damage at 0.5 tau. False convictions are reported.

## H-E5 Receipts withheld by the attacker
Earlier results assume that a receipting AS never withholds. Here a malicious receipting AS withholds the receipt of
every packet it drops. The present blame rule stops before the next receipting AS, so it clears the withholder.
Fix "blame_silent": the first receipting AS that stays silent is a suspect too.
Cells: receipts at the top g in {0.05, 0.25, 1} x withhold {no, yes} x fix {no, yes}; always-dropping, conviction
tau = 0.5.
- (a) without the fix, withholding lowers true convictions. (b) under withholding, the fix raises true convictions.
- (c) two-sided: price of the fix when nobody withholds (true convictions). False convictions are reported.

## H-E6 Where to put a fixed number of receipts
"greedy": chooses receipting ASes one by one to minimise the expected number of suspects per failure over the shortest
candidates of 2,000 random AS pairs (planner's own random stream; it knows the topology, not the attackers or the
traffic). The objective is monotone submodular (proof in docs/THEORY.md), so greedy is within 1 - 1/e of the optimum.
Cells: budget g in {0.01, 0.02, 0.05} x placement {top, greedy} x attackers {top, random}; f = 1, drop 0.2, m = 5 %.
- (a) greedy gives fewer mean suspects per failed adopter flow than top. (b) greedy gives a higher AUC than top.

## H-E7 Receipts at measured security adopters
Deployment pattern: the ASes marked "safe" (signed + filtering) in Cloudflare's isbgpsafeyet operator list (MIT
licence, commit d432682, 2026-08-28), as a proxy for who deploys routing security. Partial and volunteer-reported: not a
census. Placements: rov; the same number at the top; the same number at random. Attackers {top, random}; f = 1,
drop 0.2, m = 5 %. Two-sided: AUC and mean suspects, rov - top and rov - random.

## H-E8 Does being avoided cost the attacker?
Transit T = measured flows whose first path crosses an attacker; D = measured flows dropped by attackers. Break-even
value v* = (T_placebo - T_attack) / D: transit flows lost per flow dropped. A rational attacker drops only if a dropped
flow is worth more than v* carried flows. Cells: f in {0.1, 0.25, 0.5, 0.75} x {always, adopter_aware, placebo}.
- (a) for "always", v* at f = 0.75 exceeds f = 0.1. (b) at f = 0.5 and 0.75, v* of adopter_aware is below "always".
Only avoidance is priced: no contracts, no price model, no removal after conviction.

## H-E9 Behave well first, attack later
Attackers forward everything until epoch 20, then always drop. 40 epochs, measured from epoch 20 in all arms, f = 1.
Cells: onset {0, 20} x forgetting {1, 0.9, 0.7} (both kinds of evidence) x evidence {local, shared}.
- (a) without forgetting, onset 20 lowers adopters' delivery vs onset 0. (b) under onset 20, forgetting 0.9 and 0.7
  raise it. Known idea in reputation systems; the question is only its size here.

## Families
One Holm family per hypothesis H-E1, H-E3 to H-E9. H-E2 is an equivalence check, reported with its interval.

## Deviations and additions
None: 4,620 runs as registered, 30 seeds in each of 154 cells, code of 2dac6f2 (later commits up to the end of the runs
changed documents and results only).

## Results (2026-12-28, results/stats_ideas.md, results/theory_checks.txt)
- **H-E1 supported (a, b, c).** Inferring attackers (theta = 0) lower the AUC from 0.98 to 0.54 (m = 5 %) and from 0.97
  to 0.43 (10 %). They are not invisible: the placebo has 0.20. The pilot note above ("almost completely") is too strong,
  because it read 0.5 as the no-attack level. Bluffing on 20 % of flows raises others by +0.159 / +0.267 at theta = 0 and
  +0.118 / +0.183 at theta = 0.15. (d) It helps little at 0.3 (+0.030 / +0.039) and costs 0.004 / 0.007 at 0.5 and
  0.012 / 0.016 under "always".
- **H-E2 supported.** AUC difference between adopter_aware and placebo: -0.0001 +/- 0.0068 and -0.0045 +/- 0.0055. The
  numerical checks of the bound pass.
- **H-E3 supported (a, b).** Convicted share 0 to 0.09 at p <= 0.6 p*, 0.97 to 1.00 above p*. At 0.75 p* chance convicts 0.37 to
  0.46, as warned. For d = 0.4 at most 0.05.
- **H-E4 (a) supported, (b) only at tau = 0.5** (+0.012 / +0.022; not significant at tau = 0.2). No false convictions.
- **H-E5 (a, b) supported.** Withholding removes every true conviction (9.0 and 17.1 to 17.5 -> 0) and convicts honest
  neighbours (0.6 and 1.1 per run). The fix restores 8.3 and 14.0 to 14.1, with 0.07 to 0.2 false. (c) Its price when
  nobody withholds: significant only at m = 10 %, g >= 0.25 (-0.5 convictions).
- **H-E6 (a) partly, (b) not supported.** Greedy names fewer suspects in 4 of 6 cells (by 0.03 to 0.11), but never has a
  significantly higher AUC, and a lower one in one cell (-0.011). Top-degree placement is good enough here.
- **H-E7.** Receipts at the measured adopters (about 45 ASes) beat random ones clearly (AUC +0.085 / +0.050) and trail the
  same number at the top only with top attackers (-0.030; random attackers -0.001, n.s.).
- **H-E8 supported (a, b).** v* of an always-dropping attacker rises with adoption from 0.034 to 0.260 (5 %) and 0.023 to
  0.166 (10 %), and is about 0 for the adopter-aware attacker. Avoidance alone is a weak deterrent.
- **H-E9 (a) supported; (b) supported in 7 of 8 comparisons** (not at m = 10 %, local evidence, 0.7). The late attack costs
  adopters 0.032 to 0.052. Forgetting recovers up to 0.039 with shared evidence, at most 0.004 with local evidence.
