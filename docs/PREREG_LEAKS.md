# Pre-registration: what gives a watcher away? (H-K1 to H-K8, real BGP data, SCION check)

Written 2026-12-30, before implementation and before any run, and committed first. Method as in PREREG_HIDDEN.md: 30 seeds per cell, paired by
seed, two-sided sign-flip tests, one Holm family, adjusted p < 0.05. **New seeds 211-240**, grid name K. No pilot. Theory: docs/THEORY.md, part 3.

Question: an adopter can give itself away through its path choices, through the convictions that its evidence causes, and through its reports.
How much does each leak, and what does it cost to close the leak?

## New mechanisms (off by default)
- Attacker `sleuth`: like `infer` (flags a source at its first path off the shortest candidate), and in addition treats convictions as test
  results. Colluding attackers know the defence, the number k of silent adopters, the receipting ASes, and every packet of every source that they
  forwarded or dropped. After each epoch they sample sets S of k unflagged sources by Markov chain Monte Carlo (32 chains, 400 swap proposals per
  epoch, warm start), where S is likely if it explains who was convicted when and who was not (each mismatch costs a factor 19). A source
  whose posterior probability of being silent exceeds 0.5 is spared.
- `test_share` g: each attacker drops only packets of its own random share g of the sources (active testing; 1 = all sources).
- Conviction policy: `convict_delay` D (enforced D epochs after the evidence suffices), `convict_batch` B (evidence judged only every B epochs),
  `quorum` q (at least q different adopters must hold evidence of a failure at the AS). A quorum stands for secret-shared reports of which only
  "threshold reached" becomes public; the cryptography is not implemented.
- `private` eps: every adopter flow follows trust with probability r, else the non-adopters' rule including bluffing, with r set per flow so that
  no single path choice changes the odds of being an adopter by more than e^eps (Theorem 10). Needs bluff > 0.

## Grid K
As grid H: top-degree attackers, m in {5, 10} %, f = 0.5, receipts at the top 5 %, tau = 0.2 after 20 observations, start at epoch 10, d = 0.8, receipts withheld.
- Part 1, silent 0.5: policies immediate, delay 5, batch 5, batch 10, quorum 5; attackers infer, sleuth g = 1, sleuth g = 0.5.
- Part 1b, silent 0.25: policies immediate, batch 5; same attackers.
- Part 2, bluff 0.2: private eps = 0.5, 1, 2, and silent 1 (the limit eps = 0); attackers infer, learned (trained as in grid H on seeds 1001-1010).
2 x (15 + 6 + 8) = 58 cells, 1,740 runs. Main new outcome: `sleuth_auc`, the probability that the attackers' posterior ranks a random silent
adopter above a random non-adopter, among unflagged sources, at the end of the run (0.5 = nothing learned).

## Hypotheses (each for m = 5 % and 10 %; silent 0.5 and sleuth g = 1 unless stated)
- H-K1: convictions leak: sleuth_auc under immediate conviction exceeds 0.5.
- H-K2: batch 10 lowers sleuth_auc against immediate.
- H-K3: quorum 5 lowers sleuth_auc against immediate.
- H-K4: active testing (g = 0.5) raises sleuth_auc against g = 1, immediate.
- H-K5: the leak does harm: non-adopters' delivery is lower against sleuth than against infer, immediate.
- H-K6: secrecy has a price: non-adopters' delivery under batch 10 is lower than under immediate, sleuth.
- H-K7: private choice pays: adopters' delivery with eps = 2 is higher than with silent 1, learned attacker.
- H-K8 (two-sided): non-adopters' delivery, eps = 2 minus silent 1, learned attacker.
Reported without tests: delay, batch 5, part 1b, false convictions, share of silent adopters and others spared.

## Real BGP data (descriptive, one test)
RIPE RIS announces two prefixes from AS12654 that differ in RPKI status: 93.175.146.0/24 (valid) and 93.175.147.0/24 (invalid). From the public RIPEstat `bgp-state`
call, weekly snapshots over the 12 weeks to 2026-12-28, 08:00 UTC. An observer who sees only public routes scores each AS by the share of snapshots
in which it is on some path to the valid prefix but on none to the invalid one. Labels: Cloudflare list, version of 2026-08-28, "safe" against
"unsafe"; "partially safe" is left out. ASes never seen on a valid path are unscored and counted.
- H-KR: the score ranks safe above unsafe ASes: AUC > 0.5, one-sided permutation test, p < 0.05.
This is an uncontrolled use of two prefixes. An AS can lack the invalid route because a neighbour filters it (Reuter et al. 2018), so
the score measures what an attacker could guess, not adoption.

## SCION check (feasibility, no hypothesis)
A local SCION topology with the released software: does a source that avoids an AS become visible to the AS it leaves and the one it joins, and can a source record
outcomes per path without changing its choice? If the software cannot be run here, that is reported.

Results are reported whichever way they fall.

## Results of grid K (2026-12-31, results/stats_leaks.md; * = significant after Holm; m = 5 % and 10 %)
- H-K1 confirmed*: sleuth_auc 0.66 and 0.70. H-K2 confirmed*: batch 10 lowers it by 0.07 and 0.05. **H-K3 not confirmed**: quorum 5, -0.02 and -0.00 (n.s.).
- **H-K4 failed**: active testing with g = 0.5 lowers the AUC, -0.05* and -0.04*, instead of raising it.
- **H-K5 failed**: the leak does no measurable harm to non-adopters, +0.0002 +/- 0.0021 and -0.0002 +/- 0.0028.
- H-K6 confirmed*: batch 10 costs 0.034 and 0.046 of delivery. H-K7 confirmed*: eps = 2 gives adopters +0.017 and +0.024. H-K8: -0.002 and -0.008 (n.s.).
- H-KR (real BGP data): AUC 0.574, p = 0.041, results/public_bgp.md. SCION check: results/scion_check.md.
