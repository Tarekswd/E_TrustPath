# Pre-registration: attackers that adapt to silent adopters, and a slower rule against them (grids P1 to P5)

Written 2026-12-31. It covers gaps found by rereading paper_v2 as a reviewer would. 30 seeds per cell, paired by seed, two-sided sign-flip tests, Holm within each grid's family, adjusted p < 0.05.
**New seeds 331-360**, with both m = 5 and 10 %. Common base as in PREREG_REALISM.md (weighted attackers, natural sources, infer 0.3, drop 0.8 unless stated). Results are reported whichever way they fall.

**What was seen before.** Pilots on the old seeds 1-5 (m = 10 %) showed that attackers that drop 20-30 % of the packets are hardly ever convicted by the present rule, and that the threshold 0.1 alone catches them but convicts honest
ASes under congestion. The parameters of the slow rule below were chosen among about 30 variants on these seeds, by replaying recorded evidence. No run on seeds 331-360 was made before this file was committed. The code of the new options was
written before this file, with unit tests on a tiny topology.

## The slow rule
In addition to the present rule ("now": failure share >= 0.2 after 20 observations), an AS is convicted if
- its failure share is at least 0.08 after 20 observations, **and** at least 6 separate epochs show a share of at least 0.08 each (`persist`, `tau_slow`). Congestion passes, an attacker stays.
- ASes are convicted one at a time, the highest share first. Failures that have a convicted AS among their suspects are then taken off the record of the others (`explain`). Greedy explanation of failures is known from fault localisation; only its use here is ours.

## Grid P1: patient attackers (2,100 runs)
Drop rate in {0.2, 0.3, 0.5, 0.8} x {none, now, slow} x congestion {0, 5 % of the AS-epochs}; no attack (drop 0) x {now, slow} x congestion; `explain` alone at drop 0.8; `pulse` = 4 (attackers drop in one of four epochs, so in 5 epochs in all, one
fewer than the slow rule wants to see); 30 % liars; no receipts.
- H-P1: at drop 0.2 and 0.3 without congestion, slow convicts more attackers than now.
- H-P2: at drop 0.3 and 0.8 without congestion, slow gives the others a better delivery than now.
- H-P3: with congestion and no attack, slow convicts on average fewer than 0.5 honest ASes per run (upper end of the 95 % interval of the mean; not a test).
- H-P4: with congestion at drop 0.8, `explain` alone convicts fewer honest ASes than now.
- H-P5 (two-sided, no prediction): pulse 4, true convictions, slow minus now.
- H-P6: with 30 % liars, slow convicts more honest ASes than now, since a lower threshold makes lying easier.

## Grid P2: attackers that frame honest ASes (360 runs)
Attackers know the paths and the receipting ASes. They pick the 5 honest transit ASes that share the largest part of their traffic with attackers inside one suspect segment (at least 10 source-destination pairs), and drop only where the blame
also falls on one of them (`scapegoats`). {none, now, slow} x receipts {free, none}. Compared with the same cells of P1 without framing.
- H-P7: without receipts, framing raises the false convictions of now. H-P8: receipts at the top 5 % of ASes lower them.
- H-P9: framing costs the attackers effect: without defence, the others receive more than under the ordinary attack.
- H-P10 (two-sided): false convictions under framing without receipts, slow minus now.

## Grid P3: a few chosen victims (660 runs)
Attackers drop only packets of v = 3, 15, or 45 random sources of 150 (`victims`). {evidence not used, now, solo}. `solo` 0.3: an AS is also convicted if a single silent adopter sees a failure share of 0.3 in 20 observations of its own, because
pooling with spared sources dilutes the evidence to about d v/n. The value 0.3 was chosen on seeds 1-5, where 0.5 was out of reach after ten clean epochs and 0.3 raised the convictions at v = 15 only from 1.0 to 1.6. Two more cells: solo with 0 and 30 % liars and no selection of victims.
- H-P11: at v = 15, solo convicts more attackers than now. H-P12: at v = 15 it raises the delivery of the victims that do not adopt.
- H-P13: with 30 % liars, solo convicts more honest ASes than without liars.
- No test at v = 3: with a quarter of the sources silent, no victim is silent in about 0.75^3 = 42 % of the runs. We report the mean.

## Grid P4: volunteers instead of a random draw (360 runs)
Theorem 2 needs a random set. Who adopts: a random half (as before), `cone`: a block of topological neighbours, or `irregular`: the half that leaves the shortest path most often by habit, which attackers of type infer tend to spare. Half of the
adopters are silent in all cases. Gain = others' delivery with evidence used minus not used, same sets.
- H-P14: the gain is smaller for irregular volunteers than for a random draw. H-P15: the gain is smaller for a cone than for a random draw.

## Grid P5: attackers that drop replies (360 runs)
The attackers forward all data and drop the replies on their way back over the same path, with probability 0.8, for the sources that they do not spare. A flow without a reply counts as failed. Receipts cover data only (`one-way`) or replies too
(`two-way`, about twice the receipts). {none, now, slow}.
- H-P16: with one-way receipts, now convicts fewer attackers than with two-way receipts. H-P17: with one-way receipts, it convicts more honest ASes.

## Real software
Independent of the grids: a check with the released SCION v0.15.2 as in results/scion_check.md, now with silent members. Several source hosts, some of them secretly members, send ordinary packets over two transit ASes; a relay at one of them drops
packets by source, but spares every host that changed its path. We check whether the records of the silent hosts alone name the transit AS, and whether those of active hosts do not. No hypothesis test; one machine, few runs.

## Results (2026-12-31, results/stats_adaptive.md; * = significant after Holm)
Values are for m = 5 % and 10 % where two are given.
- **H-P1 confirmed***: at drop 0.2 the slow rule convicts 2.3 and 4.5 attackers instead of 0.1 and 0.2, at 0.3 4.1 and 7.5 instead of 1.3 and 1.4. **H-P2 confirmed***: others' delivery +0.008 and +0.013 at drop 0.3, +0.007 and +0.006 at 0.8.
- H-P3 holds: with congestion and no attack, slow convicts 0.17 +/- 0.14 honest ASes per run (now: 0.07 +/- 0.10), without congestion none.
- **H-P4 failed**: `explain` alone does not lower false convictions measurably (-0.03 and -0.07, n.s.). Its use is with the low threshold; that combination without `explain` was seen only in the pilot.
- H-P5 (no prediction)*: against pulses, slow convicts 0.9 and 2.4 instead of 0.1 and 0.2, but the others' delivery hardly changes. H-P6 confirmed*: with 30 % liars, +0.37 and +0.40 false convictions.
- **H-P7 and H-P8 failed**: framing does not raise false convictions (0.2 and 0.4 without receipts), and receipts do not lower them significantly. H-P9 confirmed*: framing costs the attackers nearly all effect (others 0.975 and 0.973 without defence,
  instead of 0.904 and 0.847), because few packets cross an attacker and a suitable scapegoat; it also protects them, as at most 0.8 are convicted. H-P10: no significant difference.
- H-P11 half confirmed: solo +0.2 (n.s.) and +0.4* attackers at v = 15. **H-P12 failed**: no significant gain for the victims (+0.004 each). H-P13 confirmed*: liars, +2.6 and +2.9 false convictions. The rule is not worth its price.
  At v = 3, 0.1 and 0.3 attackers are convicted: the defence does not protect a few chosen victims.
- **H-P14 failed**: irregular volunteers do not lower the others' gain (+0.003, n.s.), although attackers drop far fewer of their packets than of others' (0.36 against 0.80 at 10 %). H-P15 half confirmed: a cone lowers the gain by 0.015* at 10 %, not
  significantly at 5 % (-0.003).
- H-P16 and H-P17 confirmed*: if attackers drop replies and receipts cover data only, 5.9 and 11.8 instead of 7.1 and 14.2 attackers are convicted, and 2.3 and 4.1 instead of 0.1 and 0.7 honest ASes. Receipts must cover replies.
- Real software: see results/scion_check.md. Silent hosts named the right AS in all three runs. **Active hosts did too**, against our expectation: they kept using the bad path long enough to collect evidence.
