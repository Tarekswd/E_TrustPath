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
