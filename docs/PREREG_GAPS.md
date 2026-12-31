# Pre-registration: consequences, chosen destinations, uneven traffic, and the share of silent adopters (grid Q)

Written 2026-12-31. It covers gaps found by another critical reading of paper_v2. 30 seeds per cell, paired by seed, two-sided sign-flip tests, Holm over all hypotheses of the grid, adjusted p < 0.05.
**New seeds 361-390**, with both m = 5 and 10 %. Common base and rules (`none`, `now`, `slow`) as in PREREG_ADAPTIVE.md (weighted attackers, natural sources, infer 0.3, drop 0.8). Results are reported whichever way they fall.

**What was seen before.** The options were written and unit-tested on a tiny topology before this file. No run on the CAIDA topology with any of the new options was made. The slow rule keeps its parameters.

## Q1: convicted attackers go on, and sources avoid them (`avoid`)
So far a convicted attacker stops. Here nobody can make it stop: it goes on and drops packets of *every* source with probability 0.8, since it has nothing left to hide. Convictions are public, and a share a of all sources, drawn at random regardless of
adoption, removes candidates that cross a convicted AS if another candidate is left. Attackers know the list and judge path choice against what is left. a in {0.5, 1}, compared with "stops" (a = 0 in the code, the model of the paper) x {now, slow}, and none.
- H-Q1: at a = 1 with `now`, the others' delivery exceeds that without defence.
- H-Q2: at a = 1 with `now`, it is below that with attackers that stop, since some sources have no way round.
- H-Q3: at a = 1, `now` convicts more honest ASes than with attackers that stop, since convicted attackers keep producing failures that are also blamed on their neighbours.
- H-Q4: at a = 1, `slow` convicts fewer honest ASes than `now`, since it takes failures that a convicted AS explains off the record of the others.
- H-Q5 (two-sided, no prediction): at a = 0.5 with `now`, others' delivery minus that without defence. Those who do not avoid are now hurt by attackers that spared some of them before.

## Q2: attackers that choose destinations (`victim_dests`)
Attackers drop only packets to a random share f of all ASes, in {0.1, 0.25, 0.5}, from sources that they do not spare. As in Proposition 4 (few victims), the pooled failure share at an attacker is about f times that of the full attack, whoever is
silent. With q = 0.8, `now` (0.2) should start to fail near f = 0.25 and `slow` (0.08) near f = 0.1. x {none, now, slow}.
- H-Q6: at f = 0.1, `slow` convicts more attackers than `now`. H-Q7: the same at f = 0.25.
- H-Q8: at f = 0.5, `now` gives the others a better delivery than no defence.
- Reported without a test: delivery of flows to the chosen destinations.

## Q3: how many of the adopters are silent (`silent`)
Half of the sources adopt; the silent share of them is 0.1, 0.25, 0.75, or 1 (0.5 is the default, in Q1), with `now`.
- H-Q9: more attackers are convicted at 1 than at 0.25. H-Q10: the others' delivery is higher at 1 than at 0.25.
- H-Q11 (two-sided, no prediction): the adopters' delivery, 1 minus 0.25. They lose avoidance, but more attackers are removed.

## Q4: uneven traffic (`skew`)
Sources send at rates that follow a Zipf law with exponent 1 in random order, so the largest sends about 18 % of all flows. x {none, now, slow}.
- H-Q12: `now` still gives the others a better delivery than no defence.
- H-Q13: `now` convicts fewer attackers than with even traffic, since the evidence rests on fewer sources.

23 cells x 2 values of m x 30 seeds = 1,380 runs.

## Results of grid Q (2026-12-31, results/stats_gaps.md; * = significant after Holm)
Values are for m = 5 % and 10 % where two are given.
- **H-Q1 failed**: if convicted attackers go on against everybody, avoidance alone gives the others nothing measurable (+0.000 and +0.004). H-Q2 confirmed*: 0.031 and 0.052 below attackers that stop.
- H-Q3 partly confirmed: +0.27 (n.s., p = 0.08) and +0.60* honest ASes. **H-Q4 failed**: `slow` lowers this by 0.13 and 0.30, not significant.
- H-Q5 (no prediction): if half of the sources avoid, the others lose 0.008 and 0.010 compared with no defence (n.s., p = 0.09 and 0.06).
- H-Q6 and H-Q7 confirmed*: against chosen destinations, `slow` convicts 1.1 and 1.6 instead of 0.3 and 0.6 at f = 0.1, 2.5 and 4.7 instead of 0.9 and 1.8 at 0.25. H-Q8 confirmed*, but small: +0.006 and +0.008.
- **H-Q9 and H-Q10 failed**: whether 10 % or all adopters are silent, 6.2-6.6 and 12.9-13.1 attackers are convicted. H-Q11*: the adopters lose 0.005 and 0.009 if all are silent.
- H-Q12 and H-Q13 confirmed*: with uneven traffic, 1.0 and 2.2 fewer attackers are convicted, but the others still gain 0.028 and 0.060.

## Follow-up: what silence adds, and why avoidance fails (grid U)
Written after the results of grid Q and before any run of grid U. **New seeds 391-420**, 30 per cell, same tests, Holm over all hypotheses of grid U.

**Why.** H-Q9 suggests that the *active* adopters supply much of the evidence against the threshold attacker (infer 0.3): they start as ordinary-looking sources, receipts are not marked, and the attacker spares them only after more than 30 % of
their flows left the shortest candidate. No earlier grid ran active adopters alone against this attacker with unmarked receipts. For trained attackers, grid M did: 0.3-1.0 convictions without silent adopters, 3.5-9.5 with. So we already know the
direction of H-U1. Nothing below was seen for infer 0.3 or infer 0.

**Cells.** Attackers {infer 0.3, infer 0, trained network `mlp_mix`} x {none, silent share 0, 0.5, 1}; avoided by all sources with convicted attackers that turn against everybody or go on as before (`retaliate`); attackers that always drop x {none, stops,
avoided by all}. 17 cells x 2 x 30 = 1,020 runs, rule `now`.
- H-U1: trained attacker: silent share 0.5 convicts more than 0. H-U2: it gives the others a better delivery than 0.
- H-U3: infer 0: silent share 0.5 convicts more than 0.
- H-U4 (two-sided, no prediction): infer 0.3: convictions, silent share 0.5 minus 0. H-U5 (two-sided): the same for others' delivery.
- H-U6 (two-sided): trained attacker: others' delivery, silent share 1 minus 0.5.
- H-U7: infer 0.3, avoided by all, attackers go on as before: others' delivery above no defence.
- H-U8: attackers that always drop, avoided by all: others' delivery above no defence.
Whatever H-U4 and H-U5 show goes into the main text, next to Table 1.

## Results of grid U (2026-12-31, results/stats_silence.md; * = significant after Holm)
Values are for m = 5 % and 10 %.
- H-U1 and H-U2 confirmed*: against the trained attacker, half silence adds 4.2 and 10.3 convictions (0.1 and 0.1 without it) and 0.018 and 0.046 of the others' delivery.
- **H-U3 failed, and the opposite holds at 10 %**: at infer 0, half silence convicts 0.3 (n.s.) and 1.8* attackers fewer than active adopters alone. The others' delivery is the same.
- H-U4: at infer 0.3, +0.6 and +1.0 convictions, n.s. H-U5: others' delivery +0.006 (n.s., p = 0.08) and +0.011*. **So the advantage over marked systems in Table 1 comes mostly from the missing mark, not from silence.** The paper now says this in the
  abstract, the results, and the conclusion.
- H-U6: all silent instead of half: +0.006 (n.s., p = 0.08) and +0.012*.
- H-U7 confirmed*: +0.013 and +0.020 if the avoided attackers go on as before. H-U8 confirmed*: +0.026 and +0.041.
- Why avoidance is weak: 7.9 and 14.8 % of the adopters' flows have no candidate without an attacker.
