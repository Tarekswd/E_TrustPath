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
