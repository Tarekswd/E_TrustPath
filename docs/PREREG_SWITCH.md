# Pre-registration: per-AS trust versus simple path switching (H-D1 to H-D4)

Written 2026-12-28, before implementation and before any run, and committed first. Method as in PREREG_ALLBAD.md:
CAIDA subsample, 30 seeds per cell, paired by seed, two-sided sign-flip test, Holm correction within each family,
significant = adjusted p < 0.05. Local evidence unless stated, attackers always drop with probability 0.8.

## Why
Feedback Based Routing (Zhu et al. 2003) and Wendlandt et al. (HotNets 2006) already choose paths by observed delivery,
without scoring individual ASes. If that does as well as per-AS trust, the simpler design is better. No earlier
experiment in this repository tests this.

## Two fairness problems in the existing setup, fixed for every arm
1. Destinations are uniform over all ASes, so a source almost never sees the same path twice and a path-level memory
   cannot learn. New parameter `dests` D: each source talks to D fixed random destinations (0 = uniform, as before).
   Each source sends about 60 flows, so D = 10 gives about 6 flows per destination and D = 3 about 20.
2. Path switching reacts to a failure by trying another path at once. New parameter `retries` r: the total number of
   attempts per flow, for every arm. After a failure the arm chooses again among the candidates not yet tried (all of
   them again once every candidate was tried). Delivery counts a flow that arrives within r attempts.

## Arms (chooser)
- shortest: stateless; attempts in order of length. With r = 1 this is a non-adopter.
- sticky: path switching. Prefers paths that never failed or worked again since; otherwise the least recently failed.
- path: same Beta score and cost as trust, but one score per whole path instead of per AS. Isolates granularity.
- trust: per-AS trust, local evidence. trust-shared: pooled evidence.
- oracle: knows the attackers.
These are abstractions of the 2003/2006 ideas, not reimplementations of those systems.

## Grid D
Full adoption; 5 % and 10 % top-degree attackers and 5 % random attackers; D in {0, 10, 3}; r in {1, 3}; six arms.
3 x 3 x 2 x 6 = 108 cells, 3,240 runs.

## Hypotheses (top-degree attackers, 5 % and 10 %; random placement is reported outside the families)
- H-D1: with uniform destinations and r = 1, trust delivers more than path and more than sticky.
- H-D2: the advantage of trust over sticky and over path is smaller at D = 3 than at D = 0 (r = 1).
- H-D3 (two-sided, no prediction): delivery of trust versus shortest, sticky and path with r = 3, at every D.
- H-D4: with r = 3, trust needs fewer attempts per flow than shortest, sticky and path, at every D.

## Decision rule, fixed now
If with r = 3 trust is not better than the best path-level arm by at least 0.01 in delivery at D = 10 and D = 3, the
paper and report must say that per-AS trust does not improve delivery over simple switching when senders can retry, and
describe any remaining benefit as fewer attempts only. Results are reported whichever way they fall.

## Deviations and additions
(none yet)
