# Pre-registration: when every candidate path is bad (H-A1 to H-A5)

Written 2026-12-14, before any of these runs, and committed before the grid is started. Same method as the paper:
AS-level simulator (`trustpath/assim.py`), CAIDA subsample (300 transit, 1000 stubs), 30 seeds per cell, paired by
seed, two-sided sign-flip randomisation test (20,000 assignments), Holm correction within each hypothesis family,
significant = adjusted p < 0.05. Unless stated otherwise: full adoption (f = 1), local policy, attacker "always",
drop 0.8, top placement, m in {5, 10} % (the settings where the baselines show the ceiling: the oracle stays at
0.849 and 0.752 because no candidate avoids every attacker).

Every new mechanism is behind a setting that is off by default; with all of them off the simulator must reproduce
the published runs exactly (checked: as-B seed 1, delivery_adopters 0.9009851394222742).

New metric, motivated by the question: **allbad** = flows for which no candidate path (over all candidates the
source can use, including replicas) avoids every attacker. `delivery_allbad_adopters` = adopters' delivery on those
flows; `allbad_share` = their share of adopters' flows.

## H-A1 More candidate paths
K in {8, 16, 32}. Prediction: the oracle ceiling and learned-trust delivery both increase with K (K = 16 and 32 vs
K = 8), and allbad_share decreases. Two-sided tests; direction predicted. Note: grid S already varied K in
{4, 8, 16} at f in {0.5, 1}; H-A1 adds K = 32 and the oracle and allbad measurements.

## H-A2 Redundant sending
Adopters send n shards on the n best mutually node-disjoint candidates (cyclically re-used if fewer exist); the flow
is delivered if at least k shards arrive. Cells (n, k): (1, 1) single path, (2, 1) and (3, 1) copies, (4, 2) and
(6, 3) erasure coding. Overhead n / k. Predictions: (2, 1) > (1, 1) and (3, 1) > (2, 1) in adopters' delivery.
At equal overhead 2, (2, 1) vs (4, 2) vs (6, 3): no direction predicted (two-sided). Reported for every cell: delivery,
delivery_allbad_adopters, overhead.

## H-A3 Server replicas
Each destination has R replica ASes (itself plus R - 1 others fixed per destination and seed). Adopters choose by
trust among the candidates to every replica; non-adopters take the shortest candidate over all replicas (anycast).
R in {1, 2, 4}, adoption f in {0.5, 1.0}. Predictions: adopters' delivery and the oracle ceiling increase with R;
allbad_share decreases. The adopter gain at f = 0.5 is tested two-sided (replicas also help non-adopters).

## H-A4 Proving misbehaviour (accountability)
Receipts at g in {0.05, 0.25} of ASes, top placement. At the end of every epoch, pooled receipt-narrowed evidence of
the adopters is checked: an AS with at least M = 20 observations and observed failure share >= tau = 0.5 is
convicted; a convicted attacker stops dropping from the next epoch on (its operator fixes it or its neighbours
de-peer it). Convictions are permanent. Compared with the same cell without conviction.
Predictions: (a) non-adopters' delivery at f = 0.5 increases with conviction (accountability helps everyone, unlike
avoidance); (b) with the adopter-aware attacker no attacker is convicted, because adopters never see it drop (as in
H-T2). Reported for every cell: true convictions, **false convictions (honest ASes convicted)**, epoch of first
conviction. False convictions are a result, not something to tune away: tau and M are fixed here.

## H-A5 Decoy packets
New attacker "budget": each malicious AS drops at most B = 5 packets per epoch (a stealth budget), each with
probability drop, in the order packets arrive. Each flow sends its real packet plus d decoys (d in {0, 1, 3}) on the
same path, in random order; decoys are indistinguishable from data to the attacker and are not used as evidence.
Predictions: (a) against "budget", adopters' real delivery increases with d; (b) against "always" (control), d has no
effect (every packet is dropped with the same probability). Overhead 1 + d reported.

## Families for Holm correction
H-A1, H-A2, H-A3, H-A4, H-A5 are separate families. Any change to cells, parameters or tests after the first run is
recorded in this file with its reason.

## Deviations and additions (after the grid A runs, 2026-12-14)
- Grid A was run exactly as above (as-A-30seeds, 2,040 runs); no cell, parameter or test was changed.
- EXPLORATORY grid A0, added after seeing grid A: H-A4 showed the same conviction effect at g = 0.05 and
  g = 0.25, so A0 repeats the H-A4 cells with g = 0 (no receipts) to ask whether receipts are needed at all. Its
  results are reported as exploratory and are not part of any pre-registered family.
