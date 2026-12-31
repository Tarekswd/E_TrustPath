# Pre-registration: delay, more observation on the full graph, and rules against lying members (grids Y, Z, L2)

Written 2026-12-31, before implementation and before any run. It covers what paper_v2 states as untested or only suggests. 30 seeds per cell, paired by seed, two-sided sign-flip tests, Holm within each
family, adjusted p < 0.05. **New seeds 301-330.** Seeds 1-3 are used only to find programming errors and to measure run time. Common base as in PREREG_REALISM.md (weighted attackers, natural sources, infer 0.3).
Results are reported whichever way they fall.

## Grid Y: attackers that delay instead of dropping
- `delay` D > 0: an attacker holds a packet back by D instead of dropping it, with the same probability 0.8. Each link adds a random queueing delay, exponential with mean 1, so D is in units of the mean queueing delay of a link.
- A flow over h links is late if its total delay exceeds the 99 % quantile of h such delays. Late or lost flows count as failed: "delivery" in grid Y means delivered on time. About 1 % of the flows are late without attackers.
- Evidence: receipting ASes sign arrival times. A late flow is blamed on the stretch between receipting ASes (or the ends) with the largest excess over its expected delay, including both border ASes, since either could lie about its time.
- Cells: D in {2, 5, 10} x {none, requested 5 %, silent, probes} x m in {5, 10} %; 24 cells, 720 runs.
- H-Y1: at D = 5 and D = 10, silent adopters raise the others' on-time delivery against none (both m).
- H-Y2: requested receipts convict fewer attackers than silent adopters at D = 5 and D = 10 (both m).
- H-Y3: silent adopters convict fewer attackers at D = 2 than at D = 10 (both m).
- Modification is not simulated: with receipts over a hash of the packet and an integrity check at the destination, an altered packet is a missing receipt, which is the same event in this model as a drop.

## Grid Z: does more observation help on the full graph?
Full CAIDA graph, 14 attackers. The paper supposes that few of the 150 sources cross a given attacker often enough.
- Arms: base (150 sources, 900 flows per epoch, 30 epochs), sources x 4 (600, 3600, 30), time x 4 (150, 900, 120). Each with none and silent; 6 cells, 180 runs.
- H-Z1: silent convicts more attackers with sources x 4 than at base. H-Z2: the same for time x 4.
- H-Z3: the others' gain in delivery (silent minus none) is larger with sources x 4 than at base. H-Z4: the same for time x 4.

## Grid L2: two more rules against members that lie
The paper recommends to confirm an accusation by a second group. This was not tested.
- `trim` 0.3: the 30 % of the reporters on an AS with the highest failure share are removed (rounded up); the rest must still show a pooled failure share of at least tau.
- `confirm`: the adopters are split at random into two groups. Each must reach tau by itself with at least half of the required observations. Members lie in both groups.
- Cells: liars in {0, 0.1, 0.3} x rule {pooled, trim, confirm} x receipts {free, none} x m in {5, 10} %; 36 cells, 1,080 runs. Tests without receipts, both m:
- H-L5: at 30 % liars, trim gives fewer false convictions than pooled. H-L6: trim costs true convictions without liars.
- H-L7: confirm does **not** reduce false convictions much at 30 % liars: we predict a reduction of less than half, because the same lie is told in both groups.
- H-L8 (two-sided): others' delivery at 30 % liars, trim minus pooled.

### Amendment, 2026-12-31, after the results of Y, Z and L2 were seen
**Post hoc, not a registered test.** Grid L2 has no arm without a defence, and both new rules leave low delivery. Grid **L2N** adds it: `none` x m in {5, 10} %, the same seeds 301-330; 60 runs. Compared with the
others' delivery under each rule at 0 and 30 % liars without receipts, Holm within these 12 comparisons.
