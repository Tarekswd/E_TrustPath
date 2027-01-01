# Pre-registration: evidence in accounts per destination (grid ZD)
Written 2027-01-01 before any run of the grid. **New seeds 601-630**, 30 per cell, m = 5 % and 10 %, silent adopters (half of the adopters), attackers infer 0.3, otherwise as in PREREG_REALISM.md. Paired sign-flip tests, Holm over all hypotheses of the grid.

**Why.** Attackers that drop only packets to a few destinations hide in the average over all destinations. The paper named evidence per destination as the natural remedy and did not test it.
**New option `certify_by_dest`** (Theorem 21 in THEORY.md): the certified rule puts half of its money in separate accounts per member and destination. The bound of 0.05 stays.

**Known from a pilot** (old seeds 1-4, m = 10 %), attackers convicted by slow rule, certified, certified by destination, and the last two with aiming: f = 0.1: 1.25, 0.5, 2.25, 1.25, 2.75; f = 0.25: 3.5, 2.5, 4.25, 5.0, 6.5; all destinations: 14.25, 10.0, 9.5, 20.25, 20.25. No honest AS was convicted except by the slow rule (0.25 per run, all destinations).

Cells: attackers drop packets to a share f = 0.1, 0.25 of the ASes, or to all; each with no defence, slow rule, certified rule, certified by destination, and the last two with aiming (3 packets per silent adopter and epoch to customers of suspects). At f = 0.1 also both certified rules without receipts and with L = 3.

- H-Z1, H-Z2: at f = 0.1 and 0.25, accounts per destination convict more attackers than the plain certified rule.
- H-Z3: at f = 0.1, they convict more attackers than the slow rule, which has no guarantee.
- H-Z4 (the price): if attackers drop packets to all destinations, they convict fewer than the plain certified rule.
- H-Z5: with aiming at f = 0.1, accounts per destination convict more than the plain certified rule with aiming.
- H-Z6, H-Z7: at f = 0.1 and 0.25, accounts per destination with aiming raise the delivery of non-adopters' flows to the chosen destinations (`delivery_victims`) over no defence.
- Reported without a test: share of runs with a false conviction (at most 0.05 is promised with receipts as long as assumption (c) holds), no receipts, L = 3.
