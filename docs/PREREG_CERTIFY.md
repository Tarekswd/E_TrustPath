# Pre-registration: conviction with a guarantee, and destinations that confirm (grid W)
Written 2026-12-31 after a pilot on seeds 1-4 (m = 10 %) and before any run of the grid. **New seeds 421-450**, 30 per cell, m = 5 % and 10 %, silent adopters (half of the adopters), attackers infer 0.3, otherwise as in PREREG_REALISM.md.
Paired sign-flip tests, Holm over all hypotheses of the grid.

**Why.** (1) The conviction rules (0.2 after 20 observations; the slow rule) were tuned and promise nothing about honest ASes. (2) Lying members are the main weakness. (3) Attacks on few sources or destinations hide in averages.

**New rule `certify`** (trustpath/certify.py, Theorem 15 in THEORY.md): bets against the honesty of each AS, reporter by reporter. Bound 0.05 on the probability of any false conviction in a run, loss of an honest stretch at most 0.05 per
packet, one unconvicted co-suspect; L = number of liars that the bound tolerates.
**New assumption `vouched`**: this share of a liar's destinations publishes which packets arrived, so that lies about delivered packets are exposed; the rest is in league with the liar. The first AS must confirm what the source sent, else a liar could report packets that it never sent.

**Known from the pilot** (4 seeds): certify with L = 0 convicts fewer attackers in the base case (10.0 against 12.5) and more at drop 0.3, 15 victims, a quarter of the destinations; L = 3 costs most convictions; vouched = 1 removes nearly all false convictions by lies.

Cells: rules {now, slow, certify L = 0} x {base, drop 0.2, drop 0.3, 15 victims, destinations 0.25, congestion, congestion without attack, no receipts}; no defence at base and drop 0.3; 30 % liars x vouched {0, 0.5, 0.9, 1} x the three rules;
30 % liars, `now`: no receipts with vouched = 1, receipts at 25 % and 100 % of the ASes; certify with L = 1, 3, 8; evidence only (nobody is convicted): number of attackers with failures reported by more than L = 1, 3, 8, 22 members, and L = 3, 8 with four times the sources and flows.

- H-W1, H-W2, H-W3: certify (L = 0) convicts more attackers than `now` at drop 0.3, at 15 victims, at destinations 0.25.
- H-W4: it convicts fewer in the base case (the price).
- H-W5: it convicts fewer honest ASes than `now` in the base case.
- H-W6 (two-sided, no prediction): attackers convicted at drop 0.3, certify minus `slow`. H-W7 (two-sided): the same in the base case.
- H-W8: with 30 % liars, `now` convicts fewer honest ASes at vouched = 1 than at 0. H-W9: the same at 0.5.
- H-W10: four times the sources raise the number of attackers reported by more than 3 members.
- Reported without a test: the share of runs with a false conviction by certify, which should be at most 0.05 where the assumptions hold (no liars, no congestion).

## Results (added 2027-01-01 after all 3,000 runs; results/stats_certify.md)
| hypothesis | m = 5 % | m = 10 % | verdict |
|---|---|---|---|
| H-W1 more attackers than `now` at drop 0.3 | +1.33 | +2.27 | supported |
| H-W2 ... at 15 victims | +0.27 (p 0.08) | +0.37 (p 0.26) | **not supported** |
| H-W3 ... at destinations 0.25 | +1.57 | +1.33 | supported |
| H-W4 fewer in the base case | -0.90 | -1.93 | supported (the price) |
| H-W5 fewer honest ASes than `now`, base case | -0.20 (p 0.09) | -0.17 (p 0.26) | **not supported** |
| H-W6 against `slow` at drop 0.3 (two-sided) | -1.83 | -2.77 | certify convicts fewer |
| H-W7 against `slow`, base case (two-sided) | -1.33 | -3.40 | certify convicts fewer |
| H-W8 all destinations confirm, 30 % liars, `now`: false convictions | -2.53 | -2.70 | supported |
| H-W9 half of them confirm | -0.70 | -0.60 | supported |
| H-W10 four times the sources: attackers reported by more than 3 members | +5.77 | +12.73 | supported |

- The certified rule buys its guarantee with fewer convictions than the tuned slow rule in every condition. Its use is the guarantee, not a better hit rate.
- **The bound of 5 % was exceeded in one condition**: without receipts at m = 10 %, 3 of 30 runs had a false conviction. In all five runs with a false conviction (this condition, and one seed in two others) two or more attackers that were not convicted yet shared suspicion with
  the honest AS (results/why_false.txt, post hoc), and Theorem 15 allows one. Without receipts a whole path is suspect, so the assumption often fails. With receipts at 5 % of the ASes, 2 of 420 runs without liars had a false conviction.
- Under congestion, which breaks assumption (a) for some ASes, no honest AS was convicted in 120 runs.
- Tolerating liars is expensive: L = 1, 3, 8 leave 5.3, 2.4, 0.5 of 10.4 convictions (m = 10 %), as Proposition 16 suggests: only 8.2 and 2.6 of 27.7 attackers are reported by more than 3 and 8 members.
- Confirming destinations help only if nearly all confirm: 50 % leave 2.3 of 2.9 false convictions, 90 % leave 0.6, all leave 0.2 (`now`, m = 10 %). They are as good as receipts from every AS (0.2).
