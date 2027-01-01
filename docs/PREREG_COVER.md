# Pre-registration: a guarantee that survives several attackers under shared suspicion (grid J)
Written 2027-01-01 before any run of the grid. **New seeds 481-510**, 30 per cell, m = 5 % and 10 %, and 511-600 for one comparison; silent adopters (half of the adopters), attackers infer 0.3, otherwise as in PREREG_REALISM.md. Paired sign-flip tests, Holm over all hypotheses of the grid.

**Why.** In grids W and X, 24 runs of the certified rule had a false conviction although no more members lied than allowed. In each, two or more undetected attackers shared suspicion with the honest AS; Theorem 15 allows one. Without receipts at m = 10 %, 3 of 30 runs were affected, more than the bound of 5 %.
**New option `certify_cover` = J** (Theorem 19 in THEORY.md): convict only if the evidence suffices whichever J other ASes explain failures. J = 1 is the old rule; J = 99 counts only failures with a single suspect and needs no assumption about attackers. Proposition 20: no rule with the guarantee can convict an AS whose failures J others could all explain.

**Known from a pilot** (4 old seeds 1, 2, 468, 470; the last two had false convictions; m = 10 %, aiming with n = 3 at suspects): attackers convicted at J = 1, 2, 3, 99: 18.3, 14.3, 10.8, 5.0 with receipts at 5 % of the ASes and 16.5, 10.8, 8.3, 2.8 without; honest ASes 0.25, 0, 0, 0 and 0.5, 0, 0, 0.

Cells: J in {1, 2, 3, 99} x {no aim, aim} x {receipts at 5 %, none}; J in {1, 2} with aim and receipts from all ASes; L = 3 with J = 2 and aim; no defence.
"aim" = 3 packets per silent adopter and epoch to customers of suspects.

- H-J1: without receipts, with aim, m = 10 %, **120 seeds** (481-600): J = 2 convicts fewer honest ASes than J = 1.
- H-J2: with aim and receipts, J = 2 convicts fewer attackers than J = 1 (the price). H-J3: the same without receipts.
- H-J4: with receipts and J = 2, aim convicts more attackers than no aim. H-J5: the same without receipts.
- H-J6: with receipts, J = 2 with aim convicts more attackers than J = 1 without aim (aiming pays for the wider guarantee).
- H-J7: with receipts, J = 2 with aim raises the delivery of non-adopters over no defence.
- H-J8: with aim, receipts from all ASes instead of 5 % raise the convictions at J = 2.
- Reported without a test: share of runs with a false conviction (at most 0.05 is promised only where no honest AS shares suspicion with more than J attackers), how often that holds (`shared_max`, `shared_beyond`), J = 3 and 99, L = 3 with J = 2.

H-J2 to H-J8 at m = 5 % and 10 %, seeds 481-510.

## Results (2027-01-01, 1,380 runs; results/stats_cover.md)
- **H-J1 failed.** Over 120 seeds without receipts and with aim at m = 10 %, J = 2 convicted honest ASes in 2 runs and J = 1 in 4 (difference -0.017 +/- 0.033, not significant). Both shares are below 5 %, which 3 of 30 runs on earlier seeds were not.
- H-J2 to H-J7 confirmed at both m: J = 2 costs 1.6 and 4.6 convictions with receipts and 1.8 and 5.7 without; aiming adds 4.7 and 5.6 at J = 2 with receipts; J = 2 with aim convicts 3.6 and 3.1 more than J = 1 without.
- **H-J8 failed.** Receipts from all ASes instead of 5 % change the convictions at J = 2 by -0.1 and +0.7 (not significant).
- **The assumption is rarely met.** In runs at J = 1 with receipts and no aim, no honest AS ever shared suspicion with more than one undetected attacker in 8 and 1 of 30 runs; with aim in none. At J = 2 these are 27 and 14 without aim, and 12 and 0 with aim. So for most runs at J = 1 the proof promises nothing, although false convictions stayed rare (0 of 60 with receipts, with and without aim each).
  Only J = 99 (single suspects) needs no such assumption: it convicts 3.7 and 6.5 attackers without aim and 4.5 and 7.2 with aim, with receipts, and no honest AS in any of its 240 runs.
- No run had a false conviction although the assumption held.
