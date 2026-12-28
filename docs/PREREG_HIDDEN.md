# Pre-registration: hidden observers, a learning attacker, and the game (H-J1 to H-J7)

Written 2026-12-28, before implementation and before any run, and committed first. Method as in PREREG_COMBINED.md: 30 seeds per cell, paired by
seed, two-sided sign-flip tests, one Holm family, adjusted p < 0.05. **New seeds 181-210**, grid name H. No pilot. Theory: docs/THEORY.md, part 2.

## New mechanisms (off by default)
- `silent` s: a random share s of the adopters is silent: they choose paths as non-adopters do (including bluffing) and only record.
- `hide` h: every adopter sends each flow on the shortest candidate with probability h, else by trust. Alternative to `silent`.
- In both cases, evidence from flows sent on the non-adopter rule goes into the separately judged table that probes used so far.
- Attacker `learned`: like `infer`, but flags a source when a logistic regression on what the colluding attackers saw of it says "adopter" with
  probability above theta = 0.5. Inputs: share of flows off the shortest candidate, whether there was any, their number, number of crossing flows,
  their rate per epoch, mean rank and mean extra hops of the chosen path. Trained once per defence, knowing the defence, on seeds
  1001-1010 with true labels, first on data against `infer`, then on that plus data against its own first version. Training seeds are never tested.

## Grid
Top-degree attackers, m in {5, 10} %, f = 0.5, local evidence, start at epoch 10, receipts at the top 5 %, silent ASes suspected, conviction by counting
at tau = 0.2 after 20 observations. All attackers withhold receipts except "always" and the placebo.
Defences (8): none (ordinary evidence only); probes 0.5 per adopter flow; silent s = 0.25, 0.5, 1; hide h = 0.5; bluffing 0.2; bluffing 0.2 with
silent 0.5.
Attackers (9): infer (theta = 0) with d = 0.1, 0.2, 0.4, 0.6, 0.8; learned with d = 0.4, 0.8; always d = 0.8; placebo d = 0.
2 x 8 x 9 = 144 cells, 4,320 runs. New outputs: drop rate by attackers among crossing flows, for silent adopters and for non-adopters; delivery of
silent adopters.

## Hypotheses (each for m = 5 % and 10 %)
- H-J1 (equivalence, not in the Holm family): silent 0.5, for infer d = 0.8 and learned d = 0.8, and for bluffing + silent with learned: the drop rate of silent
  adopters minus that of non-adopters has a 95 % interval inside +/- 0.02.
- H-J2: silent 0.5 instead of none raises true convictions and non-adopters' delivery, for infer and learned, d = 0.8.
- H-J3 (two-sided): silent 0.5 minus probes 0.5, infer d = 0.8: non-adopters' delivery. Both give about the same number of hidden packets.
- H-J4: silent 0.5 gives non-adopters higher delivery than hide 0.5, infer d = 0.8 (Proposition 6).
- H-J5 (two-sided): the price: adopters' delivery, silent 0.5 minus probes 0.5, infer d = 0.8.
- H-J6: with bluffing only, learned d = 0.8 leaves non-adopters with lower delivery than infer d = 0.8.
- H-J7: against learned d = 0.8, adding silent 0.5 to bluffing raises non-adopters' delivery.
Descriptive: the game. Payoff = delivery of all sources; rows = defences, columns = the eight dropping attackers. Report each defence's worst case, the best
pure defence and the mixed equilibrium, and which d the attacker prefers. Quality of the learned attacker: share of adopters and non-adopters flagged.
No false-conviction hypothesis; false convictions are reported in every cell.

Limits known in advance: probes are assumed unlinkable to adopters, silent adopters need no such assumption but must be a random, secret set. The learned
attacker uses one simple model class. Conviction is assumed to stop an attacker.
Results are reported whichever way they fall.

## Exploratory follow-up H2 (planned after grid H was read; not a test of any registered hypothesis)
H-J1 failed: silent adopters lose less than non-adopters. Suspected reason: Theorem 7 holds only until evidence is acted upon; convictions remove first
the attackers on the silent adopters' own paths. H2 repeats the H-J1 cells with conviction off; the difference should vanish.
Bluffing failed against the learned attacker. The strongest combination reported so far (probes 0.5, bluffing 0.2, tau 0.2) has only met `infer`, so H2
runs it against a learner trained on it (seeds 1001-1010, same procedure). The eight trained models of grid H stay as they are.
Seeds 181-210 as in grid H, for pairing.

## Results (results/stats_hidden.md; grid H 4,320 runs, H2 360 runs, all complete)
- **H-J1 failed in all six cells.** Silent adopters are dropped less than non-adopters: -0.092 to -0.135 at d = 0.8. The prediction overlooked that
  attackers are convicted during the run. H2 (exploratory), conviction off: +0.002 and -0.004, intervals inside +/- 0.02, for silent 0.5; with bluffing
  -0.014 and -0.015, intervals that include 0 but reach beyond 0.02.
- H-J2 confirmed (8 of 8): +5.8 to +8.6 convictions, +0.081 to +0.097 delivery of non-adopters.
- H-J3: silent adopters protect non-adopters less than unlinkable probes do, -0.011 and -0.022.
- H-J4 confirmed: +0.039 and +0.052 over hiding half of the flows of every adopter.
- H-J5: price for adopters as a group, -0.030 and -0.054 against probes.
- H-J6 confirmed: against bluffing alone, the learned attacker leaves non-adopters 0.141 and 0.249 lower than `infer` does.
- H-J7 confirmed: silent adopters give back +0.064 and +0.100.
- Learned attacker: against bluffing it flags 90-91 % of adopters and 10-18 % of non-adopters. Against silent 1 it flags both groups alike (15 and 13 %; 17 and 17 %).
- Game: best pure defence and equilibrium are probes 0.5 against an always-dropping attacker (value 0.926 and 0.882 delivery of all sources). Exploratory,
  without probes: mixtures of silent 1 and bluffing + silent 0.5, value 0.912 and 0.874.
- H2, probes 0.5 + bluffing 0.2 against its own learner, d = 0.8: non-adopters 0.906 and 0.834. Bluffing adds only +0.003 and +0.008 to probes. The
  earlier statement that bluffing forces attackers to choose between hiding and harm holds for the threshold rule only.
