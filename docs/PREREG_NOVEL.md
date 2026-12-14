# Pre-registration: closing the blind spot, framing, and copies on demand (H-B1 to H-B3)

Written 2026-12-14, before implementation and before any run, and committed first. Method as in PREREG_ALLBAD.md:
AS-level simulator, CAIDA subsample, 30 seeds per cell, paired by seed, two-sided sign-flip test (20,000
assignments), Holm correction within each family, significant = adjusted p < 0.05. Top placement, local policy,
drop 0.8, m in {5, 10} %. Every new mechanism is off by default; with all of them off the simulator must reproduce
the published runs and grid A exactly.

## H-B1 Disguised probes close the adopter-aware blind spot
Setting: f = 0.5, adopter-aware attacker, receipts at g = 0.05 (top), conviction on (tau = 0.5, 20 observations).
Mechanism: for every flow an adopter sends, it also sends a probe with probability p (p in {0, 0.1, 0.5}) on the same
path. The attacker cannot tell a probe from a non-adopter's packet (it treats it as non-adopter traffic). Probe
outcomes are recorded as evidence (trust and conviction) but are not data: they do not count in delivery. Probes use
their own random number stream, so adopters' real packets see the same random draws as without probes.
Assumption (stated in the paper): probes cannot be linked to their adopter, e.g. sent from unlinkable addresses.
Predictions: (a) with p > 0, attackers are convicted (convicted_true > 0 vs 0 at p = 0); (b) non-adopters' delivery
increases for p = 0.1 and p = 0.5 vs p = 0. Overhead p probes per flow is reported.

## H-B2 The framing attack on conviction
Setting: f = 0.5, always-dropping attackers, conviction on (tau = 0.5, 20 observations).
Mechanism: a fraction L of the adopters (L in {0, 0.1, 0.3}) lie. Targets: the 5 honest non-core transit ASes with
the highest customer degree (excluding attackers). For every flow of a liar whose path crosses a target, the liar
reports a drop at that target (forwarded up to it, suspects = [target]) instead of the true outcome. Receipts
expose a lie when any receipting AS after the target on the path, or the destination if receipting, received the
packet (receipts are unforgeable); exposed reports are discarded. Receipts g in {0, 0.05, 0.25} (top placement).
Predictions: (a) with g = 0, false convictions increase with L (L = 0.1 and 0.3 vs 0); (b) at L = 0.1 and 0.3,
receipts reduce false convictions (g = 0.05 and g = 0.25 vs g = 0). Reported: true and false convictions, targets
convicted, non-adopters' delivery, share of lies exposed. A wrongly convicted AS is only counted; its removal from
routing is not modelled.

## H-B3 Copies only when needed
Setting: f = 1.0, always-dropping attackers.
Mechanism: an adopter sends a second copy on the best node-disjoint candidate only when its best candidate contains
an AS with at least 3 observations and observed failure share >= 0.5 in the adopter's own evidence ("suspicious").
Compared with one copy always (shards = 1) and two copies always (shards = 2).
Predictions: (a) adaptive delivery > single path; (b) adaptive packets per flow < 2. Two-sided: adaptive vs two
copies always in delivery. Reported: delivery, packets per flow, and the share of the two-copy gain retained per
unit of extra overhead.

## Families
H-B1, H-B2, H-B3 are separate Holm families. Changes after the first run are recorded here with their reason.

## Deviations and additions (before the grid B runs, 2026-12-14)
- Implementation check (one seed, not a grid result): with the adopter's own evidence, as pre-registered, copies on
  demand sent 1.01 copies per flow on the CAIDA subsample (seed 1), because a single adopter rarely gathers 3
  observations of an AS. H-B3 is run exactly as pre-registered. EXPLORATORY arm B3x, declared here before any grid
  run: the same three H-B3 cells with the shared policy (pooled evidence). Reported as exploratory, outside the Holm
  families.
- The unit test for copies on demand was changed after the tiny test graph turned out to have no node-disjoint second
  candidate: it now checks that copies on demand then behave exactly like one copy.
- The grid was first registered under the name "B", which an existing grid (baselines) already used; that branch was
  unreachable, so the first launch ran nothing new (it found the 540 published baseline runs done and only rewrote
  their environment.txt, which was restored from git). The grid is now named "N"; cells and parameters are unchanged.

## Results of grid N and one exploratory follow-up (2026-12-14)
- Grid N run as registered (as-N-30seeds, 1,080 runs). H-B1 failed: zero convictions at p = 0.1 and 0.5. Likely
  cause: adopters' own real traffic through the adopter-aware attacker always succeeds and adds success evidence to
  the same tables, so the attacker's failure share stays below tau.
- EXPLORATORY grid N1, declared here before running: the H-B1 cells (p in {0.1, 0.5}) with probe evidence kept in a
  separate pooled table that is judged on its own (same tau = 0.5 and 20 observations), so adopters' real traffic
  cannot dilute it. Reported as exploratory, with false convictions.
