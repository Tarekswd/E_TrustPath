# Pre-registration: visible receipts, published systems, and a more realistic model (grids V, C, R, A, M, FULL3)

Written 2026-12-31, before implementation and before any run, and committed first. It answers a gap audit of paper_v2 after the first paper was
rejected for simplified assumptions and missing comparisons. 30 seeds per cell, paired by seed, two-sided sign-flip tests, Holm within each family, adjusted
p < 0.05. **New seeds 241-270.** Seeds 1-3 are used only to find programming errors. Models are trained on seeds 1001-1010. Results are reported whichever way they fall.

## Changes to the model (all off by default, so that earlier runs reproduce)
- `mal_placement = weighted`: attackers drawn without replacement with probability proportional to customer degree. Before, "top" gave almost the same ASes in every seed.
- `natural` u, `react` v: sources that follow the non-adopters' rule leave the shortest candidate for ordinary reasons. Each source has its own rate, Beta distributed with
  mean u and first parameter 0.5 (many almost never, some often), towards a preferred candidate fixed per destination; after a failed flow, the next flow uses a random candidate with probability v.
  Silent adopters do exactly the same.
- `receipt_mode`: `free` (receipts for every packet, delivered so that nobody learns who reads them; the old assumption, now with its cost counted); `sample` (receipts for
  a random share q of all packets, chosen unpredictably for attackers, as in delayed-disclosure sampling; other packets give no evidence); `request` (only for packets whose source asks; the request is visible
  in the packet, so an attacker that discriminates spares the packet and remembers the source).
- `coward`: an attacker drops a packet only if no receipting AS follows on the path before the destination.
- `congest` c: an AS is congested in an epoch with probability c and then loses 20 % of what arrives. `link_down` x: each link is down for an epoch with probability x.
- `convict_term` T: a convicted attacker resumes after T epochs and the evidence on it is erased. `enforce` e: a conviction has an effect with probability e.
- `exposed` h: share of the silent adopters whose identity the attackers know.
- Attacker `mlp`: one hidden layer of 32 units, two more features than `learned` (flows and deviations right after an attacker dropped the source's packet).
- Overheads counted: receipts per flow, marked packets per flow, probes per flow, evidence reports per flow.

## Published systems, modelled as designed but in a favourable version
Every destination cooperates and keys exist. All use the same conviction rule (tau = 0.2 after 20 observations) unless stated.
- **Switching** (Wendlandt et al. 2006; Zhu et al. 2002): path score, up to 3 attempts, no conviction.
- **Stealth probing with Byzantine tomography** (Avramopoulos and Rexford 2006): adopters' packets travel in tunnels, which on-path ASes can recognise as tunnels but not look into.
  Evidence is end to end. A path with >= 3 flows and a failure share >= 0.5 is faulty; the smallest set of ASes not on a working path that hits all faulty paths (greedy) is named, if it explains >= 2 faulty paths.
- **Source-requested localisation** (Faultprints 2016, D3 2025): every adopter packet carries the request (`request`), at the top 5 % or at all ASes. The first silent AS is a suspect.
- **Transit receipts only** (in the manner of VPM 2010, but with receipts pooled across domains, which VPM itself does not do): no adopters; for every packet, the segment between two receipting ASes is judged; the outcome at the destination is unknown.
- **Ours**: half of the adopters silent; disguised probes 0.5; silent adopters together with transit receipts.

## Common base
m in {5, 10} % weighted, natural 0.2, react 0.2, congest 0, 10 destinations per source, 900 flows per epoch from 150 sources, f = 0.5, receipts at the top 5 %, start at epoch 10,
d = 0.8, malicious receipting ASes withhold.

## Grids
- **V** (receipt visibility): silent 0.5, probes 0.5 x receipts {free, sample 0.5, sample 0.1, request, none} x attackers {always, infer theta 0, infer theta 0.3}.
- **C** (comparison): none, switching, stealth probing, requested 5 %, requested 100 %, transit, silent 0.5, probes, silent + transit x attackers {always, infer 0, infer 0.3, always + coward, infer 0 + coward}.
- **R** (robustness, m = 5 %): silent 0.5, probes, silent + transit x attackers {infer 0, infer 0.3} x one change at a time: natural/react 0; natural 0.5; congest 0.05; link_down 0.02; term 5; enforce 0.5; exposed 0.25; exposed 0.5; snapshots of earlier years (as available); old placement "top".
- **A** (low adoption, m = 5 %): 600 sources, 3,600 flows per epoch, f in {1, 5, 10, 25} %, all adopters silent or probes 0.5, infer theta 0.3. Also time to first conviction.
- **M** (trained attackers, m = 5, 10 %): silent 0.5, probes, none x {learned, mlp, mlp trained on all defences together}.
- **FULL3** (all ASes, 14 attackers weighted): none, requested 5 %, silent 0.5, probes, silent + transit x infer 0.3.

## Hypotheses (m = 5 and 10 % unless stated; delivery = non-adopters' delivery)
Family V, infer theta 0.3, silent 0.5:
- H-V1: `request` convicts fewer attackers than `free`.
- H-V2: `none` (no receipts at all) convicts more than `request`.
- H-V3: sample 0.1 convicts fewer than `free`.
Family C, infer theta 0.3 unless stated:
- H-C1: delivery with silent 0.5 is higher than with requested localisation at all ASes.
- H-C2: delivery with silent 0.5 is higher than with stealth probing.
- H-C3: transit receipts convict fewer always-dropping attackers if they are cowards.
- H-C4: silent + transit gives higher delivery than transit alone against always + coward.
- H-C5 (two-sided, no prediction): transit alone minus silent 0.5, delivery.
Family M:
- H-M1: `learned` still flags a larger share of adopters than of non-adopters when non-adopters behave naturally (no defence).
- H-M2: `mlp` leaves lower delivery than `learned` under probes.
- H-M3 (two-sided): `mlp` minus `learned`, delivery, silent 0.5.
Family R (m = 5 %, infer theta 0.3, silent 0.5, against the base cell of grid C):
- H-R1: congestion raises false convictions. H-R2: term 5 lowers delivery. H-R3: enforce 0.5 lowers delivery. H-R4: exposed 0.5 lowers delivery.
Family A (m = 5 %): H-A1..A4: at each f, all adopters silent gives higher delivery than f = 0.

### Amendment, 2026-12-31, before any run on seeds 241-270
A test run on seed 1 (to find programming errors) showed that weighted attackers cost non-adopters only 3-4 % of their flows, against about 20 % for "top". Differences between
systems may then be too small to see. Added: grid **CT**, the same cells as grid C with `mal_placement = top` (worst case), and family CT: H-C1 to H-C5 again as H-CT1 to H-CT5,
adjusted within that family. Both families are reported.
File names: grids C and A are stored as CW and AL, because older grids are already called C and A.

Everything else is descriptive. Grid K stays as registered in PREREG_LEAKS.md; it keeps the old model.

## Results (2026-12-31, results/stats_realism.md; * = significant after Holm)
Values are for m = 5 % and 10 %.
- H-V1 confirmed*: request - free, -6.7 and -12.5 convictions (to zero). H-V2 confirmed*: no receipts - request, +6.1 and +11.4. H-V3 confirmed*: sample 0.1 - free, -5.0 and -9.5.
- H-C1 confirmed*: +0.031 and +0.060; H-CT1*: +0.074 and +0.111. H-C2 confirmed*: +0.032 and +0.060; H-CT2*: +0.076 and +0.109.
- H-C3 confirmed*: -1.3 and -2.5 convictions; H-CT3*: -3.0 and -3.7. H-C4 confirmed*: +0.009 and +0.021; H-CT4*: +0.017 and +0.032.
- H-C5 (no prediction)*: transit receipts alone trail silent adopters by 0.017 and 0.038; H-CT5*: 0.042 and 0.068.
- H-M1 confirmed*: +0.27 and +0.46 flagged share. **H-M2 failed**: the network leaves *higher* delivery than the regression under probes, +0.0019* and +0.0020 (n.s.). H-M3: +0.0035 (n.s.) and +0.0130*.
- **H-R1 not confirmed**: congestion raises false convictions by 0.23 per run, adjusted p = 0.09. H-R2, H-R3, H-R4 confirmed*: -0.013, -0.020, -0.008.
- H-A1 to H-A4 confirmed*: +0.005, +0.024, +0.032, +0.035 at 1, 5, 10, 25 % adoption.
- Against the claim: users of visible systems receive more than ours (0.982 against 0.930 for silent adopters, m = 10 %, weighted), and the mean over all sources is nearly equal (0.917 against 0.921).
  Probes do better than silent adopters. With infer theta 0 there is little harm and silent adopters convict few (3.0 and 5.2). Transit receipts added to silent adopters do not raise delivery.
- FULL3 (descriptive): others' delivery none 0.951, requested 0.952, silent 0.962, probes 0.965; silent convicts 2.3 of 14, fewer than on the small topology.
