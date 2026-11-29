# Observed-Behaviour Path Selection over Authenticated Topologies: A Simulation Study

*Working draft. All results are SIMULATED (sections 1-2: `results/20261127T144224Z/`, 780 runs, 10 seeds, and
`results/20261128T094637Z/` for the PQ-signature scenario P; its
scenarios A-D reproduce `results/20261123T055852Z/` exactly;
section 3: CAIDA AS-level runs, 30 seeds, `results/AS_FINDINGS.md`). Sections marked
**[TODO]** are not done. Related work is partly checked (docs/NOVELTY_GATE.md); no novelty is claimed yet.*

## Abstract
In a 100-node simulated network with signed, bidirectionally confirmed link advertisements, we compare four path
selection strategies. Two route on advertised metrics: shortest latency and self-reported reliability. Two route
on observed forwarding outcomes: Beta-reputation "trust", single-path and two disjoint paths. With 10-30 %
malicious nodes (blackhole, grayhole, and liars that advertise attractive metrics), delivery with advertised
metrics falls to 0.54-0.24. Trust-aware single-path routing keeps delivery at 0.93-0.86 and lowers the share of
paths through attackers from 0.47-0.79 to 0.02-0.23. The cost is about 10 % latency stretch. Two disjoint trust
paths reach 0.99-0.95 delivery at about twice the packet copies. We also find three limits: identity-level
defences make the modelled Sybils irrelevant; trust without forgetting does not help against benign crashes; and
trust routing starves its own detector of evidence. On a CAIDA-derived AS topology (about 1,300 ASes, valley-free
paths), partial deployment still pays: adopters gain +0.03 to +0.05 delivery when attackers sit at top-degree ASes,
and per-hop receipts at the top 5 % of ASes by degree recover 0.92-1.00 of the full-deployment localisation gain
(random placement: 0.03-0.24).

## 1. Model
See README (trust model) and docs/THREAT_MODEL.md. 100-node random geometric graphs, 40 epochs x 40 flows,
10 warm-up epochs, common random numbers across strategies.

## 2. Results (simulated, mean +/- 95 % CI over 10 seeds)

### A. Malicious fraction
| f | strategy | delivery | exposure | median stretch | copies/flow |
|---|---|---|---|---|---|
| 0 | shortest | 0.939 +/- 0.005 | 0 | 1.000 | 1 |
| 0 | trust | 0.933 +/- 0.006 | 0 | 1.100 +/- 0.016 | 1 |
| 0 | trust_multi | 0.992 +/- 0.003 | 0 | 1.034 +/- 0.008 | 1.96 |
| 0.1 | shortest | 0.542 +/- 0.055 | 0.465 +/- 0.056 | 0.995 | 1 |
| 0.1 | reliability | 0.490 +/- 0.065 | 0.521 +/- 0.071 | 0.995 | 1 |
| 0.1 | trust | 0.925 +/- 0.010 | 0.023 +/- 0.029 | 1.109 +/- 0.022 | 1 |
| 0.1 | trust_multi | 0.989 +/- 0.005 | 0.000 | 1.045 +/- 0.010 | 1.96 |
| 0.2 | shortest | 0.342 +/- 0.035 | 0.687 +/- 0.038 | 0.943 | 1 |
| 0.2 | reliability | 0.305 +/- 0.034 | 0.722 +/- 0.035 | 0.944 | 1 |
| 0.2 | trust | 0.882 +/- 0.043 | 0.138 +/- 0.098 | 1.110 +/- 0.029 | 1 |
| 0.2 | trust_multi | 0.968 +/- 0.028 | 0.045 +/- 0.042 | 1.065 +/- 0.016 | 1.97 |
| 0.3 | shortest | 0.235 +/- 0.042 | 0.785 +/- 0.038 | 0.801 | 1 |
| 0.3 | reliability | 0.206 +/- 0.034 | 0.809 +/- 0.033 | 0.802 | 1 |
| 0.3 | trust | 0.860 +/- 0.027 | 0.230 +/- 0.089 | 1.130 +/- 0.037 | 1 |
| 0.3 | trust_multi | 0.954 +/- 0.018 | 0.123 +/- 0.067 | 1.076 +/- 0.026 | 1.97 |

Stretch below 1 for advertised-metric strategies comes entirely from colluders' fake 1 ms links, which count as 1 ms
in the stretch computation: 36-74 % of their paths (f = 0.1-0.3) use a fake link, and over paths without one their
median stretch is 1.000. Trust strategies never route over a fake link (0 % at every f), because the attackers
behind the fake link drop the traffic and lose trust.

### B. Evidence model (f = 0.2)
Per-hop attribution did not change delivery (trust 0.875 vs 0.882 e2e; multipath 0.971 vs 0.968; CIs overlap).
It did raise detection precision to 1.0, from 0.50 (single path, flagged in only 1 run) and 0.69. Recall stays
very low (at most 0.09) in all four configurations.

### C. Sybils in the reputation layer (f = 0.1, open admission, 5 fabricated reports per attacker identity per epoch)
Redesigned after v0, where Sybils were attached only through links no honest node would co-sign, so they had no
effect. Now every attacker identity, physical or Sybil, submits signed fabricated reports, half ballot-stuffing a
malicious node and half badmouthing a random honest node.

| Sybils | policy | trust: delivery / exposure | trust_multi: delivery / exposure | honest trust (trust) |
|---|---|---|---|---|
| 0 | either | 0.722 / 0.327 | 0.952 / 0.112 | 0.256 |
| 10 | naive | 0.600 / 0.450 | 0.896 / 0.252 | 0.186 |
| 10 | flow_bound | 0.738 / 0.321 | 0.953 / 0.119 | 0.256 |
| 50 | naive | 0.450 / 0.604 | 0.742 / 0.531 | 0.098 |
| 50 | flow_bound | 0.716 / 0.336 | 0.953 / 0.118 | 0.253 |
| 0 | flow_bound_weighted | 0.584 / 0.469 | 0.918 / 0.211 | 0.222 |
| 50 | flow_bound_weighted | 0.594 / 0.463 | 0.923 / 0.216 | 0.222 |
| 0, 10 or 50 | local | 0.853 / 0.134 | 0.962 / 0.086 | 0.799 |
| 0 | agreement | 0.866 / 0.125 | 0.987 / 0.014 | 0.611 |
| 50 | agreement | 0.618 / 0.444 | 0.921 / 0.210 | 0.333 |
| 0 | agreement_flow_bound | 0.866 / 0.125 | 0.987 / 0.014 | 0.611 |
| 50 | agreement_flow_bound | 0.865 / 0.130 | 0.987 / 0.017 | 0.611 |

(Mean of 10 seeds; CIs in summary.md, all half-widths at most 0.07.) Under `naive` acceptance, Sybils scale the
attack: with 50 Sybils single-path delivery drops to 0.45. `flow_bound` makes Sybils irrelevant, with results
statistically indistinguishable from 0 Sybils. But even with no Sybils, lying physical attackers lower trust-routing
delivery from 0.925 (scenario A, no lying) to 0.722, because badmouthing pushes honest nodes' trust (0.26) below the
attackers' (0.87). Multipath routing is far more robust (0.95). **Negative result: weighting reports by the reporter's own trust backfires.** Policy `flow_bound_weighted` keeps
flow binding and weights each report by the reporter's current trust. It lowers single-path delivery from 0.722 to
0.584 (0 Sybils), and raises attackers' mean trust from 0.868 to 0.913. Colluders ballot-stuff each other, so their
trust and report weight grow; badmouthing lowers honest nodes' trust and therefore the weight of honest reports. The
defence amplifies the very reputation that is under attack. **Source-local trust works.** With policy `local` there is no report sharing: each source routes on a trust table
built only from its own flows. Fabricated reports then never reach an honest table (0 accepted), and results are
identical for 0, 10 and 50 Sybils. Single-path delivery rises to 0.853 +/- 0.021, against 0.722 for flow binding,
and honest nodes' trust recovers (0.799 vs 0.256). The price is sparser evidence: 0.853 is below the 0.925 that
shared trust reaches when nobody lies (scenario A, f = 0.1). **Middle ground: agreement-weighted sharing (a variant of Buchegger and Le Boudec's 2004 deviation test, not a new mechanism).** Policy `agreement` keeps each source's own evidence and adds every
reporter's pooled reports, weighted per source by w = max(0, 1 - 2 * mean |own trust - reporter's trust|) over
commonly observed nodes (trustpath/agreement.py). In full runs it separates reporters well: mean weight 0.79 for
honest reporters vs 0.11 for attackers (0 Sybils). It beats source-local trust for multipath routing (0.987 +/-
0.005 vs 0.962 +/- 0.010), but many Sybils still add up: each keeps about 0.15 weight, and with 50 Sybils single-path
delivery falls to 0.618. Adding flow binding (`agreement_flow_bound`, which drops reports from identities without
physical attachment) removes that: results are flat from 0 to 50 Sybils (single path 0.865-0.866, multipath
0.987-0.989), and multipath matches shared trust when nobody lies (0.989, scenario A). Single-path delivery is
only marginally above local trust (0.866 vs 0.853, overlapping CIs). Caveat: attackers' mean trust (0.71) stays
above honest nodes' (0.61); routing still avoids them, but trust scores alone are not a reliable detector here.
Thresholds MIN_OBS = 1 and MIN_COMMON = 2 were lowered from 3/3 once, before any delivery result, because at 3/3 no
pair of sources ever shared enough evidence (all weights 0). They were not tuned on delivery results.

### D. Benign crashes (15 % of nodes crash at epoch 20)
trust 0.724 +/- 0.079, shortest 0.730 +/- 0.023, trust_multi 0.919 +/- 0.032. Single-path trust gives no benefit,
because the reputation accumulated before the crash outweighs new failures (no decay).

### E. Forgetting (benign crashes as in D)
Every epoch, each trust table's evidence shrinks towards the Beta(1, 1) prior: alpha <- 1 + g (alpha - 1), and the same
for beta.

| decay g | trust delivery | trust_multi delivery | trust stretch |
|---|---|---|---|
| 1.0 (none) | 0.724 +/- 0.079 | 0.919 +/- 0.032 | 1.104 |
| 0.9 | 0.816 +/- 0.054 | 0.946 +/- 0.022 | 1.114 |
| 0.8 | 0.862 +/- 0.034 | 0.961 +/- 0.016 | 1.127 |
| 0.7 | 0.878 +/- 0.029 | 0.968 +/- 0.015 | 1.130 |

Forgetting fixes the crash case: at g = 0.7, single-path trust beats shortest-path routing by 0.15 and two-path trust
reaches 0.968, at 2-3 % more stretch (1.104 to 1.130). Not tested: forgetting against malicious nodes. An on-off attacker can
exploit it by behaving well until its record is forgotten.

### Detection
The trust threshold (< 0.35 after at least 5 observations) has recall of only 0.31-0.32 under shortest routing,
and at most 0.09 under trust routing. Trust routing avoids suspected nodes, so they stop generating evidence.

### F. Exploration (f = 0.2)
A fraction e of each trust source's flows takes the shortest path instead, to keep gathering evidence:

| e | trust delivery | trust recall | trust_multi delivery | trust_multi recall |
|---|---|---|---|---|
| 0 | 0.882 +/- 0.043 | 0.005 +/- 0.011 | 0.968 +/- 0.028 | 0.080 +/- 0.112 |
| 0.05 | 0.865 +/- 0.043 | 0.215 +/- 0.045 | 0.940 +/- 0.027 | 0.240 +/- 0.075 |
| 0.1 | 0.833 +/- 0.041 | 0.280 +/- 0.025 | 0.912 +/- 0.026 | 0.300 +/- 0.058 |
| 0.2 | 0.788 +/- 0.033 | 0.310 +/- 0.023 | 0.847 +/- 0.025 | 0.340 +/- 0.047 |
| 0.3 | 0.734 +/- 0.034 | 0.340 +/- 0.023 | 0.783 +/- 0.027 | 0.380 +/- 0.035 |

This quantifies the tension. 5 % exploration recovers most of the detection recall (0.005 to 0.215) for a delivery
loss within the CI (0.017). At 20-30 % recall matches or exceeds shortest-path routing (0.31), but each explored
flow is exposed to attackers, so delivery falls by 0.09-0.15. Recall stays low in absolute terms because end-to-end
evidence blames every node on a failed path.

### P. Post-quantum signatures on ads and reports (`results/20261128T094637Z/`, 80 runs, 10 seeds)
Link ads and outcome reports are signed with Ed25519 or ML-DSA-44/65/87 (`sig_scheme`; the `cryptography` package,
keys derived from the seed). Routing outcomes are identical for all four schemes (delivery 0.882 +/- 0.043 at
f = 0.2 in every case): the scheme changes cost, not behaviour.

| | Ed25519 | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|---|---|---|---|---|
| all signed link ads (100 nodes) | 106 KB | 2.57 MB (24x) | 3.50 MB (33x) | 4.88 MB (46x) |
| outcome reports per epoch (f = 0.2) | 4.0 KB | 98 KB (24x) | 134 KB (33x) | 187 KB (46x) |
| reports per epoch, 50 Sybils with 5 fake reports each (flow_bound) | 31 KB | 832 KB (27x) | 1.13 MB (37x) | 1.58 MB (51x) |
| registry public keys | 3.2 KB | 131 KB (41x) | 195 KB (61x) | 259 KB (81x) |
| receiver verify CPU per run, Sybil case, verify before policy check (measured) | 5.90 s | 8.10 s | 11.88 s | 14.02 s |
| receiver verify CPU per run, Sybil case, policy check first (measured) | 1.60 s | 2.09 s | 2.99 s | 4.37 s |

Signatures grow from 64 B to 2,420-4,627 B, so a signed ad or report no longer fits in one 1,280-byte IPv6 packet.
The last two rows (`results/20261128T190923Z/`, ablation `verify_first`) show a design lesson. If the receiver
verifies a report's signature before applying the flow-binding policy, fabricated Sybil reports that are rejected
anyway still cost a full verification. Checking the cheap policy first (is the reporter physically attached?) cuts
receiver verification time 3.2-4.0x for every scheme, with identical routing outcomes. ML-DSA makes each wasted
verification 1.4-2.4x costlier than Ed25519 (verify-first row), so the ordering matters more after the migration, but
it matters for Ed25519 too. *(Corrected: an earlier version of this section compared sign + verify time, which
includes the attacker's own signing, and attributed a 5-8x ML-DSA amplification to verification.)* Timings are
single-machine CPU measurements with 95 % CI half-widths up to 2.9 s (ML-DSA-87).

## 3. AS-level partial deployment (CAIDA, 30 seeds; details and deviations in results/AS_FINDINGS.md)
CAIDA AS relationships 2026-11-01, subsampled to about 1,293 ASes (300 transit + 1,000 stubs), SCION-like valley-free
paths. Only a fraction f of ASes adopt trust-aware selection; hypotheses H-T1 to H-T4 were pre-registered
(NOVELTY_PLAN.md section 3.3).

| Hypothesis | Result |
|---|---|
| H-T1 adoption curve | Partly supported. Adopters gain +0.03 to +0.05 delivery over non-adopters with top-degree attackers, flat in f; about 0 with random attackers. Agreement-filtered sharing adds +0.010 to +0.026 and is never worse than local trust. |
| H-T2 adopter-aware attacker | Supported. Non-adopters see no change (0.000 +/- 0.002); adopters get 0.98 delivery vs 0.81 overall at f = 0.1, and cannot distinguish this attacker from one that never drops. |
| H-T3 partial receipts | Supported, estimator-dependent. Receipts at the top 5 % / 10 % of ASes by degree recover 0.92-1.00 / 0.94-0.97 of the full-deployment localisation gain (top-degree attackers) and 0.54-0.66 / 0.72-0.79 (random attackers); random receipt placement recovers 0.03-0.42. A prior-free failure share from end-to-end evidence alone nearly matches full receipts, so receipts add only +0.01 to +0.04 over it. |
| H-T4 conflicting attacker | Supported. Agreement filtering falls back to local-trust performance (0.000 +/- 0.002), never below it. |

Measurement artefact: the posterior-mean localisation score is biased by attacker position (AUC 0.18-0.24 for
top-degree attackers that never drop), so localisation is reported as lift over a same-placement placebo.

### 3.1 Baselines: oracle and random path choice (`results/as-B-30seeds/`, 540 runs, full adoption, local policy)

Adopters choose among the same K = 8 valley-free candidates by learned trust, by an oracle that knows the attacker
set (shortest attacker-free candidate; upper bound), or uniformly at random (lower bound). Delivery:

| attackers | random | trust | oracle | gap closed by trust |
|---|---|---|---|---|
| random 2 % | 0.955 | 0.965 | 0.968 | 77 % |
| random 5 % | 0.925 | 0.945 | 0.951 | 77 % |
| random 10 % | 0.874 | 0.908 | 0.918 | 77 % |
| top 2 % | 0.847 | 0.918 | 0.935 | 81 % |
| top 5 % | 0.736 | 0.829 | 0.849 | 82 % |
| top 10 % | 0.615 | 0.728 | 0.752 | 82 % |

95 % CI half-widths 0.004-0.009. Learned trust closes 77-82 % of the random-to-oracle gap in every cell, with
paths as short as the oracle's (3.21-3.26 vs 3.19-3.25 hops; random choice 3.91-3.93). The oracle itself stays
below 1: with top-degree attackers 6-29 % of its flows still cross an attacker, because no candidate avoids one.
That ceiling, not learning, limits AS-level trust routing.

### 3.2 The full CAIDA graph (`results/as-FULL-10seeds/`, `results/as-FULL2-10seeds/`, 320 runs, 81,130 ASes)

The subsample keeps the 300 largest transit ASes and 1,000 stubs. On the whole graph (no subsample), "5 % of
transit ASes" means 645 attackers instead of 14, and placed at the top of the customer-degree ranking they sit on
almost every path: even the oracle crosses an attacker on 79 % of flows and delivers 0.295 (trust 0.264, random
0.188). The attacker fraction is therefore not comparable across graph sizes, so we compare with the same absolute
number of attackers (14, top placement):

| adoption | policy | subsample: adopters / others | full graph: adopters / others |
|---|---|---|---|
| 0.1 | local | 0.821 / 0.795 | 0.802 / 0.751 |
| 0.1 | shared | 0.841 / 0.795 | 0.822 / 0.751 |
| 0.5 | local | 0.833 / 0.792 | 0.810 / 0.747 |
| 0.5 | shared | 0.854 / 0.790 | 0.841 / 0.749 |
| 1.0 | local | 0.829 | 0.806 |
| 1.0 | shared | 0.850 | 0.841 |

Full-graph CI half-widths 0.013-0.041 (10 seeds; the subsample has 30). Delivery is 0.01-0.04 lower on the full graph,
where paths are longer (3.9-4.0 vs 3.2 hops), but the adopter advantage is larger (+0.051 to +0.092 vs +0.026 to
+0.064), and with full adoption shared trust reaches the oracle (0.841 vs 0.842; random 0.726; local trust closes 69 %
of the random-to-oracle gap). The adopter-aware attacker result (H-T2) holds unchanged: adopters 0.979, non-adopters
0.749. With 14 randomly placed attackers adopters deliver 0.976. So the subsample's conclusions carry over to the
full graph, provided attackers are counted, not taken as a fraction of transit ASes.

### 3.3 On-off attackers and forgetting (`results/as-G-10seeds/`, 400 runs; H-T5-AS pre-registered in COMPLETION_PLAN.md)

Full adoption, 5 % top-degree attackers, always-on or on-off (period 4/8/16 epochs), decay (success, failure) in
{(1, 1), (0.9, 0.9), (0.7, 0.7), (0.7, 1), (0.8, 0.95)}. Differences are small, so we report paired differences by
seed (same traffic and attackers in every arm), mean +/- 95 % CI:

| attacker | policy | sym. 0.7 - none | asym. (0.7, 1) - none | asym. - sym. 0.7 |
|---|---|---|---|---|
| always | local | -0.018 +/- 0.004 | -0.011 +/- 0.003 | +0.007 +/- 0.004 |
| always | shared | -0.002 +/- 0.002 | -0.001 +/- 0.003 | +0.001 +/- 0.002 |
| on-off 4 | local | -0.006 +/- 0.003 | -0.001 +/- 0.004 | +0.006 +/- 0.003 |
| on-off 4 | shared | -0.006 +/- 0.003 | +0.004 +/- 0.003 | +0.009 +/- 0.002 |
| on-off 8 | local | -0.010 +/- 0.002 | -0.005 +/- 0.003 | +0.006 +/- 0.003 |
| on-off 8 | shared | -0.006 +/- 0.003 | +0.0025 +/- 0.002 | +0.008 +/- 0.003 |
| on-off 16 | local | -0.009 +/- 0.003 | -0.004 +/- 0.002 | +0.006 +/- 0.003 |
| on-off 16 | shared | -0.003 +/- 0.002 | +0.003 +/- 0.001 | +0.006 +/- 0.001 |

Against the pre-registration: (a) supported: against always-on attackers no decay is best, and symmetric 0.7 costs
0.018 with local trust. (b) supported: symmetric forgetting lowers delivery against on-off attackers at every
period (by 0.003-0.010). (c) partly supported: asymmetric forgetting (forget successes, keep failures) beats symmetric
0.7 in 7 of 8 cells and beats no decay with shared trust against on-off attackers (+0.0025 to +0.004), but with local
trust no decay remains best (asymmetric -0.001 to -0.011). All effects are at most 0.018: at AS level, forgetting
is a second-order choice. Recommendation: no decay with local trust; asymmetric (0.7, 1) with shared trust.

Closest prior work: Zhang et al. (CoNEXT 2008, PAAI-1/2) assume every node on one path participates; Chiu and He
(IEEE TNSE 2021) choose measurement paths under a budget against a link-manipulating attacker, but with fixed
shortest-path routing, no end-host path selection and no AS-level topology (docs/NOVELTY_GATE.md).

## 4. Limitations
Simulated only; static links; honest outcome reporters; no recommendation sharing; on-off attackers
tested at AS level only, with all attackers in phase; stretch over fake links reported separately (section 2.A); 10 seeds (30 at AS level). AS level: one CAIDA snapshot (full graph and
subsample), uniform 0.1-1 % link loss, abstract receipts (ack-dropping framing not modelled).

## 5. Next experiments
Adaptive exploration (explore more when recall is low); badmouthing reporters; larger topologies
(1,000 nodes); comparison against SCION-style path choice with path validation.
