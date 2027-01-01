# E-TrustPath (Elastic TrustPath)

A reproducible **simulator** for trust-aware path selection. It asks whether choosing paths by *observed*
forwarding behaviour, rather than by advertised metrics, reduces how often traffic crosses compromised or
malicious nodes, and what that costs in latency and overhead.

> **Research simulator.** All results are simulated. It does not replace BGP, is not a routing protocol for real
> networks, and has not been run on real nodes.

## Current paper: watching unseen
[paper_v2/main.pdf](paper_v2/main.pdf), "Watching Unseen: Locating Packet-Dropping ASes That Avoid Their Observers" (not peer reviewed yet), uses the
**AS-level simulator** [trustpath/assim.py](trustpath/assim.py) on CAIDA AS relationships. It shows that defenses whose users can be
recognized are evaded by attackers that spare those users, and tests *silent adopters*: a secret, random group that sends ordinary packets on
ordinary paths and only records what arrives.

```bash
python3 experiments/run_as.py P1 30       # one grid (all grids: see the head of run_as.py) -> results/as-P1-30seeds/
python3 experiments/stats_adaptive.py     # tables and tests for the grids P1 to P5
python3 experiments/stats_gaps.py         # grid Q: consequences, destinations, uneven traffic
python3 experiments/stats_silence.py      # grid U: what silence adds to not being marked
python3 experiments/stats_certify.py      # grid W: conviction with a proven error bound
python3 experiments/stats_aim.py          # grid X: members that aim at suspected ASes
python3 experiments/stats_cover.py        # grid J: the bound when several attackers share suspicion
python3 experiments/stats_dest.py         # grid ZD: evidence in accounts per destination
python3 experiments/why_false.py X        # why the bound failed in some runs (also W)
python3 experiments/table_ci.py           # confidence intervals for every table of the paper
python3 experiments/sortition_cost.py     # secret draw of the members (RFC 9381): cost and size of the set
```
Hypotheses were registered before the runs (docs/PREREG_*.md), including those that failed. Proofs: [docs/THEORY.md](docs/THEORY.md).
Related work checked: [docs/NOVELTY_GATE.md](docs/NOVELTY_GATE.md). [paper/](paper/) holds an earlier, unpublished manuscript on partial deployment.

The sections below describe the first, **node-level simulator** ([experiments/run.py](experiments/run.py)).

## Trust model (explicit)
1. **Identity is not trust.** Every node has an Ed25519 key registered in a trusted `Registry`, which plays the
   role of an RPKI- or TRC-style trust anchor. A valid signature proves only that the sender controls a
   registered key.
2. **Authenticated advertisements.** Each node signs one `LinkAd` per link. A link enters the routing view only
   if **both** endpoints advertise it with valid signatures. Forged ads, where an attacker signs in another
   node's name, are rejected.
3. **Self-reported metrics are not trusted.** The routing latency of a link is the larger of the two endpoints'
   claims. Claims that differ by more than 20 % count as an inconsistency against both endpoints. Claimed
   reliability is used only by the deliberately naive `reliability` baseline.
4. **Trust comes from outcomes.** Each node's trust is a Beta(alpha, beta) reputation updated from delivery
   outcomes of the paths it was on. Two evidence models exist:
   - `e2e`: only end-to-end delivery is observable, so blame is shared across the path.
   - `per_hop`: assumes authenticated per-hop receipts, so blame goes to the dropping node.

   Newcomers, including Sybils, start at 0.5.
5. **Signed outcome reports.** Every outcome report is signed by its reporter and checked against the registry.
   Attackers (malicious nodes and, under open admission, Sybil identities) may submit fabricated reports
   (ballot-stuffing malicious nodes, badmouthing honest ones). Two acceptance policies are compared:
   `naive` (any registered signer), `flow_bound` (only physically attached nodes, i.e. reports must be bound to
   traffic the reporter actually sent) and `flow_bound_weighted` (additionally weighted by the reporter's trust;
   this backfires, see the paper), `local` (no report sharing: each source uses only its own observations), `agreement` (own evidence plus
   reports weighted by agreement with it) and `agreement_flow_bound` (agreement plus flow binding). Assumed honest: the registry.

## Strategies compared
`shortest` (advertised latency), `reliability` (self-reported reliability), `trust` (observed trust + latency),
`trust_multi` (two node-disjoint trust paths, one copy each).

## Adversaries
blackhole (drops all), grayhole (drops 30 %), attract_drop (advertises 10x lower latency and perfect reliability,
drops 80 %), colluding fake links between attract_drop nodes (a wormhole both colluders sign), impersonation
(forged ads), fabricated outcome reports from attackers and from Sybil identities (open admission), benign crashes of 15 % of nodes halfway through a run.

## Reproduce
```bash
pip install -r requirements.txt           # networkx, cryptography (matplotlib optional, for plots)
python3 -m unittest discover -s tests -v  # all tests, both simulators
python3 experiments/run.py 10             # all scenarios, 10 seeds -> results/<timestamp>/
```

## Simulation model and limits
100-node connected random geometric graphs. Link latency is 1 + 100 x distance ms; honest link loss is drawn
uniformly from 0.1-3 %. Each run has 40 epochs x 40 random honest flows (the first 10 epochs are warm-up).
Strategies are compared with common random numbers: the same topology and the same flows per seed.
Not modelled: queueing, congestion, dynamic link metrics, BGP policy, inter-domain structure, partial deployment,
real packet forwarding.

## Relation to existing work
- **SCION** provides path-aware routing with authenticated path segments and endhost path choice. E-TrustPath's
  question is orthogonal: *which* authenticated path to choose given observed forwarding behaviour.
- **Secure routing (S-BGP, BGPsec, RPKI)** authenticates route announcements but does not measure forwarding
  behaviour.
- **Reputation-based routing in ad-hoc networks** (watchdog/pathrater-style schemes, Beta reputation) is
  established. Applying it to authenticated path selection is not novel by itself; see docs/RESEARCH.md.

Documents: [docs/RESEARCH.md](docs/RESEARCH.md) | [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) |
[docs/PAPER_DRAFT.md](docs/PAPER_DRAFT.md) | [docs/DEVELOPMENT_LOG.md](docs/DEVELOPMENT_LOG.md)

## License
Apache-2.0 OR MIT.
