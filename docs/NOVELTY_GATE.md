# Novelty gate T: partial deployment of trust-aware path selection in a path-aware Internet

Date: 2026-11-23. Verdict: **PASS with narrowing (preliminary)**.

## Queries run
- "partial deployment path-aware networking SCION path selection reputation observed reliability malicious ASes evaluation"
- "partial deployment trust-aware reputation path selection SCION multipath malicious AS adopters evaluation"
- "partial deployment" + path selection + SCION/path-aware + adversarial ASes + reputation/monitoring
- "detecting malicious packet-dropping ASes end-to-end measurements network tomography adversarial inter-domain path selection"

## Closest prior work and how it differs
| Work | Scope | Difference |
|---|---|---|
| Lychev, Goldberg, Schapira, *BGP Security in Partial Deployment: Is the Juice Worth the Squeeze?*, SIGCOMM 2013 (doi:10.1145/2534169.2486010, arXiv 1307.2690) | Partial deployment of S*BGP | Control-plane origin/path authentication; no data-plane reputation or endhost multipath |
| Gill, Schapira, Goldberg, *Let the Market Drive Deployment*, SIGCOMM 2011 | Adoption dynamics of BGP security | Same |
| Zhang et al., *Packet-dropping Adversary Identification for Data Plane Security*, CoNEXT 2008 (ETH NetSec) | Localising packet-dropping adversaries | **Closest to H-T3.** Must read: does it consider partial deployment of the localisation scheme? If yes, H-T3 narrows to the interaction with path selection |
| Chiu et al., *Stealthy DGoS Attack against Network Tomography*, 2021 | Attacks on tomography; detection of links that discriminate between paths | Relevant to the adopter-aware/conflicting attackers (H-T2, H-T4) |
| Legner et al., EPIC, USENIX Security 2020; Kim et al., OPT, SIGCOMM 2014 | Path validation | Full-deployment mechanisms; no reputation-based selection |
| van Veen 2024 (MSc thesis, SIDN Labs); arXiv 2509.04695 (SCIONLab path dynamics); ScionPathML | Requirement-based SCION path selection; path measurements | No adversarial ASes or partial deployment |
| Buchegger & Le Boudec 2004 | Deviation test for second-hand reputation | MANET; already cited |

## Verdict and narrowing
No evaluation was found of partial deployment of reputation- or observation-based path selection on a path-aware AS
topology. H-T3 (partial receipts) is the riskiest part: it depends on Zhang et al. 2008.

## Zhang, Jain, Perrig, CoNEXT 2008 (read in full 2026-11-25, netsec.ethz.ch/publications/papers/xin_conext08.pdf)
- Setting: one source-destination path. "We assume that the source shares a pairwise symmetric key with each
  intermediate node on the path", so every node on the path runs the protocol (full deployment).
- Mechanism: secure acks with onion reports. PAAI-1: "every intermediate node sends an ack for only a selected
  fraction of data packets". PAAI-2: "only one selected intermediate node sends an ack for each data packet". The
  subset is a per-packet secret sample among nodes that all participate, not a fixed set of deploying nodes.
- Evaluation: simulation on a single example path (Figure 1), detection time and storage per protocol. No AS
  topology, no partial or incremental deployment (the words do not appear), no path selection or reputation.
- Consequence for H-T3: not covered. H-T3 asks which *fixed* fraction of ASes must deploy receipts, placed by
  degree vs at random, on a CAIDA topology, feeding end-host path selection. PAAI-2 is the closest idea (fewer
  reporting nodes per packet) and must be cited and contrasted; its onion reports are what a deployed receipt
  would use against ack-dropping framing, which our simulator abstracts away.

## Chiu and He, IEEE TNSE 2021 (checked 2026-11-26 via a question-answering pass over par.nsf.gov/servlets/purl/10219942, 14 pages; not read line by line)
Full title: *Stealthy DGoS Attack Against Network Tomography: The Role of Active Measurements*,
doi:10.1109/TNSE.2021.3070990 (the INFOCOM 2020 / ToN 2021 *DeGrading of Service Under the Watch of Network
Tomography* is the companion paper; not checked).
- Threat model: "an attacker inside the network" that controls "a subset L_m of links" and manipulates "different
  packets traversing the same link differently", "maximally degrading the performance of targeted paths without
  exposing the manipulated links to network tomography". Same family as our adopter-aware/discriminating attacker.
- Defender: chooses "the best set of measurement paths under a budget constraint" (Stackelberg game, MIQP plus a
  greedy algorithm). This is budgeted monitor placement, the closest analogue to H-T3's "which fraction of ASes
  deploy receipts, by degree vs at random".
- Not covered: routing is fixed shortest paths; no end-host path selection, reputation or trust; inference of link
  metrics, not avoidance. Topologies are PoP-level (Bics, BTN, Colt, Cogent) and router-level (AS 20965, AS 8717),
  not an AS-level Internet topology.
- Consequence: H-T2/H-T4 must cite it as the tomography analogue of a discriminating attacker; H-T3 must cite its
  budgeted path selection as related placement work. Verdict for H-T3 unchanged: the combination (fixed partial
  deployment of receipts on a CAIDA AS topology feeding end-host path selection) is not covered.

## Still to do
- Check Stefan Schmid's "End-Host Path Selection" work (seen on his homepage) and SCION path-selection papers from
  ETH NetSec, 2020-2026.

## Check of the completion-plan hypotheses (2026-11-27, before implementing docs/COMPLETION_PLAN.md)

Queries: web "on-off attack trust management forgetting factor reputation system defense"; research index "Thompson
sampling multi-armed bandit path selection adversarial packet dropping nodes reputation routing"; web "SCION
end-host path selection security malicious AS reputation path-aware networking Schmid"; the SCION publication list
(scion-architecture.net/archive/pages/publications/).

| Work | What it covers | Consequence |
|---|---|---|
| Srivatsa, Xiong, Liu, *TrustGuard*, WWW 2005 (abstract read) | reputation against "strategic malicious nodes that continuously change their behavior", fake-transaction flooding, dishonest feedback | on-off attackers vs reputation memory is a known problem: H-T5 is not a contribution by itself |
| IoT on-off detection (e.g. "A Smart Trust Management Method to Detect On-Off Attacks in the IoT"; title and snippet only) | on-off detection in trust management | same |
| Talebi et al. arXiv 1309.7367; Zhu & Modiano arXiv 1810.10637; Zhou, Cheng, Wu arXiv 1610.03348 (abstracts) | online shortest-path routing as a combinatorial bandit with end-to-end feedback, including adversarial link states | bandit / Thompson exploration for routing is known: H-T7 is an application, not a contribution |
| Pappas, Reischuk, Perrig, *FAIR*, ICNP 2015 (read, QA pass) | forwarding accountability: transit ASes mark packets, traffic-profile violations give proofs of misbehaviour; "benefits also in sparse deployment"; DDoS use case, CAIDA traces | closest new work to H-T3 (evidence under sparse deployment); no per-AS reputation, no path selection, no partial adoption of selection. Cite and contrast |
| Scherrer, Legner, Perrig, Schmid, *An Axiomatic Perspective on the Performance Effects of End-Host Path Selection*, PERFORMANCE 2021; Scherrer et al., *Incentivizing Stable Path Selection*; Lee et al., *Source-Based Path Selection: The Data Plane Perspective*, CFI 2015 (titles/snippets) | performance and stability of end-host path selection | performance, not adversarial ASes; no overlap with H-T1 to H-T4 (titles only, not read) |

Verdict:
- **Still uncovered (the contribution):** partial deployment of trust-aware path selection on an AS topology,
  the adopter-aware attacker (H-T2), partial receipts placed by degree (H-T3, now contrasted with FAIR), and the
  agreement filter under conflicting attackers (H-T4).
- **Known in general (H-T5 on-off vs forgetting, H-T6 reputation-gaming attacker, H-T7 bandit exploration):** run
  them as robustness checks of the AS-level design, citing TrustGuard and the bandit-routing papers, not as
  contributions.
- **Not novelty work (H-T8 scale):** needed for credibility only.


## Re-check (2026-11-29)

Queries (web search): partial deployment + trust-aware path selection + SCION/reputation; reputation-based
inter-domain routing with incremental deployment and packet-dropping ASes; end hosts learning which ASes drop
packets; "adopter-aware" attackers under partial deployment.

| work | what it does | overlap with E-TrustPath |
|---|---|---|
| Gill et al. (S*BGP partial deployment); Chan et al., SIGMETRICS 2006 (adoptability); BGP-iSec, NDSS 2024 | partial deployment of control-plane route authentication, downgrade attacks on non-adopters | partial-deployment methodology; control plane only, no data-plane trust learning |
| AS-CRED; distributed reputation for cooperative routing protection (abstracts) | reputation of ASes from BGP announcements, incrementally deployable | control-plane reputation, not delivery-based path choice |
| 007 (Arzani et al., end-host blame for TCP drops) | end hosts rank links by drop blame | data-centre links, no path selection, no partial deployment |
| PathRater (ad hoc); Tor trust-aware path selection (TAPS) | rate nodes/relays, pick best path | not AS level, no partial deployment |
| FABRID (USENIX Sec 2023) | attestation-based path policies in path-aware networks | path choice by attested properties, not learned delivery trust |

Verdict: the contribution stands. Partial-deployment analysis is standard for BGP security (cite Gill et al.,
Chan et al., BGP-iSec as methodology), and end-host blame/rating exists in other settings (cite 007, PathRater,
TAPS); none combines delivery-learned trust, path choice over SCION-like candidates and partial deployment, nor an
attacker that discriminates adopters from non-adopters. Not covered: paywalled full texts.

## Full audit, claim by claim (2026-11-29, before writing the ACNS paper)

All references re-verified (Crossref, arXiv API, RFC Editor, author pages): docs/REFERENCES.md. Corrections made:
Chan et al. is SIGMETRICS 2006 (was "SIGCOMM"); Beta Reputation author order is Jøsang, Ismail; Talebi et al. is
IEEE TAC 2018; arXiv 1610.03348 is "Near Optimal Adaptive Shortest Path Routing ... under Adversarial Attack";
AS-CRED is a 2010 technical report; Lychev et al. conference DOI is 10.1145/2486001.2486010. No existing system named
"E-TrustPath" was found (one web search).

New queries this round: similarity/credibility-weighted second-hand reputation; partial deployment of path
validation; PQ signatures in BGPsec/RPKI/SCION control planes; cheap checks before signature verification (DoS);
"E-TrustPath".

| claim | verdict | must cite |
|---|---|---|
| C1 partial deployment of delivery-learned trust path selection on an AS topology (H-T1) | novel as a combination; partial-deployment methodology is standard | Lychev 2013, Gill 2011, Chan 2006, BGP-iSec 2024, FC-BGP |
| C2 adopter-aware (discriminating) attacker defeats adopters' detection but not non-adopters (H-T2) | novel in this setting; discriminating attackers known in tomography | Chiu & He 2020/2021 |
| C3 partial receipts placed by degree (H-T3) | novel combination; sparse/partial deployment of accountability known | FAIR 2015, FC-BGP, Zhang 2008 (PAAI) |
| C4 agreement-weighted shared trust under conflicting attackers (H-T4) | mechanism NOT novel (similarity-weighted credibility); only its AS-level partial-deployment behaviour is new | PeerTrust 2004, Buchegger 2004, EigenTrust 2003 |
| C5 forgetting vs on-off attackers (H-T5-AS) | known problem; robustness check only | TrustGuard 2005 |
| C6 trust closes 77-82 % of random-to-oracle gap; oracle ceiling (baselines) | evaluation result, no novelty claim needed | - |
| C7 full CAIDA graph: attacker fraction is not comparable across graph sizes | methodological observation; state it, do not claim it as a contribution | - |
| C8 PQ (ML-DSA) signatures on ads and reports: 24-51x bytes, > 1 packet | new measurement for a trust-aware path-selection control plane; PQ for RPKI is studied | pqRPKI, draft-yoshikawa-sidrops-pqc-rpki, FIPS 204 |
| C9 verify-before-policy amplification and its fix | principle known; contribution is the PQ cost figure only | Dong/Liu/Ning 2008, Rangasamy 2011, KeyTrap 2024 |

Paper framing that follows: lead with C1-C3 (the contribution), present C4 as an application of known
credibility weighting, C5-C9 as robustness, baselines and deployment cost.

## Last check before submission of paper_v2 (2026-12-31)

Queries: about 30 keyword searches (OpenAlex, arXiv index, web) and the papers citing Stealth Probing, Faultprints, RFL, D3, ShortMAC, Goldberg et al., VPM,
FAIR, coward attacks, Chiu et al. and the two BGP stealth papers. Read: abstracts of all works below; text passages of NANO, 007, retroactive sampling, Debuglet, secure traceroute, NetPolice.

| work | overlap | consequence |
|---|---|---|
| NANO (Tariq et al., CoNEXT 2009) | clients record their ordinary traffic passively, because ISPs can favor probes | passive observation is NOT new and is no longer worded as if it were; new are the leak through path choice, the random secret set and its guarantee |
| 007 (Arzani et al., NSDI 2018) | equal division of blame (1/h votes) and removal of explained votes | our blame rule and the greedy step of the slow rule are theirs; now credited |
| Retroactive sampling (Nikolopoulos et al., SIGMETRICS 2019) | a network must not know which packets are sampled | hides packets, not sources; also the way to realize receipts for a random sample |
| Debuglet (ICDCS 2024), secure traceroute (2003) | probes must look like data | same distinction |
| VeriFLo (ESORICS 2025), ID-INT (CNSM 2024) | recent inter-domain localization; authenticated telemetry for SCION | cited as mechanisms |
| NetPolice (IMC 2009) | ISPs differentiate by previous AS | shows that discrimination by origin occurs |
| Mizrak et al. (TPDS 2009) | predicts congestive losses from queues | alternative to our slow rule where queues are known |

Verdict: no earlier work found on on-path attackers that infer from path choices who collects evidence, or on observers that give up avoidance for that reason.
Limit: search engines and abstracts; paywalled full texts were not all read.

### Second pass (2026-12-31)

About 40 more queries (OpenAlex, Crossref, web) outside the narrow topic: economics of hidden protection, secret committees, selective attacks, anonymity, honeypots, robust aggregation. Read: abstracts.

| work | overlap | consequence |
|---|---|---|
| Ayres and Levitt (QJE 1998), Gonzalez-Navarro (AEJ Applied 2013) | hidden car trackers deter theft of all cars, visible protection may shift crime, buyers get < 10 % of the benefit | the general principle "hidden protection is a public good" is NOT new; cited in related work and costs. New here: packet dropping, the leak through path choice, the guarantee |
| Algorand (SOSP 2017), RFC 9381, ring VRFs (ePrint 2023/002) | secret, provable self-selection | found a gap: a private coin cannot be checked, so all infiltrators would claim membership; the paper now proposes a verifiable draw (not implemented) |
| Warner (1965), Yin et al. (ICML 2018) | randomized response; trimming | credited where used |
| tulip (SOSP 2003), LIFEGUARD (SIGCOMM 2012), ASwatch (SIGCOMM 2015) | locating ordinary faults; AS reputation | cited |

Verdict unchanged. Same limit as above.

### Third pass (2026-12-31)

Topics: cheating only under test, measurement cheating in Tor, mix networks, covert adversaries, security games, traffic concentration. Read: full texts, except speed tests (abstract) and covert adversaries (publisher's excerpt).

| work | overlap | consequence |
|---|---|---|
| Diaz et al., mix networks with verifiable measurement packets | a lottery turns a random part of the clients' packets into measurements that no node recognizes beforehand | the strongest form of hidden probes found; cited with the difference: it hides packets inside a mix network, where senders are hidden and routes random. Path choice as a leak does not arise |
| Dingledine et al., reputation in mix networks | test messages | cited |
| PeerFlow; deflation attacks on Tor measurement | relays recognize their measurement | cited: being good only under test is NOT new |
| Emission defeat devices; speed tests | the same outside anonymity networks | cited |
| Covert adversaries (Aumann, Lindell) | adversaries that cheat only if unlikely to be caught | cited |
| Labovitz et al. (SIGCOMM 2010) | traffic concentration | basis of the uneven-traffic test |
| Spoiled Onions; Stackelberg security games | scanning for bad exits; randomized placement | read, not cited: the point is covered by the works above |

Verdict: still no earlier work found on inferring observers from path choice, or on observers that give up avoidance for that reason. The claim is now narrower: against a simple threshold attacker, not being marked is enough (grid U).

### Fourth pass (2026-12-31 and 2027-01-01): certified conviction and aiming by destination

Queries: about 15 (arXiv index, web, Consensus). Read: full text of MixTom and Concilium, introduction and related work of Arrigoni et al.; abstracts of the rest.

| work | overlap | consequence |
|---|---|---|
| MixTom (Wu and Song, arXiv 2612.47776, 30 Dec 2026); SMRT (DSC 2022, known only through MixTom) | locate dropping mixes from path results; later rounds prefer paths with suspicious links; probes replace cover messages so that traffic looks the same | concentrating probes on suspects is NOT new, also against malicious nodes. Different: one manager probes, sources do not gain or lose by their paths, attackers that infer probing from traffic patterns are out of scope, threshold without a guarantee |
| Rish et al. 2005 (active probing), Arrigoni et al. 2021 (progressive tomography) | next probe chosen from earlier results, ordinary failures | cite |
| Zhou et al. (arXiv 2605.07002), Bortolato (2611.37583) | betting tests stay valid if samples are chosen on the way | that re-use of evidence is valid is NOT new; we only apply it |
| Fellouris, Bayraktar, Lai 2016; Benjamini and Heller 2008; Xie and Siegmund | leave out the largest statistics; mixtures | tools of Theorem 15, credited there |
| Concilium (DSN 2007) | accusations with a bounded error, overlay forwarding | cite: bounding false accusations is NOT new; there with a fixed model and no observers that attackers avoid |
| Ramtin, Nain, Towsley 2025 (2509.17778) | damage a covert adversary can do before detection | cite next to Theorem 17; one stream, no sources that are spared |

Verdict: no earlier work found that (a) bounds false convictions when attackers choose whom they spare, suspicion is shared and some reporters lie, together with the matching impossibility (Proposition 16); (b) lets hidden members aim through destinations and measures what it costs attackers to look at them.
Limit: index searches; paywalled texts not read.

### Fifth pass (2027-01-01): several attackers under shared suspicion, accounts per destination

Queries: identifiability of failed nodes, guarantees against false accusation with several adversaries. Read: abstract, definitions, conditions and conclusion of the first two; the rest as search excerpts.

| work | overlap | consequence |
|---|---|---|
| Ma et al., node failure localization via network tomography (IMC 2014), and follow-ups | up to k failures are identifiable if no k nodes cover all measured paths through another one | the covering condition of Proposition 20 is NOT new for ordinary faults; cited there. New: attackers that choose what they drop and withhold, and a bound on false convictions |
| Barak, Goldberg, Xiao (EUROCRYPT 2008) | secure localization on one path needs a secret key at every node | cited: our rule works without receipts because it combines many sources and paths and accepts a stated error |
| mixtures over affected streams (cited since pass 4) | bets spread over streams | accounts per destination (Theorem 21) apply this idea; only the use against attackers that choose destinations is ours |

Verdict unchanged for the main claim. Theorems 19 and 21 are extensions of known tools, and the paper says so.
