# Theory behind H-E2, H-E3, H-E4 and H-E6

Numerical checks: `python experiments/theory_checks.py`. The tools (coupling, KL divergence, Bretagnolle-Huber
inequality, greedy submodular maximisation) are standard; what is specific is their use for evidence from a partly
deployed defence.

## Model
World M: AS x is malicious. World H: x is honest. Everything else is the same. Adopters choose paths by any (random,
adaptive) rule based on their past evidence. The evidence of a flow is its outcome plus any receipts. An honest AS
loses a packet with probability q0. The attacker drops a packet it takes for a non-adopter's with probability d on top,
so with probability q1 = q0 + (1 - q0) d, and treats a packet it takes for an adopter's like an honest AS does.

## Theorem 1 (what adopters cannot see)
(i) If the attacker recognises every adopter packet, the adopters' whole history of path choices and evidence has the
same distribution in M and H. Every test on it has true-positive rate = false-positive rate, for any number of flows.

*Proof.* Induction over flows. Before the first flow the histories are equal (empty). Given equal histories, the choice
rule picks the same path distribution. The outcome of the flow depends on x only through its treatment of this packet,
which is the honest one in both worlds. So the histories stay equal in distribution, and a test is a function of the
history (and of randomness independent of the world). QED

Condition: the adopters' evidence must not depend on what happens to non-adopters. Queueing that both groups share, or
complaints by non-adopters, would break it; so would probes that look like non-adopter traffic.

(ii) Suppose the attacker mistakes each evidence packet for a non-adopter's independently with probability eps, and
receipts show each drop at x exactly (the best case for the defender). Let kl = KL(Bernoulli(q0) || Bernoulli(q0 + eps
(q1 - q0))) and let N be the number of evidence packets that cross x. Any test has
false-positive rate + false-negative rate >= 1/2 exp(-E_H[N] kl).
So an error sum of at most delta needs E_H[N] >= ln(1 / (2 delta)) / kl.

*Proof.* Only packets crossing x carry information, one Bernoulli each. By the chain rule (adaptive choices add nothing,
since their conditional law is the same in both worlds) KL(P_H || P_M) = E_H[N] kl. Apply Bretagnolle-Huber. QED

Meaning: probes and mistakes of the attacker are the only source of evidence. More adopters, more real traffic or better
statistics cannot replace them. "infer" attackers (H-E1) have eps > 0 until they flag an adopter.

## Proposition 2 (dilution law)
Per real flow of an adopter through x: one success (x spares it) and p probes that look like non-adopter traffic. A probe
succeeds with probability 1 - d and then adds 1 success; it fails with probability d and adds s of a failure to x, where
s is the share of the blame that lands on x (1 with receipts everywhere). Link loss is ignored. The pooled failure share
converges to p d s / (1 + p (1 - d) + p d s). It is increasing in p and reaches tau at
p* = tau / (d s (1 - tau) - tau (1 - d)); if the denominator is <= 0, no number of probes is enough.
Judged apart, the share is d s / (1 - d + d s) for every p > 0: it does not depend on p, only its speed does.

*Proof.* Law of large numbers for both counts; solve for p. The limit as p grows is d s / (1 - d + d s), which exceeds
tau exactly when the denominator is positive. QED

For the earlier experiment (tau = 0.5, d = 0.8): even with perfect attribution p* = 1.67 probes per flow, above the 0.5
that H-B1 used. H-B1 could not have worked in the long run, and N1 (judged apart) could.

## Proposition 3 (largest drop rate that stays unconvicted)
An attacker that drops every adopter and non-adopter packet with rate d has long-run failure share
d s / (1 - d + d s). It stays below tau exactly if d < d* = tau / (tau + s (1 - tau)). With perfect attribution d* = tau;
blame that lands elsewhere (s < 1) raises it. *Proof.* As above. This is a long-run statement: a test repeated on little
data also convicts below d* by chance.

## Proposition 4 (receipt placement)
Take a set of paths. For a set R of receipting ASes, each path's intermediates split into segments that start at the
first intermediate and at each AS in R. A drop inside a segment makes the whole segment suspect, so a drop position
chosen uniformly gives an expected number of suspects proportional to C(R) = sum over segments of length^2.
F(R) = C(empty) - C(R) is monotone and submodular, so the greedy choice of n ASes reaches at least 1 - 1/e of the best
possible F.

*Proof.* On one path, adding x inside a segment with a intermediates before it and b from it on changes a contribution
(a + b)^2 into a^2 + b^2: a gain of 2ab >= 0. If R grows, x's segment can only shrink, so a and b do not increase and
the gain does not increase. Sums over paths keep both properties; the bound is that of Nemhauser, Wolsey and Fisher
(1978). QED

# Part 2: hiding the observers (H-J1 to H-J7)

Setting as above. The attacker sees every packet that crosses it, with source, destination and path, and may use any strategy, including
a learned one. It does not know who adopted. "Avoiding" adopters use their evidence to choose paths. "Silent" adopters choose paths
exactly as non-adopters do and only record what happens to their packets.

## Theorem 5 (nobody can spare a hidden observer without sparing the others)
Let V be what the attacker knows about a source when it decides about a packet, with law P_A for adopters and P_N for non-adopters. Suppose
P_N(E) <= e^eps P_A(E) + delta for every event E. If it drops non-adopters' packets with mean probability h_N, it drops
adopters' packets with mean probability h_A >= e^-eps (h_N - delta).

*Proof.* The drop probability is a function f(V) in [0, 1]. Integrating the assumption over the level sets {f > u}, u in [0, 1], gives h_N <=
e^eps h_A + delta. QED (This is the post-processing property of differential privacy; only its use here is specific.)

## Proposition 6 (acting on evidence reveals the observer)
Non-adopters always take the shortest candidate. Then an attacker that marks a source at its first other choice never marks a
non-adopter. An adopter that leaves the shortest candidate with probability r on each flow that crosses the attacker, independently,
gives it on average (1 - r)/r flows before it is marked, and for this attacker no finite eps with delta = 0 exists in Theorem 5 after the mark.

*Proof.* The number of flows before the first deviation is geometric. QED
So mixing in shortest-path flows only postpones the mark. Observers either act on what they learn or stay hidden, unless non-adopters
deviate too (bluffing).

## Theorem 7 (silent adopters)
Let S be a uniformly random set of k sources among the n that do not avoid (non-adopters and silent adopters), unknown to the attacker, and let
all n choose paths by the same rule, which does not depend on who is in S. Fix any attacker strategy. Until evidence of S is acted upon,
S is independent of all traffic and of all drops. Let h_i be the drop rate that source i suffers. Then
E[mean of h over S] = mean of h over all n sources, and P(mean over S <= mean over n - t) <= exp(-2 k t^2).

*Proof.* Traffic, path choices and the attacker's actions are functions of randomness that does not involve S, so S is uniform given all of
them. The mean over S is a sample without replacement from fixed numbers in [0, 1]; apply Hoeffding (1963). QED
The condition "until evidence is acted upon" matters: once attackers are convicted on the evidence of S, those on the paths of S are stopped first,
so silent adopters then suffer less than the rest (seen in grid H, where H-J1 failed for this reason; with conviction off the gap vanishes).
In Theorem 5 this is eps = delta = 0. The price is that silent adopters are harmed like non-adopters. The theorem needs S to be random:
a known list of adopters, or adopters that differ from others in their traffic, breaks it.

## Proposition 8 (the game against a counting rule)
The defender fixes tau; the attacker then chooses d, knowing tau. An attacker that is convicted stops for good. With silent adopters the evidence
is not diluted, so by Proposition 3 it is safe in the long run exactly if d < d*(tau) = tau / (tau + s (1 - tau)). Over a horizon that is long
compared with the time to a conviction, its best reply is a rate just below d*, and its harm per packet tends to d*. d* increases in tau, so
the defender's best threshold is the smallest one that honest ASes survive.

*Proof.* Any d > d* is convicted in finite expected time, so its harm per packet tends to 0 as the horizon grows; any d < d* does harm d. QED
In a short run, convictions take time, and a higher d can do more harm. The grid measures that case.

## The same structure elsewhere (no new experiment)
Theorems 1, 5 and 7 use only three facts: harm is chosen per target, an observer sees only its own treatment, and the observer's role may leak. They
are not specific to networks. Two known cases:
- *Platform audits.* A platform can recognise the auditor and answer it honestly (audit manipulation, "fairwashing"). This is studied in its own right,
  for example Garcia Bourree et al., arXiv 2305.13883 and 2505.04796. Theorem 1(i) is the case of a recognised auditor, Theorem 7 that of
  audits through a random set of ordinary users.
- *Route origin validation.* Stealthy hijacks (Chen et al., NDSS 2026) are related but not the same: there the defence itself removes the evidence,
  because validating neighbours filter the bad route. No attacker needs to recognise anyone. Only the last step carries over: a network that
  records without filtering sees more than one that filters.
- *BGP monitoring.* Birge-Lee et al., "Global BGP Attacks that Evade Route Monitoring" (PAM 2025), hide a hijack from public monitors: harm is
  kept away from known observers. This is Theorem 1(i) in routing, found before us; the observers' identity (public route collectors) leaks.
Hidden observers of droppers exist too, in wireless networks: Pu and Lim (MILCOM 2015) let nodes pretend to be harvesting energy while they
overhear their neighbours, and stealth probing (Avramopoulos and Rexford, USENIX ATC 2006) uses data packets as implicit probes. We did not
find the point made here, that in a partly deployed defence acting on evidence is what gives an adopter away, nor silent adopters.
The general trade-off between using information and being detected is also known: Wang, "Strategically Acting on Information", arXiv 2412.10564.

# Part 3: what gives a watcher away (H-K1 to H-K8)

## Theorem 9 (convictions leak little, because each one costs an attacker)
Setting of Theorem 7: S is a uniformly random secret set of k among n sources whose traffic and path choices do not depend on S. The attackers may adapt to
everything they see. S influences what they see only through convictions. Let at most M ASes be convictable, each at one of at most R instants or
never, and convictions be permanent. Then with L = (R + 1)^M:
(i) the attackers' whole view carries at most log2 L = M log2(R + 1) bits about S;
(ii) for every set G of g sources that they name, P(|G and S| >= x) <= L P(H >= x), with H hypergeometric (g draws, k marked among n). In
particular they name all of S (g = k) with probability at most L / C(n, k).

*Proof.* Fix all randomness that does not involve S (traffic, link losses, the attackers' coins). The view, and so G, is then a function of the
conviction record alone, because an adaptive attacker acts on nothing else that depends on S. There are at most L records. (i) The view has at most
L values given the fixed randomness, which is independent of S. (ii) G is one of at most L fixed sets; union bound. QED
So judging evidence only every B epochs divides R by B, and the bound falls with the logarithm. The bound says how much can leak at most, not how much
does. An attacker with many disposable ASes (large M) is not bounded usefully: with M log2(R + 1) >= log2 C(n, k) the theorem is empty.

## Theorem 10 (private path choice)
Non-adopters take the shortest of K candidates, but with probability b a uniformly random one. An adopter follows its own preference with probability r and the
non-adopters' rule otherwise. If r <= 1 - e^-eps and r <= (e^eps - 1) / (K / b - 1), then for each flow and each candidate p,
e^-eps <= P_A(p) / P_N(p) <= e^eps, and after F flows the ratio of the two laws is at most e^(F eps), whatever the preference and however it adapts to the past.

*Proof.* P_A(p) >= (1 - r) P_N(p) gives the lower side. P_A(p) <= (1 - r) P_N(p) + r and P_N(p) >= b / K give P_A / P_N <= 1 + r (K / b - 1).
Ratios multiply over flows. QED
With K = 8 and b = 0.2 the second condition is r <= (e^eps - 1) / 39: eps = 0.5, 1, 2 allow an adopter to act on 1.7, 4.4 and 16 % of its flows. An
adopter that must stay deniable can therefore hardly act at all: private choice is close to silence. This is ordinary randomised response; only the use is specific.

# Part 4: the limits of the model (docs/PREREG_REALISM.md; written before its results were read)

## Corollary 11 (delay, modification, any other per-packet harm)
Theorem 7 uses only that the harm h_i of source i lies in [0, 1] and does not depend on S. Let h_i be the mean over its packets of any harm in [0, 1]: lost, altered, later than a deadline,
or a weighted mix. The proof is unchanged, so silent adopters measure an unbiased sample of all of them. Locating the AS needs receipts that show the harm: a receipt that covers a hash of the packet turns an
altered packet into a missing receipt for the right packet, and a receipt with a time turns delay into a late receipt. An AS can lie about its own time only within the times that its two receipting
neighbours sign, so a delay is attributed to a segment between two honest clocks, as for loss. Clock error must be small against the deadline. An attacker that delays by less than the deadline does harm that is not counted.

## Corollary 12 (some silent adopters are known)
If the attackers know a subset E of S and nothing else about S, then given E the set S \ E is uniform among the subsets of size k - |E| of the other n - |E| sources, and Theorem 7 holds for them with n - |E| and k - |E|:
P(mean harm of S \ E <= mean harm of the other sources - t) <= exp(-2 (k - |E|) t^2). Exposure costs evidence in proportion; it does not break the defence as long as the unexposed evidence is judged. Judged together with E,
the known members look well treated and dilute the evidence as in Proposition 2 with a share |E|/k of spared flows: the pooled failure share falls from q to about (1 - |E|/k) q. This matters for tau: with q near 0.8 and tau = 0.2, more than 3/4 of
the silent adopters must be known before the pooled share falls below tau (perfect attribution).

## Corollary 13 (Sybils and infiltrators)
Let the silent set be drawn at random from n sources of which the attackers control c. On average they obtain k c/n of its places. If members do not learn who else is a member, an infiltrator reveals
only itself, so Corollary 12 applies with E = the infiltrators. What must be limited is c/n: draw among certified ASes, one place per AS, and not among addresses or accounts, which cost nothing.
The average k c/n needs a draw that others can verify (added 2026-12-31). If each AS tosses a private coin and merely claims the result, every infiltrator claims to have won. With a share rho = k/n of the honest ASes drawn, infiltrators
are then a share c / (c + rho (n - c)) of the claimed members, not c/n: for c/n = 0.1 and rho = 0.25 this is 0.31. Remedy: one certified key per AS, registered before a public random seed is drawn; an AS is a member iff VRF(key, seed) is below a threshold.
Only the owner can evaluate it and everybody can check a proof. The size |S| is binomial; given |S| = k it is a uniform k-subset of the sources, so Theorem 7 holds conditionally. The proof goes to the collector only.
Infiltrators can also report false failures. If every report must cite receipts, a lie is refuted whenever a receipting AS behind the accused one received the packet. What remains are lies about packets with no later
receipt. A quorum of q distinct reporters blocks groups of fewer than q infiltrators completely.

## What is not solved
Attacks below the thresholds (a drop share below tau, a delay below the deadline); an attacker that controls who draws the set or collects the reports; sources whose traffic differs from the others so much that
"the same rule" does not hold; and who acts on a conviction, which is a question of contracts and law and not of the mechanism.

# Part 5: a few chosen victims (docs/PREREG_ADAPTIVE.md; written before the results of grid P3)

## Proposition 14 (what an attack on v victims costs and hides)
Setting of Theorem 7, k silent adopters among n sources. The attackers harm only a set V of v sources, chosen without knowledge of S.
(i) No silent adopter is among the victims with probability C(n - v, k) / C(n, k) <= (1 - k/n)^v.
(ii) If the silent sources cross an AS x equally often and x drops a victim's packet with probability q, the pooled failure share at x has expectation q v / n. It stays below tau on average whenever v < n tau / q.

*Proof.* (i) V is independent of S, so S avoids V with the hypergeometric probability; the product form is a product of v factors (n - k - i) / (n - i) <= 1 - k/n. (ii) Given S, a share |S and V| / k of the pooled packets
belongs to victims; its expectation is v / n. QED
With q = 0.8 and tau = 0.2, pooling misses attacks on fewer than a quarter of the sources, even if silent adopters are among the victims; at tau 0.08, a tenth. Judging each reporter alone removes (ii) but not (i), needs enough packets per reporter,
and lets one liar convict. The same holds if the attackers choose destinations instead of sources: if packets to a share f of the ASes are dropped and the silent sources' packets to all destinations cross x equally often, the pooled share has expectation q f. This is a limit of any defence that measures averages: the fewer the victims, the less the evidence and the less the total harm, but not the harm to the victims.

## Theorem 15 (conviction with a guarantee)
Let x be honest. For each reporter r and each of its packets that x forwarded (success) or that is lost with x among the suspects (failure), r's wealth is multiplied by (1-q)/(1-q0) or q/q0, q > q0; let it be averaged over a fixed set of q. Let R(w) be the
product over the reporters of 1 - w + w * wealth, W the average of R(w) over a fixed set of w. For convicted ASes C and an AS y, leave out the failures with a suspect in C or y, and leave out the L richest reporters. Convict x if W >= N / alpha for every
choice of y (and for none), N the number of judged ASes. Assume (a) given the past, a packet that enters a stretch without attackers is lost there with probability at most q0; (b) at most L reporters lie; (c) at most one attacker that is not convicted yet is
ever a suspect together with x. Then the probability that any honest AS is ever convicted is at most alpha, whatever paths the reporters choose, whomever the attackers spare, and however often the evidence is judged.

*Proof.* Let M be W computed from the honest reporters' packets, without failures that have an attacker among the suspects. For one packet, the expected factor given the past is 1 + (q - q0) (P(failure)/q0 - P(success)/(1 - q0)) <= 1 by (a). Path choices and sparing are
part of the past or cancel failures, which lowers the factor. A mixture 1 - w + w * wealth keeps this property, and so do products over reporters, since a packet belongs to one reporter, and averages. So M is a nonnegative supermartingale with M_0 = 1, and P(sup M >= N/alpha) <= alpha/N by Ville.
If x is convicted, take y = the attacker of (c): no failure that is left has an attacker as suspect. Leaving out the L richest reporters leaves at most the wealth of any set that lacks at most L reporters, among them the honest ones, unless one of the L has wealth
at most 1; then all remaining ones have, too, and W <= 1. Hence M >= N/alpha at that time. A union over the honest ASes ends the proof. QED

A reporter whom the attackers spare forever costs a factor 1 - w at most, so spared packets cannot dilute the evidence without limit as in Proposition 14 and the dilution law. Known tools: betting and Ville's inequality; mixtures over the unknown share of affected streams (Xie and Siegmund);
leaving out the largest statistics against corrupted sensors (Fellouris, Bayraktar, Lai) and in partial conjunction tests (Benjamini and Heller). New is their use here: suspicion shared between ASes, reporters who choose paths, and attackers who choose reporters.

## Proposition 16 (what no rule can do against liars)
Suppose a rule convicts an honest AS with probability at most alpha whenever at most L reporters lie. If only L or fewer reporters hold a failure with x among the suspects, the rule convicts x with probability at most alpha, even if x is an attacker.

*Proof.* Compare the world in which x drops these packets with one in which x is honest, forwards them, and the same L reporters claim the same failures; receipts that would refute them are absent in both. The evidence has the same distribution, and in the second world the probability is at most alpha. QED
This needs that lies cannot be refuted. Hence there are two ways out: more reporters per attacker, or evidence that refutes lies.

## Theorem 17 (what an AS that is not convicted can have done)
Rule of Theorem 15 with bets Q, stakes W and N judged ASes. Suppose x is not convicted when the evidence is judged. Then there is an AS y (or none) such that the following holds for the evidence that is left without the failures that y or a convicted AS could
explain and without the L richest reporters. Let n be its packets, b its failures, R its reporters. For all q in Q and w in W

  b log(q/q0) - (n - b) log((1-q0)/(1-q)) < K,   K = log(N |W| / alpha) + R log(|Q| / w).                                   (1)

So b/n < (c + K/n) / (log(q/q0) + c) with c = log((1-q0)/(1-q)). For fixed R the bound falls to c / (log(q/q0) + c) as n grows; with q0 = 0.05 and the smallest bet q = 0.15 that is 9.2 %. It tends to q0 as q tends to q0.

*Proof.* Not convicted means W < N/alpha for some choice of y. W is at least R(w)/|W|, each factor of R(w) is at least w * wealth >= (w/|Q|) * wealth(q), and the product over the reporters of wealth(q) is (q/q0)^b ((1-q)/(1-q0))^(n-b). Take logarithms. QED

**No rule with the guarantee gets below q0.** An attacker that drops so that every stretch through it loses at most the share q0 satisfies (a) of Theorem 15. To the rule it is an honest AS, and it is convicted with probability at most alpha.

## Corollary 18 (damage to everybody else, before the first conviction)
Setting of Theorem 7: S is a uniformly random secret set of k among n_s sources with the same path rule. Each source sends at most m packets up to time T. Let D be the packets of all n_s sources that x dropped up to T, and D_S those of S. For every u > 0
  P(no conviction was enforced before T, and D > (n_s/k) D_S + n_s m u) <= exp(-2 k u^2).
If no other AS can explain the failures at x and L = 0, then D_S <= b, and (1) bounds D on that event.

*Proof.* Consider the run in which convictions are never enforced. There D and the drops d_i of source i do not depend on S (Theorem 7), d_i/m is in [0, 1], and Hoeffding's inequality for samples without replacement gives the bound. On the event that no conviction was enforced before T, both runs are identical up to T. QED
Conditioning on "not convicted" alone would be wrong, because the convictions depend on S; the event is therefore part of the probability. After j enforced convictions, count the possible records as in Theorem 9: the right-hand side grows by the factor (N J)^j, J the number of judgements,
which is useless for small k. The corollary does not cover aimed packets (below): members that aim do not send the same traffic as others.

## Theorem 19 (several attackers under shared suspicion)
Rule of Theorem 15, but for a number J >= 0: convict x if W >= N / alpha for every set Y of at most J ASes, where the failures with a suspect in Y or in C are left out. Assume (a) and (b), and (c_J): at most J attackers that are not convicted yet are ever suspects together with the same honest AS.
Then the probability that any honest AS is ever convicted is at most alpha. For J = 1 this is Theorem 15. If J is at least the number of other suspects, only failures with x as the sole suspect count, and (c_J) is not needed.

*Proof.* As for Theorem 15, with Y = the set of the attackers of (c_J): no failure that is left has an attacker as suspect. M, the wealth of the honest reporters without failures that have an attacker among the suspects, does not depend on J. For the last sentence, take Y = all other suspects. QED

The minimum over Y need not be searched in full: leaving out more failures never raises W, so a branch ends with "holds" if W stays high without all ASes that are still free, and with "fails" as soon as W is too low (certify.py, exact).

## Proposition 20 (what no rule can do against shared suspicion)
Suppose a rule convicts a given honest AS with probability at most alpha whenever at most J attackers, not convicted yet, are suspects together with it. If the other attackers that are ever suspects together with x belong to Y, and in every run there is a set Y, |Y| <= J, fixed in advance, such that each failure with x among the suspects also has a member of Y among them, then the rule convicts x with probability at most alpha, even if x is an attacker.

(Condition on the other attackers added 2027-01-01: without it, world 2 below could have more than J attackers next to x.)

*Proof.* World 1: x drops. World 2: x is honest, the members of Y are attackers, all others are as in world 1, and each packet that x would have dropped is dropped by a member of Y among its suspects. Colluding attackers can do so: they know the strategy of x and share its random numbers; if the member of Y comes after x on the path, x forwards the packet and the member drops it and withholds its receipt if it
issues any, as does a member before x. The failure then has the same suspects, because all of them lie between the same two receipts. So the evidence has the same distribution in both worlds, and in world 2 the probability is at most alpha. QED
Together with Theorem 19: J co-suspects cost evidence because they must. What helps is evidence that separates the ASes: receipts that cut the path between them, or members that reach x on paths without the members of Y.

## Theorem 21 (accounts per destination)
Theorems 15 and 19 hold if each reporter splits its bets among accounts, as long as the account of a packet is fixed before its outcome, for example by its destination, and if W is the average over several such splits. The factor of reporter r in one split is the product over its accounts of 1 - w + w * wealth(account).
For each split and each w, leave out at most L reporters, those whose factors raise the product most.

*Proof.* Let M be the average of the same products over the honest reporters, without failures that have an attacker among the suspects. A packet belongs to one account of one reporter in each split, and its expected factor given the past is at most 1; products over accounts and reporters and averages over w and splits keep this.
So M is a nonnegative supermartingale with M_0 = 1. For one split and one w, leaving out the at most L reporters that raise the product most gives the smallest product that leaving out any set of at most L reporters can give, in particular the set of the liars. So it is at most the product over the honest reporters, and W <= M. The rest is as in Theorem 15. QED

Why it helps: an attacker that spares most destinations leaves most accounts of a reporter without failures. Each of these costs at most the factor 1 - w, whereas in a single account every spared packet divides the evidence. The mixture with the unsplit bets costs at most the factor 2 in W. In Theorem 17, K grows by log 2 for the unsplit part.

## Aiming by destination (grid X; no theorem, one remark)
Theorem 15 holds "whatever paths the reporters choose", and destinations are part of that choice: the proof uses only that a choice is made before the packet is sent. So members may look at the evidence so far, suspect an AS on weak grounds and send further packets to its customers, and the same evidence may be used
to suspect and to convict. No fresh sample is needed. What aiming gives up is Theorem 7: the traffic of a member differs from that of others, so an attacker that looks at destinations can learn something. Grid X measures both sides.
