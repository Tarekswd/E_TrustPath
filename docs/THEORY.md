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
