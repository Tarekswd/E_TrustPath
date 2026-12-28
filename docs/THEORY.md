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
