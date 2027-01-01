# Pre-registration: members that aim by destination (grid X)
Written 2027-01-01 after pilots on seeds 1-2 (m = 10 %) and before any run of the grid. Grid W (PREREG_CERTIFY.md) was still running and its results had not been looked at. **New seeds 451-480**, 30 per cell, m = 5 % and 10 %, silent adopters (half of the adopters), attackers infer 0.3,
otherwise as in PREREG_REALISM.md. Paired sign-flip tests, Holm over all hypotheses of the grid.

**Why.** Proposition 16: an attacker that few members observe cannot be convicted by any rule that is safe against as many liars. Silent adopters keep ordinary paths, so they cannot look for more evidence by choosing paths. They can by choosing destinations.

**New option `aim`**: each epoch, each silent adopter sends n extra packets, each to a customer of a transit AS that it reaches on its shortest path through that AS. Target `all`: any transit AS that is not convicted. Target `suspects`: with probability 1/2 an AS whose failure share is at least 0.05 so far, else any.
Control `anywhere`: the same number of packets to random destinations. In everything else an aimed packet is treated like any other flow of its sender, by the sender and by the attackers (also in what the attackers learn about it).
**New attacker `eyes` = e**: colluding attackers spare each source that they have seen send to more than e different destinations. **New `roam`** = 0.3: that share of everybody's ordinary flows goes to random destinations. Without it, ordinary sources use 10 destinations only, and e = 10 singles out the members that aim.
**The attacker that knows the certified rule** is the sweep over its drop rate: we report its best reply, the rate with the largest share of other sources' crossing flows dropped.

**Known from the pilots** (2 seeds, attackers convicted of 28, certify L = 0): no aim 9.5, anywhere 11.5, all 11.5, suspects 21.5 (n = 3) and 16 (n = 1); L = 3: 1.5 without aim, 10 with; keeping the same aimed destinations for 10 epochs loses most of the gain (13), so they change every epoch;
15 victims: no gain; drop 0.1 and 0.2: nobody is convicted; attackers with eyes drop about half as much (they spare many ordinary sources), with or without aim; without roam and with e = 10 most of the gain is lost (12 with n = 1).

Hypotheses, each at m = 5 % and 10 %; "aim" means n = 3, suspects; "gain" means aim minus no aim:
- H-X1: aim convicts more attackers than `anywhere`, rule certify. H-X2: the same, rule `now`. H-X3: aim raises the delivery of non-adopters, certify.
- H-X4: aim convicts more attackers with L = 3. H-X5: with L = 8.
- H-X6 (two-sided): attackers convicted, `all` minus `anywhere`, certify.
- H-X7: aim lowers the damage of the best reply over drop rates 0.1, 0.2, 0.3, 0.5, 0.8, certify.
- H-X8: with roam, the best reply over e = 0 (no eyes), 10, 20, 30 does less damage against aim than against no aim, certify.
- H-X9: against members that aim, with roam, eyes with e = 20 lower the attackers' own damage compared with no eyes.
- H-X10 (two-sided): gain in convictions without roam at e = 10 (the worst case for aim).
- H-X11 (two-sided): gain in convictions with 15 victims, certify. H-X12: gain without any receipts, certify.
- H-X13: with 3 liars among 75 members, both aiming, certify L = 3 convicts fewer honest ASes than `now`.
- Reported without a test: share of runs with a false conviction by certify where its assumptions hold (no more than L liars), which should be at most 0.05; extra packets; n = 1; 30 % liars with and without confirming destinations; destinations 0.25.

**Limits known in advance.** Attackers judge a source by the number of destinations only; one that knew which ASes are suspected could look for sources that turn to their customers. Members that lie can direct the aim of the others (the suspects are common knowledge among members).

**Related work, checked before writing.** Choosing probes after earlier results is known: active probing (Rish et al. 2005), progressive tomography (Arrigoni et al. 2021), and for malicious nodes MixTom (Wu and Song, arXiv 2612.47776, 30 Dec 2026), where a manager sends more probes through suspicious links of a mixnet and leaves attackers that infer probing
from traffic patterns out of scope. Testing by betting with samples chosen on the way is known, too (audits: arXiv 2605.07002). What we test here is aiming by members that hide among ordinary sources, its price when attackers look at destinations, and whether it overcomes Proposition 16.

## Results (added 2027-01-01 after all 3,900 runs; results/stats_aim.md)
| hypothesis | m = 5 % | m = 10 % | verdict |
|---|---|---|---|
| H-X1 more attackers than random extra packets, certify | +4.27 | +7.60 | supported |
| H-X2 the same, `now` | +4.47 | +8.37 | supported |
| H-X3 others' delivery, certify | +0.013 | +0.016 | supported |
| H-X4 L = 3 | +6.17 | +7.30 | supported |
| H-X5 L = 8 | +3.17 | +2.40 | supported |
| H-X6 aiming at all ASes against random destinations (two-sided) | +0.30 (p 0.18) | +0.67 (p 0.07) | no difference shown |
| H-X7 damage of the best drop rate | -0.105 | -0.070 | supported |
| H-X8 damage of the best eyes, with roam | -0.097 | -0.070 | supported |
| H-X9 eyes 20 lower the attackers' own damage | -0.055 | -0.053 | supported |
| H-X10 eyes 10 without roam (two-sided) | +1.57 | **-2.73** | **aiming backfires at 10 %** |
| H-X11 15 victims (two-sided) | +0.57 (p 0.07) | +0.40 (p 0.07) | **no gain shown** |
| H-X12 no receipts | +4.40 | +6.20 | supported |
| H-X13 3 liars: fewer false convictions than `now` | -0.33 | -0.37 | supported |

- Only aiming at suspects pays. The same number of packets to customers of any transit AS does no better than random destinations.
- **Aiming can backfire.** If ordinary sources use ten destinations only and attackers spare whoever contacts more than ten, aiming lowers the convictions from 10.1 to 7.4 at m = 10 % and the attackers drop 0.36 instead of 0.30 of the others' crossing flows. With roam and eyes 10, convictions fall from 6.6 to 2.9 (no test).
- Aimed packets count as packets of the silent adopters and often cross attackers, so their measured delivery falls (certify: 0.955 to 0.921 and 0.930 to 0.888). Three packets per epoch come on top of six ordinary ones.
- It does not help at low drop rates: nobody is convicted at 0.1, and 1.7 and 2.9 at 0.2.
- False convictions by certify with no more liars than it tolerates: none at m = 5 %. At m = 10 % with receipts at most 1 of 30 runs per condition (always seed 470); without receipts 1 of 30, and 3 of 30 with aiming, **above the bound of 5 %**. In all 19 such runs at least two attackers
  that were not convicted yet shared suspicion with the honest AS (results/why_false_X.txt, post hoc); Theorem 15 allows one.
- 30 % liars: certify with L = 0 convicts 4.3 and 4.0 honest ASes; if all destinations confirm, 0.5 and 0.5.
