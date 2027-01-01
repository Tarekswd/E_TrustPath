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
