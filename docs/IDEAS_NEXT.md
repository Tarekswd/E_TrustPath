# Ideas for the next round (2026-12-31)
**Status 2027-01-01:** 1, 2 and 4 are registered in PREREG_AIM.md (2 without a fresh sample, which the proof of Theorem 15 does not need); 3 is Theorem 17 and Corollary 18 in THEORY.md; 5 is open.
Grids W and X are finished and in the paper (results in PREREG_CERTIFY.md and PREREG_AIM.md). New: a guarantee that still holds if several undetected attackers share suspicion with an honest AS. New grids need their own registration and seeds from 481 on.

1. **Aim by destination, not by path.** Silent members keep the shortest path but choose some destinations behind an AS that needs more witnesses. Topology only (28 attackers, 75 adopters, 3 samples): attackers that more than 8 adopters cross on a shortest path: 4.7 with 10 random destinations, 25.0 with
   5 destinations among the attacker's customers; more than 22 adopters: 0 against 23.3. This is the way out of Proposition 16. The calculation knew who the attackers are; a real test must aim at suspects or at all transit ASes, count the extra packets, and let the attacker look at destinations.
2. **Two stages.** A loose rule names suspects, aimed members collect fresh evidence, the certified rule decides on the fresh evidence only.
3. **Bound on the damage to others.** An AS that the certified rule has not convicted can have dropped only so many packets of silent members; by the no-singling-out theorem this bounds the expected damage to everybody else. Related: Ramtin, Nain, Towsley 2025 (damage by a covert adversary, one stream). Proof to be written.
4. **An attacker that knows the certified rule** and picks the drop rate that does the most damage. Tests whether 3 is tight.
5. **Real path churn.** Herschbach et al. 2025 measured SCIONLab (mean path lifetime 15.7 h, 8.6 h for some destinations; data public). Use it for how often ordinary sources must leave a path.
To cite: Chang and Bloch 2023 (covert sequential testing), Richter and Kusner 2026 (audit choices reveal reporters; compare Theorem 9), Godinot et al. 2026 (oblivious audits), Gonzalez-Lira and Mobarak 2018 (random against predictable inspections), Fellouris et al. 2016, Concilium 2007.
Considered and dropped: payments for members (well-studied game theory, no new result in sight).
