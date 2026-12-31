# SCION check: what an on-path AS sees in the released software (2026-12-31)

Feasibility check announced in docs/PREREG_LEAKS.md; no hypothesis. Software: SCION v0.15.2 release packages for amd64, unmodified, run without root.
Script: `experiments/scion_check/local_scion.py`. Five ASes on one machine: core 110, transit X = 111 and Y = 112, leaves S = 113 and D = 114, both customers of X and Y.
A relay on each link of S reads the packet header and can drop. Paths were available after 7 s: two of three hops and two through the core.

| test | X (111) saw | Y (112) saw | answered |
|---|---|---|---|
| S sends 10 packets to D over X | 10 | 0 | 10/10 |
| S sends 10 packets to D over Y | 0 | 10 | 10/10 |
| relay at X drops packets whose source is S; S uses X | - | - | 0/10 |
| the same; S uses Y | - | - | 10/10 |
| relay at X drops packets of another source (110) only; S uses X | - | - | 10/10 |

What it shows: the source AS and the source host address are readable in every packet, so (1) when S changes its path, the AS it leaves and the AS it joins can both notice, (2) an on-path AS
can drop by source, and (3) S learns the outcome per path from end-to-end answers, without help from the ASes and without changing its choice.
What it does not show: receipts (not part of the released software), real networks, real traffic, or an attack on routers. One run on one machine.

# Second check: silent members end to end (2026-12-31)

Announced in docs/PREREG_ADAPTIVE.md; no hypothesis test. Same software, network and machine. Script: `experiments/scion_check/silent_scion.py`, seeds 1, 2, 3 (about 45 s each).
24 hosts in S send echo requests to D: 6 silent members, 6 active members, 12 ordinary hosts. After 4 rounds the relay at X = 111 drops 80 % of the packets of each host that it does not take for an observer (missing at X in more than 30 % of the
rounds). Rule: failure share >= 0.2 after 20 packets. In the last 4 of 20 rounds, ordinary hosts avoid what the silent hosts convicted.

| seed | silent hosts: lost / sent over X | over Y | X convicted in attack round | Y convicted | active hosts: lost / sent over X | ordinary answered: before | attack | after |
|---|---|---|---|---|---|---|---|---|
| 1 | 175 / 270 | 0 / 90 | 2 | no | 95 / 180 | 144/144 | 187/432 | 144/144 |
| 2 | 140 / 237 | 0 / 123 | 3 | no | 71 / 135 | 144/144 | 308/432 | 144/144 |
| 3 | 108 / 189 | 0 / 171 | 3 | no | 83 / 156 | 144/144 | 295/432 | 144/144 |

What it shows: the whole chain (watch silently, pool, convict, route around) works with unmodified SCION packets and against a relay that infers observers from absences. What it does not show: an advantage of silent over active members. The active
hosts' records convict X as well (in attack round 2 each time), because they had good experience with X and left it only after several losses. With one transit AS per path, localisation is also trivial. No receipts, no real traffic.
The routers report a panic when they are stopped at the end of a run (forced shutdown after 5 s); nothing was logged as a panic before.
