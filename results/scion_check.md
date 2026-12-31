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
