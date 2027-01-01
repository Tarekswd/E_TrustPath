# Plan: the conviction rules on real SCIONLab measurements
Written 2027-01-01 before any rule was run on the data. Looked at before: file formats, loss per vantage point and destination (0.3-0.8 %), number of losses per batch, number of ASes, and how often each AS is crossed.

**Data.** Herschbach, Rossi, Keshvadi (arXiv 2509.04695; github.com/keshvadi/ScionPathML, MIT licence): three ASes of their own in SCIONLab pinged each other every 30 minutes from July 16 to August 11, 2025, 15 pings per path, up to 15 paths, with the full path of each ping. We use the batches of `prober` and `mp-prober` that report statistics.
A ping is a flow; its reply returns on the same path, so its suspects are the transit ASes of the path. There are no receipts. A vantage point is one member.

**Real:** paths, their changes, and losses. **Added by us:** attackers. An attack is a transit AS that drops each ping that crosses it, and that was answered, with probability d = 0.8 or 0.3, from a random start on; the evidence begins 24 h before the start and ends 72 h after it. 30 random starts per AS. Only ASes on at least 1 % of the batches are judged or attack.
Views: `all` (every path probed) and `shortest` (per vantage point, destination, and round only the shortest path probed, ties by name: what a silent adopter would see).
Rules: `now` (share 0.2 after 20 observations, blame divided among the suspects) and certify (0.05, q0 = 0.05, L = 0) with J = 1, 2, 99, each judged after every round.

- H-S1: without an attack, no rule convicts any AS on the whole record, in either view.
- H-S2: at d = 0.8 and view `all`, certify J = 1 convicts the attacker in more than half of the runs, averaged over the ASes.
- H-S3: view `shortest` convicts fewer attackers than view `all` (certify J = 1, d = 0.8), since few paths separate the ASes.
- H-S4: certify J = 1 convicts an honest AS in at most 5 % of the runs with one attacker (its assumption (c) holds then).
Means over ASes are paired by AS and start; sign-flip tests only for H-S3. Reported without a hypothesis: time to conviction, `now`, J = 2 and 99, d = 0.3, which ASes can never be told apart (Proposition 20), and how often the shortest path on offer (ties by name) changes, compared with our simulations, where ordinary sources leave it in 20 % of their flows on average.

**Limits known in advance.** Three vantage points and about a dozen ASes, a test network, virtual machines in one cloud region; pings at a low rate; attackers are synthetic and do not spare anybody.

## Results (2027-01-01, results/scionlab.md)
- H-S1 holds: without an attack, no rule convicts any AS on the whole record, in either view. 5,232 of 118,046 batches lost more than 5 %, so single batches do exceed q0.
- **H-S2 fails.** At d = 0.8 and view `all`, certify J = 1 convicts the attacker in 21 % of the runs, not in more than half. Proposition 20 explains it: 8 of the 12 ASes always share their paths with one other AS, so no rule with this guarantee can convict them, and none was convicted. Of the other four, three are convicted in 77-93 % of the runs and one (16-ffaa:0:1001) never.
- H-S3 holds: `shortest` convicts fewer than `all` (-0.078, p < 0.001).
- H-S4 holds: certify convicted no honest AS in any of the 1,440 runs, for any J.
- Without a hypothesis: at d = 0.3 no rule convicts anybody within 72 h. J = 2 and 99 never convict, since two ASes cover all paths through any of the twelve. Median time to conviction by certify J = 1: 23.5 h. The tuned rule `now` convicts more on `shortest` (61 %), but also an honest AS in 175 of 360 runs.
- The shortest path on offer never changed for any of the six pairs in the record, although the set of paths changes often. Path changes by the network thus do not explain why ordinary sources would leave the shortest path; our 20 % must come from other causes and stays an assumption.
- The table of covering ASes was computed after the results were seen (`scionlab.py apart`); that it would be reported was registered.
