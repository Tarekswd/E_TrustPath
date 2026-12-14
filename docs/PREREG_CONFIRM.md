# Pre-registration: confirming that disguised probes judged apart convict the adopter-aware attacker (H-C1)

Written 2026-12-14, before the run, and committed first. Motivation: the exploratory grid N1 (docs/PREREG_NOVEL.md)
found that probes judged apart convict the adopter-aware attacker. This confirms it on NEW seeds (31-60), which share
no topology sample, attackers, sources or traffic with the seeds (1-30) that suggested it.

Setting (identical to N1): f = 0.5, adopter-aware attacker, top placement, m in {5, 10} %, drop 0.8, receipts at
g = 0.05 (top), conviction tau = 0.5 after 20 observations, local policy, probe_judge on.
Cells: p in {0, 0.1, 0.5} (p = 0: no probes, the paired baseline). Grid "C", seeds 31-60.

Predictions (one Holm family, 8 comparisons, two-sided sign-flip test, paired by seed):
- attackers convicted, p = 0.1 - p = 0 and p = 0.5 - p = 0: positive, for both m;
- non-adopters' delivery, p = 0.1 - p = 0 and p = 0.5 - p = 0: positive, for both m.
Also reported: false convictions (honest ASes convicted), probes per flow.
The exploratory effect sizes (p = 0.5: +0.131 and +0.168 non-adopters' delivery) are not a prediction threshold.
