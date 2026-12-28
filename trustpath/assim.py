"""AS-level simulation: partial deployment of trust-aware path selection over SCION-like multipath.

A set of source ASes sends flows to random destination ASes. A fraction `adopt_frac` of sources ("adopters")
choose among the K candidate paths by learned trust. The others always take the shortest candidate. Malicious
non-core transit ASes drop forwarded packets with probability `drop`, following an attacker strategy:
  always        drop every flow
  on_off        drop only in the first half of every `period`-epoch cycle
  adopter_aware drop only flows from non-adopters (adopters never see misbehaviour)
  conflicting   drop only flows from a fixed random half of all sources (sources disagree)
Trust (adopters only): `local` (each adopter learns from its own flows), `shared` (one pooled table, every
adopter reports honestly), `agreement` (agreement.py weighting; e2e evidence only).
Evidence: with no receipts, a failure is e2e (blame spread over the intermediates). A fraction `receipt_frac` of
ASes issue authenticated per-hop receipts ("I received this packet", as path validation provides). Receipts
narrow blame to the ASes between the last receipting AS that received the packet and the next receipting AS.
Assumptions: AS identities are certified (no Sybils, as with SCION TRCs), and receipts cannot be forged or
withheld by their issuer. Everything here is SIMULATED.
"""
from __future__ import annotations

import math
import random
import statistics
from dataclasses import asdict, dataclass
from functools import lru_cache
from pathlib import Path

import numpy as np

from . import astopo
from .agreement import AgreementTrust
from .trust import TrustTable

PENALTY = 5.0  # as routing.py: cost = hops + PENALTY * sum(-log trust)
MIN_OBS = 3.0  # observations before an AS counts for the localisation metric
DATA = Path(__file__).resolve().parent.parent / "data" / "20261101.as-rel2.txt.bz2"
ATTACKERS = ("always", "on_off", "adopter_aware", "conflicting", "budget")
POLICIES = ("local", "shared", "agreement")
CHOOSERS = ("trust", "oracle", "random", "shortest", "sticky", "path")


@dataclass
class ASConfig:
    seed: int = 1
    n_transit: int = 300
    n_stubs: int = 1000
    n_sources: int = 150
    k_paths: int = 8
    penalty: float = PENALTY  # path cost = hops + penalty * sum(-log trust); sensitivity grid S varies it
    mal_frac: float = 0.05  # of non-core transit ASes
    mal_count: int = 0  # if > 0: exactly this many attackers instead of mal_frac (comparable across graph sizes)
    mal_placement: str = "random"  # or "top" (highest customer degree)
    drop: float = 0.8
    attacker: str = "always"
    period: int = 4  # on_off cycle length in epochs
    adopt_frac: float = 0.5
    policy: str = "local"
    multipath: bool = False  # adopters send a copy on the best node-disjoint second path as well
    receipt_frac: float = 0.0
    receipt_placement: str = "random"  # or "top"
    epochs: int = 30
    warmup: int = 10
    flows_per_epoch: int = 300
    # How adopters pick among the K candidates: "trust" (learned), or a baseline: "oracle" (shortest candidate
    # avoiding every attacker, upper bound) or "random" (uniform, multipath without learning, lower bound).
    # docs/PREREG_SWITCH.md: "shortest" (stateless), "sticky" (switch paths on failure), "path" (score per path).
    chooser: str = "trust"
    # Forgetting, applied to every trust table once per epoch: success evidence decays by decay_pos, failure
    # evidence by decay_neg (1.0 = never forget). Not supported with the agreement policy.
    decay_pos: float = 1.0
    decay_neg: float = 1.0
    # When every candidate is bad (docs/PREREG_ALLBAD.md). All off by default: the published runs are unchanged.
    shards: int = 1  # H-A2: adopters send n shards on the n best node-disjoint candidates ...
    shards_needed: int = 1  # ... and the flow is delivered if at least k arrive (copies: k = 1; erasure code: k > 1)
    replicas: int = 1  # H-A3: each destination has R replica ASes; adopters choose among the candidates to all
    convict_tau: float = 0.0  # H-A4: 0 = off; else convict an AS whose pooled failure share reaches tau ...
    convict_min_obs: float = 20.0  # ... after at least this many observations; convicted attackers stop dropping
    decoys: int = 0  # H-A5: adopters send d indistinguishable decoys with every real packet, on the same path
    budget: int = 5  # attacker "budget": each malicious AS drops at most this many packets per epoch
    # docs/PREREG_NOVEL.md. All off by default.
    probes: float = 0.0  # H-B1: per adopter flow, probability of a disguised probe (looks like non-adopter traffic)
    liar_frac: float = 0.0  # H-B2: fraction of adopters that frame honest target ASes
    liar_targets: int = 5  # H-B2: the honest non-core transit ASes with the highest customer degree are framed
    copy_on_demand: bool = False  # H-B3: send a second disjoint copy only when the best candidate looks bad
    probe_judge: bool = False  # exploratory N1: keep probe evidence in its own pooled table, judged on its own
    # docs/PREREG_SWITCH.md. Off by default.
    retries: int = 1  # attempts per adopter flow; after a failure choose again among the untried candidates
    dests: int = 0  # > 0: each source sends only to this many fixed random destinations


@lru_cache(maxsize=1)
def _full_graph(path: str) -> astopo.ASGraph:
    return astopo.load(path)


@lru_cache(maxsize=8)
def _topology(path: str, n_transit: int, n_stubs: int, seed: int, k: int):
    g = astopo.subsample(_full_graph(path), n_transit, n_stubs, seed)
    return g, astopo.PathFinder(g, k)


def _pick(rng: random.Random, items: list[int], frac: float, placement: str, rank) -> set[int]:
    n = round(frac * len(items))
    if placement == "top":
        return set(sorted(items, key=lambda a: (-rank(a), a))[:n])
    return set(rng.sample(items, n))


def blame(path: tuple[int, ...], drop_idx: int, receipting: set[int]) -> tuple[list[int], list[int]]:
    """(forwarded, suspects) for a packet last received at path[drop_idx]. Index 0 is the source."""
    last = max([i for i in range(1, drop_idx + 1) if path[i] in receipting], default=0)
    nxt = min([i for i in range(drop_idx + 1, len(path) - 1) if path[i] in receipting], default=len(path) - 1)
    return list(path[1:last]), list(path[max(last, 1):nxt])


def run(cfg: ASConfig, data: str | Path = DATA) -> dict:
    if cfg.attacker not in ATTACKERS or cfg.policy not in POLICIES or cfg.chooser not in CHOOSERS:
        raise ValueError(f"attacker in {ATTACKERS}, policy in {POLICIES}, chooser in {CHOOSERS}")
    if cfg.policy == "agreement" and cfg.receipt_frac > 0:
        raise ValueError("agreement policy supports e2e evidence only")
    if cfg.policy == "agreement" and (cfg.decay_pos, cfg.decay_neg) != (1.0, 1.0):
        raise ValueError("agreement policy does not support decay")
    if cfg.penalty < 0 or cfg.k_paths < 1:
        raise ValueError("penalty must be >= 0 and k_paths >= 1")
    if not (0.0 < cfg.decay_pos <= 1.0 and 0.0 < cfg.decay_neg <= 1.0):
        raise ValueError("decay_pos and decay_neg must be in (0, 1]")
    if not (1 <= cfg.shards_needed <= cfg.shards) or (cfg.multipath and cfg.shards > 1):
        raise ValueError("need 1 <= shards_needed <= shards, and multipath only with shards = 1")
    if cfg.replicas < 1 or cfg.decoys < 0 or cfg.budget < 0 or not 0.0 <= cfg.convict_tau <= 1.0:
        raise ValueError("replicas >= 1, decoys >= 0, budget >= 0, convict_tau in [0, 1]")
    if cfg.convict_tau > 0 and cfg.policy == "agreement":
        raise ValueError("conviction uses receipt evidence, which the agreement policy does not support")
    if not (0.0 <= cfg.probes <= 1.0 and 0.0 <= cfg.liar_frac <= 1.0) or cfg.liar_targets < 0:
        raise ValueError("probes and liar_frac in [0, 1], liar_targets >= 0")
    if cfg.liar_frac > 0 and cfg.policy == "agreement":
        raise ValueError("liars are modelled for the local and shared policies only")
    if cfg.copy_on_demand and (cfg.shards > 1 or cfg.multipath or cfg.chooser != "trust"):
        raise ValueError("copy_on_demand needs shards = 1, no multipath and the trust chooser")
    if cfg.retries < 1 or cfg.dests < 0:
        raise ValueError("retries >= 1, dests >= 0")
    if cfg.retries > 1 and (cfg.shards > 1 or cfg.multipath or cfg.copy_on_demand or cfg.decoys):
        raise ValueError("retries needs shards = 1, no multipath, no copy_on_demand and no decoys")
    g, pf = _topology(str(data), cfg.n_transit, cfg.n_stubs, cfg.seed, cfg.k_paths)
    rng = random.Random(cfg.seed * 7919 + 11)
    nodes = [a for a in g.nodes if pf.up_segments(a)]
    idx = {a: i for i, a in enumerate(g.nodes)}
    transit = [a for a in nodes if g.customers[a] and a not in g.core]
    deg = lambda a: len(g.customers[a])  # noqa: E731
    mal_frac = cfg.mal_count / len(transit) if cfg.mal_count > 0 else cfg.mal_frac
    malicious = _pick(rng, transit, mal_frac, cfg.mal_placement, deg)
    receipting = _pick(rng, nodes, cfg.receipt_frac, cfg.receipt_placement, deg)
    sources = sorted(rng.sample([a for a in nodes if a not in malicious], cfg.n_sources))
    adopters = set(rng.sample(sources, round(cfg.adopt_frac * len(sources))))
    targeted = set(rng.sample(sources, len(sources) // 2))
    # H-B2: liars (a separate stream, so liar_frac = 0 leaves every other draw unchanged) and the honest ASes they frame
    liars: set[int] = set()
    framed: set[int] = set()
    if cfg.liar_frac > 0:
        liars = set(random.Random(cfg.seed * 7919 + 6).sample(sorted(adopters), round(cfg.liar_frac * len(adopters))))
        framed = set(sorted((a for a in transit if a not in malicious), key=lambda a: (-deg(a), a))[:cfg.liar_targets])
    lies = [0, 0]  # framing reports made, exposed by receipts
    loss = {}  # per directed AS link, drawn lazily but deterministically

    def link_loss(a: int, b: int) -> float:
        if (a, b) not in loss:
            loss[(a, b)] = random.Random(f"{cfg.seed}-{min(a, b)}-{max(a, b)}").uniform(0.001, 0.01)
        return loss[(a, b)]

    src_id = {s: i for i, s in enumerate(sources)}
    tables: dict[int, TrustTable] = {}
    pooled = TrustTable("e2e")
    agree = AgreementTrust(len(idx), len(sources)) if cfg.policy == "agreement" else None

    def trust_of(src: int, a: int) -> float:
        if agree is not None:
            return agree.view(src_id[src]).trust(idx[a])
        return (pooled if cfg.policy == "shared" else tables.setdefault(src, TrustTable("e2e"))).trust(a)

    def record(src: int, path: tuple[int, ...], ok: bool, drop_idx: int) -> None:
        inter = list(path[1:-1])
        if agree is not None:
            agree.record_own(src_id[src], [idx[a] for a in inter], ok)
            agree.record_report(src_id[src], [idx[a] for a in inter], ok)
            return
        tb = pooled if cfg.policy == "shared" else tables.setdefault(src, TrustTable("e2e"))
        if src in liars:
            t = next((i for i in range(1, len(path) - 1) if path[i] in framed), None)
            if t is not None:
                # H-B2: report a drop at the framed AS. Unforgeable receipts expose the lie if a receipting AS after it
                # (or the receipting destination) actually received the packet; an exposed report is discarded.
                lies[0] += 1
                reached = len(path) - 1 if ok else drop_idx
                if any(path[j] in receipting for j in range(t + 1, reached + 1)):
                    lies[1] += 1
                else:
                    tb.record_split(list(path[1:t]), [path[t]])
                return
        if ok:
            tb.record(inter, True, None)
        else:
            tb.record_split(*blame(path, drop_idx, receipting))

    path_table = TrustTable("e2e")  # chooser "path"; a path starts at its source, so sources never share evidence
    failed_at: dict[tuple[int, ...], int] = {}  # chooser "sticky": when a path last failed, cleared by a success

    def record_path(path: tuple[int, ...], ok: bool) -> None:
        if cfg.chooser == "path":
            path_table.record([path], ok, None)
        elif cfg.chooser == "sticky":
            if ok:
                failed_at.pop(path, None)
            else:
                fail_clock[0] += 1
                failed_at[path] = fail_clock[0]

    fail_clock = [0]
    convicted: set[int] = set()  # H-A4: ASes proven to drop; convicted attackers stop dropping
    first_conviction = -1
    spent: dict[int, int] = {}  # attacker "budget": packets dropped by each malicious AS in the current epoch

    def attacks(a: int, src: int, epoch: int, disguised: bool = False) -> bool:
        if a not in malicious or a in convicted:
            return False
        if cfg.attacker == "on_off":
            return epoch % cfg.period < cfg.period // 2
        if cfg.attacker == "adopter_aware":
            return src not in adopters or disguised  # H-B1: a disguised probe looks like non-adopter traffic
        if cfg.attacker == "conflicting":
            return src in targeted
        return True

    def forward(path: tuple[int, ...], src: int, epoch: int, prng: random.Random, disguised: bool = False) -> tuple[bool, int]:
        for i in range(1, len(path)):
            if prng.random() < link_loss(path[i - 1], path[i]):
                return False, i - 1
            if i == len(path) - 1:
                return True, i
            if attacks(path[i], src, epoch, disguised) and prng.random() < cfg.drop:
                if cfg.attacker != "budget":
                    return False, i
                # Stealth budget: the attacker cannot tell decoys from data, so it spends its budget on whatever
                # arrives first in the epoch.
                if spent.get(path[i], 0) < cfg.budget:
                    spent[path[i]] = spent.get(path[i], 0) + 1
                    return False, i
        return True, len(path) - 1

    def choose(src: int, cands: list[tuple[int, ...]]) -> list[tuple[int, ...]]:
        if src not in adopters:
            return cands[:1]

        def cost(p):
            return len(p) - 1 + cfg.penalty * sum(-math.log(max(trust_of(src, a), 1e-9)) for a in p[1:-1])

        if cfg.chooser == "oracle":
            ranked = sorted(cands, key=lambda p: (any(a in malicious for a in p[1:-1]), len(p), p))
        elif cfg.chooser == "random":
            ranked = choose_rng.sample(cands, len(cands))
        elif cfg.chooser == "shortest":
            ranked = sorted(cands, key=lambda p: (len(p), p))
        elif cfg.chooser == "sticky":
            ranked = sorted(cands, key=lambda p: (failed_at.get(p, 0), len(p), p))
        elif cfg.chooser == "path":
            ranked = sorted(cands, key=lambda p: (len(p) - 1 - cfg.penalty * math.log(path_table.trust(p)), len(p), p))
        else:
            ranked = sorted(cands, key=lambda p: (cost(p), len(p), p))
        if cfg.copy_on_demand:
            # H-B3: a second node-disjoint copy only if the best candidate crosses an AS that this adopter's own
            # evidence marks as failing (>= 3 observations, observed failure share >= 0.5). .get: alpha/beta are
            # defaultdicts, and reading a missing key would insert it.
            tb = pooled if cfg.policy == "shared" else tables.get(src)
            best = ranked[0]
            bad = tb is not None and any(
                (o := tb.alpha.get(a, 1.0) + tb.beta.get(a, 1.0) - 2.0) >= 3.0 and (tb.beta.get(a, 1.0) - 1.0) / o >= 0.5
                for a in best[1:-1])
            if not bad:
                return [best]
            second = next((p for p in ranked[1:] if not set(best[1:-1]) & set(p[1:-1])), None)
            return [best] + ([second] if second else [])
        if cfg.shards > 1:
            # H-A2: the best mutually node-disjoint candidates, greedily in rank order; if fewer than n exist, the
            # chosen ones carry several shards each (cyclically).
            picked, used = [], set()
            for p in ranked:
                if not used & set(p[1:-1]):
                    picked.append(p)
                    used |= set(p[1:-1])
                if len(picked) == cfg.shards:
                    break
            return [picked[i % len(picked)] for i in range(cfg.shards)]
        if not cfg.multipath:
            return ranked[:1]
        first = set(ranked[0][1:-1])
        second = next((p for p in ranked[1:] if not first & set(p[1:-1])), None)
        return ranked[:1] + ([second] if second else [])

    flow_rng, pkt_rng = random.Random(cfg.seed * 7919 + 1), random.Random(cfg.seed * 7919 + 2)
    choose_rng = random.Random(cfg.seed * 7919 + 3)  # used only by chooser="random": other runs are unchanged
    stats = {grp: [0, 0, 0] for grp in ("adopter", "other")}  # sent, delivered, exposed
    hops, copies, unreachable = [], 0, 0
    first_try = [0, 0]  # adopters: flows delivered at the first attempt, attempts made
    packets = 0  # real packets and decoys sent (overhead)
    allbad = [0, 0]  # adopters' flows with no attacker-free candidate: sent, delivered
    decoy_rng = random.Random(cfg.seed * 7919 + 4)  # used only with decoys > 0: other runs are unchanged
    probe_rng = random.Random(cfg.seed * 7919 + 5)  # used only with probes > 0
    probes_sent = 0
    probe_table = TrustTable("e2e")  # used only with probe_judge
    replica_of: dict[int, list[int]] = {}
    favourites = ({s: random.Random(f"{cfg.seed}-dests-{s}").sample([a for a in nodes if a != s], cfg.dests) for s in sources}
                  if cfg.dests else {})

    def replicas(dst: int) -> list[int]:
        if dst not in replica_of:
            others = [a for a in nodes if a != dst]
            extra = random.Random(f"{cfg.seed}-replica-{dst}").sample(others, min(cfg.replicas - 1, len(others)))
            replica_of[dst] = [dst, *extra]
        return replica_of[dst]

    for epoch in range(cfg.epochs):
        if agree is not None:
            agree.refresh()
        if epoch and (cfg.decay_pos, cfg.decay_neg) != (1.0, 1.0):
            for tb in [pooled, *tables.values()]:
                tb.decay(cfg.decay_pos, cfg.decay_neg)
        spent.clear()
        measuring = epoch >= cfg.warmup
        for _ in range(cfg.flows_per_epoch):
            src = flow_rng.choice(sources)
            dst = flow_rng.choice(favourites[src] if cfg.dests else nodes)
            if dst == src:
                continue
            if cfg.replicas > 1:
                # H-A3: candidates to every replica; sorted by length so that non-adopters take the nearest (anycast)
                cands = sorted((p for r in replicas(dst) if r != src for p in pf.paths(src, r)), key=lambda p: (len(p), p))
            else:
                cands = pf.paths(src, dst)
            grp = "adopter" if src in adopters else "other"
            if not cands:
                unreachable += measuring
                continue
            chosen = choose(src, cands)
            ok_any, arrived, flow_packets = False, 0, 0
            for p in chosen:
                if cfg.decoys and src in adopters:
                    # H-A5: the real packet and d decoys on the same path, in random order; decoys are not evidence
                    order = [True] + [False] * cfg.decoys
                    decoy_rng.shuffle(order)
                    for real in order:
                        res = forward(p, src, epoch, pkt_rng)
                        if real:
                            ok, di = res
                    flow_packets += cfg.decoys
                else:
                    ok, di = forward(p, src, epoch, pkt_rng)
                flow_packets += 1
                ok_any |= ok
                arrived += ok
                if src in adopters:
                    record(src, p, ok, di)
                    record_path(p, ok)
            first_ok = ok_any
            while src in adopters and not ok_any and len(chosen) < cfg.retries:
                untried = [p for p in cands if p not in chosen] or cands
                p = choose(src, untried)[0]
                ok_any, di = forward(p, src, epoch, pkt_rng)
                record(src, p, ok_any, di)
                record_path(p, ok_any)
                chosen.append(p)
                flow_packets += 1
            if cfg.probes and src in adopters and probe_rng.random() < cfg.probes:
                # H-B1: a disguised probe on the adopter's path; evidence only, not data. Its own random stream keeps
                # the real packets' draws unchanged.
                pok, pdi = forward(chosen[0], src, epoch, probe_rng, disguised=True)
                if cfg.probe_judge:
                    # N1: probe evidence apart from real traffic, so the attacker's good treatment of adopters'
                    # real packets cannot dilute it
                    if pok:
                        probe_table.record(list(chosen[0][1:-1]), True, None)
                    else:
                        probe_table.record_split(*blame(chosen[0], pdi, receipting))
                else:
                    record(src, chosen[0], pok, pdi)
                probes_sent += measuring
            delivered = arrived >= cfg.shards_needed if cfg.shards > 1 else ok_any
            if measuring:
                st = stats[grp]
                st[0] += 1
                st[1] += delivered
                st[2] += any(a in malicious for a in chosen[0][1:-1])
                hops.append(len(chosen[0]) - 1)
                copies += len(chosen)
                packets += flow_packets
                if src in adopters:
                    first_try[0] += first_ok
                    first_try[1] += len(chosen)
                if src in adopters and all(any(a in malicious for a in p[1:-1]) for p in cands):
                    allbad[0] += 1
                    allbad[1] += delivered
        if cfg.convict_tau > 0:
            # H-A4: pooled receipt-narrowed evidence of the adopters; convictions are permanent
            tbs = [pooled] if cfg.policy == "shared" else [tables[s] for s in adopters if s in tables]
            for a in transit:
                if a in convicted:
                    continue
                al = sum(t.alpha[a] - 1.0 for t in tbs if a in t.alpha)
                be = sum(t.beta[a] - 1.0 for t in tbs if a in t.beta)
                if al + be >= cfg.convict_min_obs and be / (al + be) >= cfg.convict_tau:
                    convicted.add(a)
                    first_conviction = epoch if first_conviction < 0 else first_conviction
                elif cfg.probe_judge:
                    pa, pb = probe_table.alpha.get(a, 1.0) - 1.0, probe_table.beta.get(a, 1.0) - 1.0
                    if pa + pb >= cfg.convict_min_obs and pb / (pa + pb) >= cfg.convict_tau:
                        convicted.add(a)
                        first_conviction = epoch if first_conviction < 0 else first_conviction

    # Localisation: adopters' combined evidence on observed transit ASes.
    alpha: dict[int, float] = {}
    beta: dict[int, float] = {}
    if agree is not None:
        agree.refresh()
        ad_ids = [src_id[s] for s in sorted(adopters)]
        for a in transit:
            if ad_ids:
                alpha[a] = float(np.mean([agree.view(i).alpha[idx[a]] for i in ad_ids]))
                beta[a] = float(np.mean([agree.view(i).beta[idx[a]] for i in ad_ids]))
        obs = {a: float(np.sum(agree.own_a[ad_ids, idx[a]] + agree.own_b[ad_ids, idx[a]] - 2)) for a in transit} if ad_ids else {}
    else:
        tbs = [pooled] if cfg.policy == "shared" else [tables[s] for s in adopters if s in tables]
        for a in transit:
            alpha[a] = 1.0 + sum(t.alpha[a] - 1.0 for t in tbs if a in t.alpha)
            beta[a] = 1.0 + sum(t.beta[a] - 1.0 for t in tbs if a in t.beta)
        obs = {a: alpha[a] + beta[a] - 2.0 for a in transit}
    seen = [a for a in transit if obs.get(a, 0.0) >= MIN_OBS]
    tr = {a: alpha[a] / (alpha[a] + beta[a]) for a in seen}
    bad = [tr[a] for a in seen if a in malicious]
    good = [tr[a] for a in seen if a not in malicious]
    auc = (sum((h > m) + 0.5 * (h == m) for h in good for m in bad) / (len(good) * len(bad))) if bad and good else float("nan")
    # Same ranking by the observed failure share, without the Beta(1,1) prior: the posterior mean above shrinks
    # rarely observed ASes towards 0.5, so it ranks heavily used (high-degree) ASes as more trustworthy even when
    # every AS behaves the same (AUC control grid: ~0.2 with non-dropping "attackers" at top placement).
    fail = {a: (beta[a] - 1.0) / (alpha[a] + beta[a] - 2.0) if alpha[a] + beta[a] > 2.0 else 0.0 for a in seen}
    fbad = [fail[a] for a in seen if a in malicious]
    fgood = [fail[a] for a in seen if a not in malicious]
    auc_mle = (sum((m > h) + 0.5 * (m == h) for h in fgood for m in fbad) / (len(fgood) * len(fbad))
               if fbad and fgood else float("nan"))

    def ratio(i, grp):
        return stats[grp][i] / stats[grp][0] if stats[grp][0] else float("nan")

    sent = stats["adopter"][0] + stats["other"][0]
    return {
        **asdict(cfg),
        "n_ases": len(nodes),
        "n_malicious": len(malicious),
        "n_receipting": len(receipting),
        "flows": sent,
        "delivery_adopters": ratio(1, "adopter"),
        "delivery_others": ratio(1, "other"),
        "delivery_all": (stats["adopter"][1] + stats["other"][1]) / sent if sent else float("nan"),
        "exposure_adopters": ratio(2, "adopter"),
        "exposure_others": ratio(2, "other"),
        "mean_hops": statistics.fmean(hops) if hops else float("nan"),
        "copies_per_flow": copies / sent if sent else float("nan"),
        "first_try_adopters": first_try[0] / stats["adopter"][0] if stats["adopter"][0] else float("nan"),
        "attempts_adopters": first_try[1] / stats["adopter"][0] if stats["adopter"][0] else float("nan"),
        "packets_per_flow": packets / sent if sent else float("nan"),
        "allbad_share_adopters": allbad[0] / stats["adopter"][0] if stats["adopter"][0] else float("nan"),
        "delivery_allbad_adopters": allbad[1] / allbad[0] if allbad[0] else float("nan"),
        "convicted_true": len(convicted & malicious),
        "convicted_false": len(convicted - malicious),
        "first_conviction_epoch": first_conviction,
        "probes_per_flow": probes_sent / sent if sent else float("nan"),
        "framed_convicted": len(convicted & framed),
        "lies_reported": lies[0],
        "lies_exposed": lies[1],
        "unreachable": unreachable,
        "loc_auc": auc,
        "loc_auc_mle": auc_mle,
        "loc_observed_malicious": len(bad),
    }
