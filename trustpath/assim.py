"""AS-level simulation: partial deployment of trust-aware path selection over SCION-like multipath.

A set of source ASes sends flows to random destination ASes. A fraction `adopt_frac` of sources ("adopters")
choose among the K candidate paths by learned trust. The others always take the shortest candidate. Malicious
non-core transit ASes drop forwarded packets with probability `drop`, following an attacker strategy:
  always        drop every flow
  on_off        drop only in the first half of every `period`-epoch cycle
  adopter_aware drop only flows from non-adopters (adopters never see misbehaviour)
  infer         drop only flows of sources not flagged as adopters from their traffic (docs/PREREG_IDEAS.md)
  learned       as infer, but flags with a trained logistic regression (docs/PREREG_HIDDEN.md)
  mlp, mlp_mix  as learned, with a small neural network, trained per defence or on all of them (docs/PREREG_REALISM.md)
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

import csv
import json
import math
import random
import statistics
from dataclasses import asdict, dataclass
from functools import lru_cache
from pathlib import Path

import numpy as np

from . import astopo
from .agreement import AgreementTrust
from .certify import Ledger
from .sleuth import Sleuth
from .trust import TrustTable

PENALTY = 5.0  # as routing.py: cost = hops + PENALTY * sum(-log trust)
MIN_OBS = 3.0  # observations before an AS counts for the localisation metric
DATA = Path(__file__).resolve().parent.parent / "data" / "20261101.as-rel2.txt.bz2"
ATTACKERS = ("always", "on_off", "adopter_aware", "conflicting", "budget", "infer", "learned", "sleuth", "mlp", "mlp_mix")
EVIDENCE = ("sources", "transit", "both", "tunnel")
RECEIPT_MODES = ("free", "request", "sample")
CONGESTION_LOSS = 0.2  # docs/PREREG_REALISM.md
GOAT_FLOWS = 10  # a scapegoat carries at least this many source-destination pairs, else it is never judged
POLICIES = ("local", "shared", "agreement")
RECEIPT_PLACEMENTS = ("random", "top", "greedy", "rov", "rov_top", "rov_random")
ROV = Path(__file__).resolve().parent / "rov_operators.csv"  # Cloudflare isbgpsafeyet.com, MIT licence, commit d432682
LEARNED = Path(__file__).resolve().parent / "learned_attacker.json"  # written by experiments/train_attacker.py
NETS = Path(__file__).resolve().parent / "mlp_attacker.json"  # the same script, attackers "mlp" and "mlp_mix"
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
    receipt_placement: str = "random"  # or "top"; docs/PREREG_IDEAS.md adds "greedy", "rov", "rov_top", "rov_random"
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
    probes: float = 0.0  # H-B1: disguised probes per adopter flow (look like non-adopter traffic); mean, may exceed 1
    liar_frac: float = 0.0  # H-B2: fraction of adopters that frame honest target ASes
    liar_targets: int = 5  # H-B2: the honest non-core transit ASes with the highest customer degree are framed
    copy_on_demand: bool = False  # H-B3: send a second disjoint copy only when the best candidate looks bad
    probe_judge: bool = False  # exploratory N1: keep probe evidence in its own pooled table, judged on its own
    # docs/PREREG_SWITCH.md. Off by default.
    retries: int = 1  # attempts per adopter flow; after a failure choose again among the untried candidates
    dests: int = 0  # > 0: each source sends only to this many fixed random destinations
    # docs/PREREG_IDEAS.md. Off by default.
    watch: int = 0  # attackers forward everything before this epoch (H-E1: they only watch; H-E9: they build trust)
    theta: float = 0.0  # H-E1, attacker "infer": flags a source whose off-shortest share exceeds theta
    bluff: float = 0.0  # H-E1: probability that a non-adopter sends a flow on a random candidate
    withhold: bool = False  # H-E5: malicious receipting ASes withhold the receipt of every packet they drop
    blame_silent: bool = False  # H-E5: the first silent receipting AS is a suspect too
    probe_decay: float = 1.0  # H-G2: share of the judged-apart probe evidence kept from one epoch to the next
    cusum_h: float = 0.0  # H-I1: > 0 = judge the probe table by a CUSUM with reference convict_tau and this threshold
    # docs/PREREG_HIDDEN.md. Off by default; both record into the judged-apart probe table.
    silent: float = 0.0  # share of the adopters that choose paths exactly as non-adopters do and only record
    hide: float = 0.0  # probability that an adopter sends a flow on the shortest candidate instead of by trust
    # docs/PREREG_LEAKS.md. Off by default.
    test_share: float = 1.0  # attacker "sleuth": each attacker drops only packets of its own random share of the sources
    convict_delay: int = 0  # convictions are enforced this many epochs after the evidence suffices
    convict_batch: int = 1  # evidence is judged only every this many epochs, counted from `watch`
    quorum: int = 0  # a conviction needs evidence of a failure from at least this many different adopters
    private: float = 0.0  # > 0: no path choice of an adopter changes the odds of being one by more than e^private
    # docs/PREREG_REALISM.md. Off by default.
    evidence: str = "sources"  # or "transit" (receipts of everybody's packets, no endpoint), "both", "tunnel" (stealth probing)
    receipt_mode: str = "free"  # "request": receipts only for packets that visibly ask; "sample": for a random receipt_share of all packets
    receipt_share: float = 1.0
    coward: bool = False  # attackers drop only where no receipting AS follows on the path
    natural: float = 0.0  # mean share of flows that a source following the non-adopters' rule sends off the shortest candidate
    react: float = 0.0  # such a source uses a random candidate with this probability after a failed flow
    congest: float = 0.0  # probability per epoch that an AS is congested and loses CONGESTION_LOSS of what arrives
    link_down: float = 0.0  # probability per epoch that a link is down
    convict_term: int = 0  # > 0: a convicted attacker resumes after this many epochs, and the evidence on it is erased
    enforce: float = 1.0  # probability that a conviction has an effect
    exposed: float = 0.0  # share of the silent adopters that the attackers know
    median: bool = False  # docs/PREREG_INFILTRATORS.md: a conviction also needs half of the reporters to see a failure share >= tau themselves
    # docs/PREREG_REMAINING.md. Off by default.
    delay: float = 0.0  # > 0: attackers hold packets back by this much instead of dropping them; unit = mean queueing delay of a link
    trim: float = 0.0  # a conviction must survive without this share of the reporters, those with the highest failure share
    confirm: bool = False  # a conviction needs both of two random groups of adopters
    # docs/PREREG_ADAPTIVE.md. Off by default.
    persist: int = 0  # > 0: also convict at the lower share tau_slow if at least this many epochs each show it
    tau_slow: float = 0.1
    explain: bool = False  # convict one AS at a time, highest share first, and take back the blame that others bore for its failures
    pulse: int = 0  # > 0: attackers drop only in one of every `pulse` epochs
    scapegoats: int = 0  # attackers drop only where the blame also falls on one of this many honest ASes
    victims: int = 0  # > 0: attackers drop only packets of this many random sources
    solo: float = 0.0  # > 0: also convict if one reporter alone sees this failure share after convict_min_obs observations
    volunteer: str = ""  # who adopts: "" = random; "cone" = neighbours in the topology; "irregular" = those that switch paths most
    replies: str = ""  # attackers drop replies instead of data; receipts cover data only ("one-way") or replies too ("two-way")
    # docs/PREREG_GAPS.md. Off by default.
    avoid: float = 0.0  # > 0: convicted attackers go on, against everybody, and this share of all sources routes around convicted ASes
    retaliate: bool = True  # with avoid: a convicted attacker drops from everybody; False: it goes on as before
    victim_dests: float = 0.0  # > 0: attackers drop only packets to this random share of the ASes
    skew: float = 0.0  # > 0: the sources send at rates that follow a Zipf law with this exponent, in random order
    # docs/PREREG_CERTIFY.md. Off by default.
    certify: float = 0.0  # > 0: the only conviction rule is certify.Ledger, with this bound on false convictions per run
    certify_liars: int = 0  # ... which holds with up to this many lying reporters
    certify_cover: int = 1  # ... and up to this many attackers, not convicted yet, that share suspicion with an honest AS
    certify_by_dest: bool = False  # ... with half of the bets in separate accounts per reporter and destination
    certify_loss: float = 0.05  # ... if an honest stretch between receipts loses at most this share
    aim: int = 0  # extra packets per epoch of each silent adopter, sent to customers of transit ASes that need witnesses
    aim_at: str = "all"  # "all": every transit AS that is not convicted; "suspects": half of them at ASes with a failure share >= certify_loss; "anywhere": random destinations (control)
    aim_turn: int = 1  # epochs for which a silent adopter keeps its aimed destinations
    roam: float = 0.0  # with dests: share of everybody's flows that go to a random destination instead of a usual one
    eyes: int = 0  # > 0: colluding attackers spare a source once they have seen it send to more than this many destinations
    vouched: float = 0.0  # share of the destinations of each liar that publish which packets arrived; the others are in league with it
    snapshot: str = ""  # an earlier CAIDA file date, e.g. "20210101"; "" = DATA


@lru_cache(maxsize=1)
def _full_graph(path: str) -> astopo.ASGraph:
    return astopo.load(path)


@lru_cache(maxsize=1)  # grids go seed by seed; eight full graphs per worker exhausted 8 GB
def _topology(path: str, n_transit: int, n_stubs: int, seed: int, k: int):
    g = astopo.subsample(_full_graph(path), n_transit, n_stubs, seed)
    return g, astopo.PathFinder(g, k)


def _pick(rng: random.Random, items: list[int], frac: float, placement: str, rank) -> set[int]:
    n = round(frac * len(items))
    if placement == "top":
        return set(sorted(items, key=lambda a: (-rank(a), a))[:n])
    return set(rng.sample(items, n))


def blame(path: tuple[int, ...], drop_idx: int, receipting: set[int], withheld: bool = False,
          blame_silent: bool = False) -> tuple[list[int], list[int]]:
    """(forwarded, suspects) for a packet last received at path[drop_idx]. Index 0 is the source.
    withheld: path[drop_idx] dropped the packet and hides that it received it (no receipt).
    blame_silent: the first receipting AS without a receipt is a suspect too, not only the ASes before it."""
    seen = drop_idx - withheld  # the last hop whose receipt the source can hold
    last = max([i for i in range(1, seen + 1) if path[i] in receipting], default=0)
    nxt = min([i for i in range(seen + 1, len(path) - 1) if path[i] in receipting], default=len(path) - 1)
    return list(path[1:last]), list(path[max(last, 1):min(nxt + blame_silent, len(path) - 1)])


@lru_cache(maxsize=None)
def deadline(links: int) -> float:
    """99 % quantile of the sum of `links` exponential delays with mean 1 (Erlang), by bisection."""
    lo, hi = 0.0, 20.0 + 5.0 * links
    for _ in range(60):
        x = (lo + hi) / 2
        late = math.exp(-x) * sum(x**k / math.factorial(k) for k in range(links))
        lo, hi = (x, hi) if late > 0.01 else (lo, x)
    return hi


def blame_late(path: tuple[int, ...], times: list[float], receipting: set[int]) -> tuple[list[int], list[int]]:
    """(forwarded, suspects) for a late packet; times[i] is the delay between path[i - 1] and path[i]. The stretch between
    signed times with the largest excess is blamed, with both borders, since either could lie about its time."""
    at = [0, *(i for i in range(1, len(path) - 1) if path[i] in receipting), len(path) - 1]
    a, b = max(zip(at, at[1:]), key=lambda s: sum(times[s[0] + 1:s[1] + 1]) - (s[1] - s[0]))
    lo, hi = max(a, 1), min(b, len(path) - 2)
    return [*path[1:lo], *path[hi + 1:-1]], list(path[lo:hi + 1])


def greedy_receipts(paths: list[tuple[int, ...]], n: int) -> list[int]:
    """H-E6: up to n ASes, one by one, each removing most from the sum over paths of (sum of squared segment
    lengths): the number of suspects per drop, summed over drop positions. A receipting AS that has a segment's a
    intermediates before it and b from it on splits it into a and b, a gain of 2ab."""
    cuts = [[1, len(p) - 1] for p in paths]  # segment borders, as positions on the path
    where: dict[int, list[tuple[int, int]]] = {}
    for j, p in enumerate(paths):
        for i in range(1, len(p) - 1):
            where.setdefault(p[i], []).append((j, i))

    def gain(a: int) -> int:
        return sum(2 * (i - max(c for c in cuts[j] if c <= i)) * (min(c for c in cuts[j] if c > i) - i) for j, i in where[a])

    left = {a: gain(a) for a in where}
    out: list[int] = []
    while left and len(out) < n:
        best = max(left, key=lambda a: (left[a], -a))
        out.append(best)
        del left[best]
        touched = {b for j, _ in where[best] for b in paths[j][1:-1]}
        for j, i in where[best]:
            cuts[j].append(i)
        for b in touched & set(left):
            left[b] = gain(b)
    return out


@lru_cache(maxsize=1)
def _rov_safe() -> frozenset[int]:
    with open(ROV, newline="", encoding="utf-8") as fh:
        return frozenset(int(r["asn"]) for r in csv.DictReader(fh) if r["status"] == "safe")


def defence_key(cfg: ASConfig) -> str:
    return f"probes={cfg.probes} silent={cfg.silent} hide={cfg.hide} bluff={cfg.bluff}" + (
        f" private={cfg.private}" if cfg.private else "") + (f" natural={cfg.natural} react={cfg.react}" if cfg.natural or cfg.react else "")


def _habit(cfg: ASConfig, s: int) -> float:
    """Share of its flows that source s sends off the shortest candidate for reasons of its own."""
    return random.Random(f"{cfg.seed}-habit-{s}").betavariate(0.5, 0.5 / cfg.natural - 0.5)


def act_share(eps: float, bluff: float, k: int) -> float:
    """Theorem 10: how often an adopter may follow its own preference among k candidates."""
    top = math.exp(eps) - 1.0
    return min(1.0 - math.exp(-eps), top / (k / bluff - 1.0)) if k > bluff else 1.0


@lru_cache(maxsize=1)
def _learned() -> dict[str, list[float]]:
    return json.loads(LEARNED.read_text(encoding="utf-8"))


def forward_net(net: dict, x: list[float]) -> float:
    """Attacker "mlp": log-odds of being an adopter."""
    z = (np.array(x) - net["mean"]) / net["sd"]
    return float(np.tanh(z @ net["w1"] + net["b1"]) @ net["w2"] + net["b2"])


@lru_cache(maxsize=1)
def _nets() -> dict[str, dict]:
    return {k: {n: np.array(v) for n, v in net.items()} for k, net in json.loads(NETS.read_text(encoding="utf-8")).items()}


def hitting_set(bad: list[set[int]]) -> list[int]:
    """Byzantine tomography (Avramopoulos and Rexford 2006): greedy smallest set of ASes that explains every faulty path. Only ASes that
    explain at least two paths not yet explained are returned, which spares ASes blamed for one unlucky path."""
    left, out = list(bad), []
    while left:
        count: dict[int, int] = {}
        for p in left:
            for a in p:
                count[a] = count.get(a, 0) + 1
        best = max(count, key=lambda a: (count[a], -a), default=None)
        if best is None or count[best] < 2:
            return out
        out.append(best)
        left = [p for p in left if best not in p]
    return out


def transit_split(path: tuple[int, ...], drop_idx: int, ok: bool, receipting: set[int], withheld: bool) -> tuple[list[int], list[int]]:
    """(forwarded, suspects) as the receipts alone show it, without the source or the destination: only stretches between receipting ASes."""
    at = [i for i in range(1, len(path) - 1) if path[i] in receipting]
    held = at if ok else [i for i in at if i <= drop_idx - withheld]
    if not held:
        return [], []
    silent = [i for i in at if i > held[-1]]
    return list(path[held[0]:held[-1]]), list(path[held[-1]:silent[0] + 1]) if silent else []


def view(w: list[int], epoch: int) -> list[float]:
    """What the colluding attackers know about a source. w: flows off the shortest candidate, flows, rank sum, extra hops."""
    off, n, rank, extra = w[:4]
    return [1.0, off / n, float(off > 0), math.log1p(off), math.log(n), n / (epoch + 1), rank / n, extra / n]


def run(cfg: ASConfig, data: str | Path = DATA, view_log: list | None = None, weights: list[float] | dict | None = None) -> dict:
    """view_log: if given, receives (is adopter, *view) for each crossing flow once attackers are active (training only).
    weights: overrides the stored model of attacker "learned"."""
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
    if not (0.0 <= cfg.probes and 0.0 <= cfg.liar_frac <= 1.0) or cfg.liar_targets < 0:
        raise ValueError("probes >= 0, liar_frac in [0, 1], liar_targets >= 0")
    if cfg.liar_frac > 0 and cfg.policy == "agreement":
        raise ValueError("liars are modelled for the local and shared policies only")
    if cfg.copy_on_demand and (cfg.shards > 1 or cfg.multipath or cfg.chooser != "trust"):
        raise ValueError("copy_on_demand needs shards = 1, no multipath and the trust chooser")
    if cfg.retries < 1 or cfg.dests < 0:
        raise ValueError("retries >= 1, dests >= 0")
    if cfg.retries > 1 and (cfg.shards > 1 or cfg.multipath or cfg.copy_on_demand or cfg.decoys):
        raise ValueError("retries needs shards = 1, no multipath, no copy_on_demand and no decoys")
    if cfg.receipt_placement not in RECEIPT_PLACEMENTS or cfg.watch < 0:
        raise ValueError(f"receipt_placement in {RECEIPT_PLACEMENTS}, watch >= 0")
    if not (0.0 <= cfg.theta <= 1.0 and 0.0 <= cfg.bluff <= 1.0):
        raise ValueError("theta and bluff in [0, 1]")
    if not 0.0 < cfg.probe_decay <= 1.0:
        raise ValueError("probe_decay in (0, 1]")
    if cfg.cusum_h < 0 or (cfg.cusum_h > 0 and not (cfg.probe_judge and cfg.convict_tau > 0)):
        raise ValueError("cusum_h >= 0, and it needs probe_judge and convict_tau > 0")
    if not (0.0 <= cfg.silent <= 1.0 and 0.0 <= cfg.hide <= 1.0):
        raise ValueError("silent and hide in [0, 1]")
    if (cfg.silent or cfg.hide) and (not cfg.probe_judge or cfg.shards > 1 or cfg.retries > 1 or cfg.decoys):
        raise ValueError("silent and hide need probe_judge, shards = 1, retries = 1 and no decoys")
    if not 0.0 <= cfg.test_share <= 1.0 or cfg.convict_delay < 0 or cfg.convict_batch < 1 or cfg.quorum < 0:
        raise ValueError("test_share in [0, 1], convict_delay >= 0, convict_batch >= 1, quorum >= 0")
    if cfg.private < 0 or (cfg.private and (not cfg.bluff or cfg.hide or cfg.silent or not cfg.probe_judge
                                            or cfg.shards > 1 or cfg.retries > 1 or cfg.decoys)):
        raise ValueError("private >= 0; it needs bluff and probe_judge, and excludes silent, hide, shards, retries and decoys")
    if cfg.quorum and cfg.policy != "local":
        raise ValueError("quorum counts reporters, which needs the local policy")
    if cfg.evidence not in EVIDENCE or cfg.receipt_mode not in RECEIPT_MODES or not 0.0 < cfg.receipt_share <= 1.0:
        raise ValueError(f"evidence in {EVIDENCE}, receipt_mode in {RECEIPT_MODES}, receipt_share in (0, 1]")
    if not all(0.0 <= x <= 1.0 for x in (cfg.natural, cfg.react, cfg.congest, cfg.link_down, cfg.enforce, cfg.exposed)) or cfg.convict_term < 0:
        raise ValueError("natural, react, congest, link_down, enforce and exposed in [0, 1], convict_term >= 0")
    if cfg.evidence != "sources" and (not cfg.probe_judge or cfg.policy == "agreement" or cfg.shards > 1 or cfg.multipath):
        raise ValueError("evidence other than sources needs probe_judge, one copy per flow and no agreement policy")
    if cfg.attacker == "sleuth" and (cfg.natural or cfg.react or cfg.receipt_mode != "free" or cfg.evidence != "sources"
                                     or cfg.coward or cfg.convict_term or cfg.enforce < 1.0 or cfg.exposed):
        raise ValueError("sleuth assumes the model of docs/PREREG_LEAKS.md")
    if cfg.median and (cfg.policy != "local" or not cfg.probe_judge or cfg.evidence != "sources"):
        raise ValueError("median compares reporters: local policy, probe_judge and evidence of sources only")
    if cfg.delay < 0 or (cfg.delay and (cfg.evidence != "sources" or cfg.liar_frac or cfg.policy == "agreement" or cfg.attacker in ("sleuth", "budget"))):
        raise ValueError("delay >= 0; it needs evidence of sources and excludes liars, the agreement policy and attackers sleuth and budget")
    if not 0.0 <= cfg.trim < 1.0 or ((cfg.trim or cfg.confirm) and (cfg.policy != "local" or not cfg.probe_judge or cfg.evidence != "sources")):
        raise ValueError("trim in [0, 1); trim and confirm compare reporters: local policy, probe_judge and evidence of sources only")
    if min(cfg.persist, cfg.pulse, cfg.scapegoats, cfg.victims) < 0 or not (0.0 < cfg.tau_slow <= 1.0 and 0.0 <= cfg.solo <= 1.0):
        raise ValueError("persist, pulse, scapegoats and victims >= 0, tau_slow in (0, 1], solo in [0, 1]")
    if cfg.volunteer not in ("", "cone", "irregular") or cfg.replies not in ("", "one-way", "two-way"):
        raise ValueError("volunteer in '', cone, irregular; replies in '', one-way, two-way")
    if cfg.volunteer == "irregular" and not 0 < cfg.natural < 1:
        raise ValueError("volunteer irregular needs natural in (0, 1)")
    if (cfg.persist or cfg.solo) and (not cfg.probe_judge or cfg.evidence not in ("sources", "both") or cfg.cusum_h or cfg.convict_term):
        raise ValueError("persist and solo judge the evidence of probe_judge; not with tunnels, cusum_h or convict_term")
    if cfg.explain and (not cfg.probe_judge or cfg.evidence != "sources" or cfg.median or cfg.trim or cfg.confirm or cfg.solo or cfg.quorum
                        or cfg.cusum_h or cfg.convict_term or cfg.convict_delay or cfg.probe_decay != 1.0):
        raise ValueError("explain revises the evidence of probe_judge: evidence of sources, immediate and permanent convictions, no other rule")
    if cfg.scapegoats and (not cfg.dests or cfg.liar_frac):
        raise ValueError("scapegoats needs dests and excludes liars")
    if cfg.replies and (cfg.delay or cfg.scapegoats or cfg.evidence != "sources" or cfg.attacker in ("sleuth", "budget")):
        raise ValueError("replies needs evidence of sources and excludes delay, scapegoats and attackers sleuth and budget")
    if not (0.0 <= cfg.avoid <= 1.0 and 0.0 <= cfg.victim_dests <= 1.0) or cfg.skew < 0:
        raise ValueError("avoid and victim_dests in [0, 1], skew >= 0")
    if cfg.certify and (cfg.convict_tau <= 0 or cfg.policy == "agreement" or cfg.evidence != "sources" or cfg.convict_term or cfg.explain):
        raise ValueError("certify judges the evidence of sources: it needs convict_tau > 0 and excludes the agreement policy, convict_term and explain")
    if not 0.0 <= cfg.roam <= 1.0 or (cfg.roam and not cfg.dests):
        raise ValueError("roam in [0, 1] needs dests")
    if cfg.aim < 0 or cfg.eyes < 0 or cfg.aim_turn < 1 or cfg.aim_at not in ("all", "suspects", "anywhere") or (cfg.aim and (not cfg.silent or cfg.replicas > 1)):
        raise ValueError("aim >= 0, eyes >= 0, aim_turn >= 1, aim_at all, suspects or anywhere; aim needs silent adopters and one replica")
    if not 0.0 <= cfg.vouched <= 1.0:
        raise ValueError("vouched in [0, 1]")
    if cfg.avoid and (cfg.convict_term or cfg.enforce < 1.0 or cfg.attacker == "sleuth"):
        raise ValueError("avoid is a consequence of its own: no convict_term, no enforce, not with attacker sleuth")
    if cfg.snapshot:
        data = Path(data).with_name(f"{cfg.snapshot}.as-rel2.txt.bz2")
    if cfg.attacker == "learned" and weights is None:
        weights = _learned()[defence_key(cfg)]
    if cfg.attacker in ("mlp", "mlp_mix") and weights is None:
        weights = _nets()["mixture" if cfg.attacker == "mlp_mix" else defence_key(cfg)]
    g, pf = _topology(str(data), cfg.n_transit, cfg.n_stubs, cfg.seed, cfg.k_paths)
    rng = random.Random(cfg.seed * 7919 + 11)
    nodes = [a for a in g.nodes if pf.up_segments(a)]
    idx = {a: i for i, a in enumerate(g.nodes)}
    transit = [a for a in nodes if g.customers[a] and a not in g.core]
    is_transit = set(transit)
    deg = lambda a: len(g.customers[a])  # noqa: E731
    mal_frac = cfg.mal_count / len(transit) if cfg.mal_count > 0 else cfg.mal_frac
    if cfg.mal_placement == "weighted":  # without replacement, probability proportional to customer degree (Efraimidis and Spirakis)
        wrng = random.Random(cfg.seed * 7919 + 15)
        key = {a: math.log(1.0 - wrng.random()) / deg(a) for a in transit}
        malicious = set(sorted(transit, key=lambda a: (-key[a], a))[:round(mal_frac * len(transit))])
    else:
        malicious = _pick(rng, transit, mal_frac, cfg.mal_placement, deg)
    rov = [a for a in nodes if a in _rov_safe()] if cfg.receipt_placement.startswith("rov") else []
    if cfg.receipt_placement == "rov":
        receipting = set(rov)
    elif rov:  # H-E7: as many receipting ASes as "rov", at the top or at random
        receipting = _pick(random.Random(cfg.seed * 7919 + 8), nodes, len(rov) / len(nodes), cfg.receipt_placement[4:], deg)
    elif cfg.receipt_placement == "greedy":
        plan_rng = random.Random(cfg.seed * 7919 + 7)
        pairs = [plan_rng.sample(nodes, 2) for _ in range(2000)]
        receipting = set(greedy_receipts([p[0] for p in (pf.paths(a, b) for a, b in pairs) if p],
                                         round(cfg.receipt_frac * len(nodes))))
    else:
        receipting = _pick(rng, nodes, cfg.receipt_frac, cfg.receipt_placement, deg)
    sources = sorted(rng.sample([a for a in nodes if a not in malicious], cfg.n_sources))
    adopters = set(rng.sample(sources, round(cfg.adopt_frac * len(sources))))
    targeted = set(rng.sample(sources, len(sources) // 2))
    if cfg.volunteer:
        vrng = random.Random(cfg.seed * 7919 + 19)
        if cfg.volunteer == "cone":  # neighbours share their way to the core; the block starts at a random place
            order, at = sorted(sources, key=lambda a: pf.up_segments(a)[0][::-1]), vrng.randrange(len(sources))
            order = order[at:] + order[:at]
        else:
            order = sorted(sources, key=lambda a: (-_habit(cfg, a), a))
        adopters = set(order[:len(adopters)])
    victims = set(random.Random(cfg.seed * 7919 + 20).sample(sources, cfg.victims)) if cfg.victims else set()
    heeding = set(random.Random(cfg.seed * 7919 + 21).sample(sources, round(cfg.avoid * len(sources))))
    hit_dests = set(random.Random(cfg.seed * 7919 + 22).sample(nodes, round(cfg.victim_dests * len(nodes))))
    weights_by_rank = [1.0 / k ** cfg.skew for k in range(1, len(sources) + 1)]
    ranked_sources = random.Random(cfg.seed * 7919 + 23).sample(sources, len(sources))
    silent = (set(random.Random(cfg.seed * 7919 + 10).sample(sorted(adopters), round(cfg.silent * len(adopters))))
              if cfg.silent else set())
    known = set(random.Random(cfg.seed * 7919 + 16).sample(sorted(silent), round(cfg.exposed * len(silent))))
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

    by_attacker = [False]  # did an attacker (not link loss) drop the last forwarded packet?

    late: list = [None]  # delay: (forwarded, suspects) of the last forwarded packet if it was late

    def split(path: tuple[int, ...], drop_idx: int) -> tuple[list[int], list[int]]:
        if late[0] is not None:
            return late[0]
        withheld = cfg.withhold and by_attacker[0] and path[drop_idx] in receipting
        return blame(path, drop_idx, receipting, withheld, cfg.blame_silent)

    def lied(src: int, path: tuple[int, ...], ok: bool, drop_idx: int):
        """None: src reports honestly. (): a lie that receipts exposed. Else the false (forwarded, suspects)."""
        t = next((i for i in range(1, len(path) - 1) if path[i] in framed), None) if src in liars else None
        if t is None:
            return None
        # H-B2: report a drop at the framed AS. Unforgeable receipts expose the lie if a receipting AS after it
        # (or the receipting destination) actually received the packet; an exposed report is discarded.
        lies[0] += 1
        reached = len(path) - 1 if ok else drop_idx
        honest_end = ok and cfg.vouched and random.Random(cfg.seed * 7919 + 21 + src * 1000003 + path[-1]).random() < cfg.vouched
        if honest_end or any(path[j] in receipting for j in range(t + 1, reached + 1)):
            lies[1] += 1
            return ()
        return list(path[1:t]), [path[t]]

    ledger = Ledger(cfg.certify_loss, cfg.certify, cfg.certify_liars, len(transit), cfg.certify_cover, cfg.certify_by_dest) if cfg.certify else None

    shared: dict[int, int] = {}

    def testify(src: int, path: tuple[int, ...], ok: bool, drop_idx: int) -> None:
        lie = lied(src, path, ok, drop_idx)
        if lie != ():
            ledger.record(src, *(lie or ((path[1:-1], ()) if ok else split(path, drop_idx))), to[0])

    def record(src: int, path: tuple[int, ...], ok: bool, drop_idx: int) -> None:
        if not sampled[0]:
            return
        if ledger:
            testify(src, path, ok, drop_idx)
        inter = list(path[1:-1])
        if agree is not None:
            agree.record_own(src_id[src], [idx[a] for a in inter], ok)
            agree.record_report(src_id[src], [idx[a] for a in inter], ok)
            return
        tb = pooled if cfg.policy == "shared" else tables.setdefault(src, TrustTable("e2e"))
        lie = lied(src, path, ok, drop_idx)
        if lie is not None:
            if lie:
                tb.record_split(*lie)
            return
        if ok:
            tb.record(inter, True, None)
        else:
            parts = split(path, drop_idx)
            tb.record_split(*parts)
            suspects[0] += len(parts[1])
            suspects[1] += 1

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
    suspects = [0, 0]  # suspects named, failures recorded
    flagged: set[int] = set()  # H-E1: sources that the colluding attackers take for adopters
    watched: dict[int, list[int]] = {}  # source -> what attackers saw of it, see view()
    bluff_rng = random.Random(cfg.seed * 7919 + 9)  # used only with bluff > 0
    hide_rng = random.Random(cfg.seed * 7919 + 12)  # used only with hide > 0
    # measured flows: sent, delivered, crossing an attacker, dropped by one
    roles = {"silent": [0, 0, 0, 0], "other": [0, 0, 0, 0], "victim": [0, 0, 0, 0]}
    sleuth = (Sleuth(sorted(malicious), sources, len(silent), cfg.convict_tau, cfg.convict_min_obs, cfg.quorum, cfg.seed * 7919 + 13)
              if cfg.attacker == "sleuth" else None)
    private_rng = random.Random(cfg.seed * 7919 + 14)  # used only with private > 0
    left_shortest: set[int] = set()  # attacker "sleuth": sources seen off the shortest candidate
    reporters: dict[int, set[int]] = {}  # judged-apart evidence: AS -> adopters that hold a failure at it
    own: dict[int, TrustTable] = {}  # median: each reporter's own judged-apart evidence
    open_failures: dict[int, list[tuple[int, list[int]]]] = {}  # explain: AS -> (epoch, suspects) of failures blamed on it so far
    by_epoch: dict[int, dict[int, list[float]]] = {}  # persist: AS -> epoch -> judged-apart successes, failures

    def half_agree(a: int, tbs) -> bool:
        """At least half of the reporters with evidence on a see a failure share of at least tau themselves."""
        seen = [(t.alpha.get(a, 1.0) - 1.0, t.beta.get(a, 1.0) - 1.0) for t in tbs]
        votes = [b / (g + b) >= cfg.convict_tau for g, b in seen if g + b > 0]
        return 2 * sum(votes) >= len(votes) > 0

    group = (set(random.Random(cfg.seed * 7919 + 18).sample(sorted(adopters), len(adopters) // 2)) if cfg.confirm else set())

    def rule(a: int, by_source: dict[int, TrustTable]) -> bool:
        """trim and confirm, on the reporters' own evidence about a."""
        seen = [(s, t.alpha.get(a, 1.0) - 1.0, t.beta.get(a, 1.0) - 1.0) for s, t in sorted(by_source.items())]
        seen = [x for x in seen if x[1] + x[2] > 0]

        def share(part) -> tuple[float, float]:
            n = sum(g + b for _, g, b in part)
            return n, sum(b for _, _, b in part) / n if n else 0.0

        if cfg.trim:
            ranked = sorted(seen, key=lambda x: (-x[2] / (x[1] + x[2]), x[0]))
            if share(ranked[math.ceil(cfg.trim * len(ranked)):])[1] < cfg.convict_tau:
                return False
        if cfg.confirm:
            for inside in (True, False):
                n, bad_share = share([x for x in seen if (x[0] in group) == inside])
                if n < cfg.convict_min_obs / 2 or bad_share < cfg.convict_tau:
                    return False
        return True

    pending: list[tuple[int, int, int]] = []  # convictions not yet enforced: epoch, AS, judgement
    convicted_at: dict[int, int] = {}  # AS -> index of the judgement that convicted it, once enforced
    judgements = 0

    real_rng = random.Random(cfg.seed * 7919 + 17)  # natural, react, sampled receipts, enforce: other runs are unchanged
    habit = {s: _habit(cfg, s) for s in sources} if 0 < cfg.natural < 1 else {}
    failed_last: set[int] = set()
    discriminates = cfg.attacker in ("infer", "learned", "sleuth", "mlp", "mlp_mix", "adopter_aware")
    marks = cfg.receipt_mode == "request" or cfg.evidence == "tunnel"  # adopters' packets are recognisable as such
    ignored: set[int] = set()  # convicted, but nobody acts
    ever: dict[bool, set[int]] = {True: set(), False: set()}
    release: dict[int, int] = {}
    tunnel: dict[tuple[int, ...], list[int]] = {}  # evidence "tunnel": path -> flows, failures
    overhead = [0, 0, 0]  # measured: receipts issued, marked packets, evidence reports
    sampled = [True]  # does the current flow's packet get receipts?

    def alive(p: tuple[int, ...], epoch: int) -> bool:
        return all(random.Random(f"{cfg.seed}-down-{min(a, b)}-{max(a, b)}-{epoch}").random() >= cfg.link_down for a, b in zip(p, p[1:]))

    @lru_cache(maxsize=None)
    def congested(a: int, epoch: int) -> float:
        return CONGESTION_LOSS if random.Random(f"{cfg.seed}-congested-{a}-{epoch}").random() < cfg.congest else 0.0

    def tested(a: int, src: int) -> bool:
        return cfg.test_share >= 1.0 or random.Random(f"{cfg.seed}-test-{a}-{src}").random() < cfg.test_share

    crossing = dropped_mal = 0  # H-E8: measured flows whose first path crosses an attacker; those dropped by one
    convicted: set[int] = set()  # H-A4: ASes proven to drop; convicted attackers stop dropping
    first_conviction = -1
    spent: dict[int, int] = {}  # attacker "budget": packets dropped by each malicious AS in the current epoch

    def attacks(a: int, src: int, epoch: int, disguised: bool = False, rest: tuple[int, ...] = ()) -> bool:
        if a not in malicious or (a in convicted and a not in ignored and not cfg.avoid) or epoch < cfg.watch:
            return False
        if a in convicted and cfg.avoid and cfg.retaliate:
            return True  # nothing left to hide
        if cfg.eyes and len(met.get(src, ())) > cfg.eyes:
            return False
        if cfg.victim_dests and to[0] not in hit_dests:
            return False
        if (cfg.pulse and (epoch - cfg.watch) % cfg.pulse) or (cfg.victims and src not in victims):
            return False
        if cfg.coward and any(b in receipting for b in rest):
            return False
        if discriminates and (marks and src in adopters or src in known):
            return False
        if cfg.attacker in ("infer", "learned", "sleuth", "mlp", "mlp_mix"):
            return (src not in flagged or disguised) and (sleuth is None or tested(a, src))
        if cfg.attacker == "on_off":
            return epoch % cfg.period < cfg.period // 2
        if cfg.attacker == "adopter_aware":
            return src not in adopters or disguised  # H-B1: a disguised probe looks like non-adopter traffic
        if cfg.attacker == "conflicting":
            return src in targeted
        return True

    def record_hidden(src: int, path: tuple[int, ...], ok: bool, drop_idx: int) -> None:
        if not sampled[0]:
            return
        if ledger:
            testify(src, path, ok, drop_idx)
        # N1: evidence apart from real traffic, so the attacker's good treatment of known adopters cannot dilute it
        lie = lied(src, path, ok, drop_idx)
        if lie == ():
            return
        good, blamed = lie or ((list(path[1:-1]), []) if ok else split(path, drop_idx))
        if cfg.explain and blamed:
            if not convicted.isdisjoint(blamed):
                blamed = []  # a convicted AS explains the failure
            for a in blamed:
                open_failures.setdefault(a, []).append((now[0], blamed))
        probe_table.record_split(good, blamed)
        if cfg.median or cfg.trim or cfg.confirm or cfg.solo:
            own.setdefault(src, TrustTable("e2e")).record_split(good, blamed)
        for a in blamed:
            reporters.setdefault(a, set()).add(src)
        if cfg.persist:
            for i, (part, x) in enumerate(((good, 1.0), (blamed, 1.0 / max(1, len(blamed))))):
                for a in part:
                    by_epoch.setdefault(a, {}).setdefault(now[0], [0.0, 0.0])[i] += x
        if cfg.cusum_h > 0:
            for a in good:
                cusum[a] = max(0.0, cusum.get(a, 0.0) - cfg.convict_tau)
            for a in blamed:
                cusum[a] = cusum.get(a, 0.0) + (1.0 - cfg.convict_tau) / len(blamed)

    def absolve(x: int) -> None:
        """x is convicted: the other suspects of its failures no longer bear blame for them."""
        for e, blamed in open_failures.pop(x, []):
            for a in blamed:
                if a != x:
                    open_failures[a].remove((e, blamed))
                    probe_table.beta[a] -= 1.0 / len(blamed)
                    if cfg.persist:
                        by_epoch[a][e][1] -= 1.0 / len(blamed)

    def persists(a: int, n: float, bad: float) -> bool:
        """The slow rule: a lower share suffices if enough single epochs show it. Congestion passes, an attacker stays."""
        return (n >= cfg.convict_min_obs and bad / n >= cfg.tau_slow
                and sum(b / (g + b) >= cfg.tau_slow for g, b in by_epoch.get(a, {}).values() if b > 1e-9) >= cfg.persist)

    def alone(a: int) -> bool:
        """One reporter's own evidence suffices: pooling hides an attack on a few sources."""
        for t in own.values():
            bad = t.beta.get(a, 1.0) - 1.0
            n = bad + t.alpha.get(a, 1.0) - 1.0
            if n >= cfg.convict_min_obs and bad / n >= cfg.solo:
                return True
        return False

    def frames(path: tuple[int, ...], i: int) -> bool:
        return not goats.isdisjoint(blame(path, i, receipting, cfg.withhold and path[i] in receipting, cfg.blame_silent)[1])

    def reply(path: tuple[int, ...], src: int, epoch: int, prng: random.Random, disguised: bool) -> tuple[bool, int]:
        """The answer travels back on the same path. A lost one looks like a failure; late[0] holds what the source then believes."""
        back = path[::-1]
        for i in range(1, len(back)):
            lost = prng.random() < link_loss(back[i - 1], back[i]) + (congested(back[i], epoch) if cfg.congest else 0.0)
            j = i - 1
            if not lost and i < len(back) - 1 and attacks(back[i], src, epoch, disguised, back[i + 1:-1]) and prng.random() < cfg.drop:
                lost, j, by_attacker[0] = True, i, True
            if lost:
                late[0] = (blame(back, j, receipting, cfg.withhold and by_attacker[0] and back[j] in receipting, cfg.blame_silent)
                           if cfg.replies == "two-way" else blame(path, len(path) - 1, receipting, False, cfg.blame_silent))
                return False, len(path) - 1
        return True, len(path) - 1

    def forward_late(path: tuple[int, ...], src: int, epoch: int, prng: random.Random, disguised: bool) -> tuple[bool, int]:
        times, held, hit = [0.0], 0.0, False
        for i in range(1, len(path)):
            if prng.random() < link_loss(path[i - 1], path[i]) + (congested(path[i], epoch) if cfg.congest else 0.0):
                return False, i - 1
            times.append(prng.expovariate(1.0) + held)
            held = cfg.delay if i < len(path) - 1 and attacks(path[i], src, epoch, disguised, path[i + 1:-1]) and prng.random() < cfg.drop else 0.0
            hit |= held > 0
        if sum(times) > deadline(len(path) - 1):
            by_attacker[0], late[0] = hit, blame_late(path, times, receipting)
        return late[0] is None, len(path) - 1

    def forward(path: tuple[int, ...], src: int, epoch: int, prng: random.Random, disguised: bool = False) -> tuple[bool, int]:
        by_attacker[0], late[0] = False, None
        if cfg.delay:
            return forward_late(path, src, epoch, prng, disguised)
        for i in range(1, len(path)):
            if prng.random() < link_loss(path[i - 1], path[i]) + (congested(path[i], epoch) if cfg.congest else 0.0):
                return False, i - 1
            if i == len(path) - 1:
                return reply(path, src, epoch, prng, disguised) if cfg.replies else (True, i)
            if cfg.replies or (goats and path[i] in malicious and not frames(path, i)):
                continue
            if attacks(path[i], src, epoch, disguised, path[i + 1:-1]) and prng.random() < cfg.drop:
                if cfg.attacker != "budget":
                    by_attacker[0] = True
                    return False, i
                # Stealth budget: the attacker cannot tell decoys from data, so it spends its budget on whatever
                # arrives first in the epoch.
                if spent.get(path[i], 0) < cfg.budget:
                    spent[path[i]] = spent.get(path[i], 0) + 1
                    by_attacker[0] = True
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
    probes_sent = aims_sent = 0
    met: dict[int, set[int]] = {}  # eyes: source -> destinations that attackers saw it send to
    probe_table = TrustTable("e2e")  # used only with probe_judge
    cusum: dict[int, float] = {}  # H-I1: transit AS -> evidence of a change; old successes cannot push it below 0
    replica_of: dict[int, list[int]] = {}
    favourites = ({s: random.Random(f"{cfg.seed}-dests-{s}").sample([a for a in nodes if a != s], cfg.dests) for s in sources}
                  if cfg.dests else {})

    goats: set[int] = set()
    if cfg.scapegoats:  # the honest ASes that share the largest part of their traffic with attackers in the same suspect segment
        seen_on, shared = {}, {}
        for s in sources:
            for p in (c[0] for d in favourites[s] if (c := pf.paths(s, d))):
                hit = {a for i in range(1, len(p) - 1) if p[i] in malicious
                       for a in blame(p, i, receipting, cfg.withhold and p[i] in receipting, cfg.blame_silent)[1]}
                for a in p[1:-1]:
                    if a in is_transit and a not in malicious:
                        seen_on[a] = seen_on.get(a, 0) + 1
                        shared[a] = shared.get(a, 0) + (a in hit)
        goats = set(sorted((a for a in seen_on if seen_on[a] >= GOAT_FLOWS and shared[a]),
                           key=lambda a: (-shared[a] / seen_on[a], a))[:cfg.scapegoats])
        framed = goats

    def replicas(dst: int) -> list[int]:
        if dst not in replica_of:
            others = [a for a in nodes if a != dst]
            extra = random.Random(f"{cfg.seed}-replica-{dst}").sample(others, min(cfg.replicas - 1, len(others)))
            replica_of[dst] = [dst, *extra]
        return replica_of[dst]

    now, to = [0], [0]  # current epoch and destination
    aim_rng = random.Random(cfg.seed * 7919 + 24)  # used only with aim > 0 or roam > 0
    aimed: list[tuple[int, int]] = []  # (silent adopter, destination), sent once per epoch

    def take_aim() -> list[tuple[int, int]]:
        everyone = [a for a in transit if a not in convicted]
        named = [a for a in everyone if (b := probe_table.beta.get(a, 1.0) - 1.0) > 0
                 and b / (b + probe_table.alpha.get(a, 1.0) - 1.0) >= cfg.certify_loss] if cfg.aim_at == "suspects" else []
        out = []
        for s in sorted(silent):
            for _ in range(cfg.aim):
                if cfg.aim_at == "anywhere":
                    out.append((s, aim_rng.choice([a for a in nodes if a != s])))
                    continue
                for _ in range(20):  # not every AS has a customer that s reaches through it on the shortest path
                    x = aim_rng.choice(named if named and aim_rng.random() < 0.5 else everyone)
                    d = aim_rng.choice(sorted(g.customers[x]))
                    if d != s and (c := pf.paths(s, d)) and x in c[0][1:-1]:
                        out.append((s, d))
                        break
        return out

    for epoch in range(cfg.epochs):
        now[0] = epoch
        if agree is not None:
            agree.refresh()
        if epoch and (cfg.decay_pos, cfg.decay_neg) != (1.0, 1.0):
            for tb in [pooled, *tables.values()]:
                tb.decay(cfg.decay_pos, cfg.decay_neg)
        if epoch and cfg.probe_decay != 1.0:
            probe_table.decay(cfg.probe_decay)
        spent.clear()
        measuring = epoch >= cfg.warmup
        if cfg.aim and epoch % cfg.aim_turn == 0:
            aimed = take_aim()
        for f in range(cfg.flows_per_epoch + len(aimed)):
            if f < cfg.flows_per_epoch:
                src = flow_rng.choices(ranked_sources, weights_by_rank)[0] if cfg.skew else flow_rng.choice(sources)
                dst = flow_rng.choice(favourites[src] if cfg.dests and not (cfg.roam and aim_rng.random() < cfg.roam) else nodes)
            else:  # treated like any other flow of a silent adopter, by itself and by everybody else
                src, dst = aimed[f - cfg.flows_per_epoch]
                aims_sent += measuring
            if dst == src:
                continue
            if cfg.replicas > 1:
                # H-A3: candidates to every replica; sorted by length so that non-adopters take the nearest (anycast)
                cands = sorted((p for r in replicas(dst) if r != src for p in pf.paths(src, r)), key=lambda p: (len(p), p))
            else:
                cands = pf.paths(src, dst)
            if cfg.link_down:
                cands = [p for p in cands if alive(p, epoch)]
            if convicted and src in heeding:  # convictions are public, so attackers judge path choice against what is left
                cands = [p for p in cands if convicted.isdisjoint(p[1:-1])] or cands
            to[0] = dst
            grp = "adopter" if src in adopters else "other"
            if not cands:
                unreachable += measuring
                continue
            # hidden: this adopter flow follows the non-adopters' rule
            hidden = src in silent or bool(cfg.hide and src in adopters and hide_rng.random() < cfg.hide)
            if cfg.private and src in adopters:
                hidden = private_rng.random() >= act_share(cfg.private, cfg.bluff, len(cands))
            chosen = cands[:1] if hidden else choose(src, cands)
            if cfg.bluff and (src not in adopters or src in silent or (cfg.private and hidden)) and bluff_rng.random() < cfg.bluff:
                chosen = [bluff_rng.choice(cands)]
            if (cfg.natural or cfg.react) and (src not in adopters or hidden or cfg.evidence == "tunnel"):
                after_failure, usual, any_path = real_rng.random(), real_rng.random(), real_rng.choice(cands)
                if src in failed_last and after_failure < cfg.react:
                    chosen = [any_path]
                elif usual < habit.get(src, cfg.natural):
                    chosen = [random.Random(f"{cfg.seed}-prefers-{src}-{dst}").choice(cands)]
            sampled[0] = cfg.receipt_mode != "sample" or real_rng.random() < cfg.receipt_share
            crosses = any(a in malicious for a in chosen[0][1:-1])
            if cfg.eyes and crosses:
                met.setdefault(src, set()).add(dst)
            if cfg.attacker in ("infer", "learned", "mlp", "mlp_mix") and crosses:
                w = watched.setdefault(src, [0, 0, 0, 0, 0, 0, 0])
                w[4] += w[6]
                w[5] += w[6] and chosen[0] != cands[0]
                w[0] += chosen[0] != cands[0]
                w[1] += 1
                w[2] += cands.index(chosen[0])
                w[3] += len(chosen[0]) - len(cands[0])
                if cfg.attacker in ("mlp", "mlp_mix"):
                    flag = forward_net(weights, [*view(w, epoch)[1:], w[4], w[5]]) > math.log(cfg.theta / (1.0 - cfg.theta))
                elif cfg.attacker == "infer":
                    flag = w[0] and w[0] / w[1] > cfg.theta
                else:  # P(adopter) > theta
                    z = sum(b * x for b, x in zip(weights, view(w, epoch)))
                    flag = 1.0 / (1.0 + math.exp(-max(-500.0, min(500.0, z)))) > cfg.theta
                (flagged.add if flag else flagged.discard)(src)
                if view_log is not None and epoch >= cfg.watch:
                    view_log.append((src in adopters, *view(w, epoch), w[4], w[5]))
            if sleuth is not None and crosses and chosen[0] != cands[0] and src not in left_shortest:
                left_shortest.add(src)
                flagged.add(src)
            ok_any, arrived, flow_packets, attacked = False, 0, 0, False
            for p in chosen:
                if cfg.decoys and src in adopters:
                    # H-A5: the real packet and d decoys on the same path, in random order; decoys are not evidence
                    order = [True] + [False] * cfg.decoys
                    decoy_rng.shuffle(order)
                    for real in order:
                        res = forward(p, src, epoch, pkt_rng)
                        if real:
                            ok, di, hit = *res, by_attacker[0]
                    by_attacker[0] = hit
                    flow_packets += cfg.decoys
                else:
                    ok, di = forward(p, src, epoch, pkt_rng)
                flow_packets += 1
                dropped_mal += measuring and by_attacker[0]
                attacked |= by_attacker[0]
                ok_any |= ok
                arrived += ok
                if sleuth is not None:
                    # what the colluding attackers on the path know about this source's evidence on each of them
                    good, blamed = (p[1:-1], []) if ok else split(p, di)
                    for i in range(1, min(di + 1, len(p) - 1)):
                        if p[i] in malicious:
                            sleuth.good[sleuth.row[p[i]], sleuth.col[src]] += p[i] in good
                            sleuth.bad[sleuth.row[p[i]], sleuth.col[src]] += (p[i] in blamed) / max(1, len(blamed))
                if cfg.receipt_frac and (measuring or cfg.evidence in ("transit", "both")):
                    hides = cfg.withhold and by_attacker[0] and p[di] in receipting
                    issued = sum(a in receipting for a in p[1:(len(p) - 1 if ok else di + 1 - hides)])
                    if measuring and (cfg.receipt_mode != "request" or src in adopters):
                        overhead[0] += issued * sampled[0]
                    if cfg.evidence in ("transit", "both") and sampled[0] and not (cfg.evidence == "both" and hidden):
                        good, blamed = transit_split(p, di, ok, receipting, hides)
                        if good or blamed:
                            probe_table.record_split(good, blamed)
                overhead[1] += measuring and marks and src in adopters
                overhead[2] += measuring and hidden and sampled[0]
                if cfg.evidence == "tunnel" and src in adopters:
                    t = tunnel.setdefault(p, [0, 0])
                    t[0] += 1
                    t[1] += not ok
                elif hidden:
                    record_hidden(src, p, ok, di)
                elif src in adopters:
                    record(src, p, ok, di)
                    record_path(p, ok)
            if src in watched:
                watched[src][6] = int(attacked)
            first_ok = ok_any
            while src in adopters and not ok_any and len(chosen) < cfg.retries:
                untried = [p for p in cands if p not in chosen] or cands
                p = choose(src, untried)[0]
                ok_any, di = forward(p, src, epoch, pkt_rng)
                record(src, p, ok_any, di)
                record_path(p, ok_any)
                chosen.append(p)
                flow_packets += 1
            for j in range(math.ceil(cfg.probes) if src in adopters else 0):
                if probe_rng.random() >= cfg.probes - j:
                    continue
                # H-B1: a disguised probe on the adopter's path; evidence only, not data. Its own random stream keeps
                # the real packets' draws unchanged.
                pok, pdi = forward(chosen[0], src, epoch, probe_rng, disguised=True)
                if cfg.probe_judge:
                    record_hidden(src, chosen[0], pok, pdi)
                else:
                    record(src, chosen[0], pok, pdi)
                probes_sent += measuring
            (failed_last.discard if ok_any else failed_last.add)(src)
            delivered = arrived >= cfg.shards_needed if cfg.shards > 1 else ok_any
            if measuring:
                st = stats[grp]
                st[0] += 1
                st[1] += delivered
                st[2] += crosses
                crossing += crosses
                if (src in victims or dst in hit_dests) and src not in adopters:
                    for i, x in enumerate((1, delivered, crosses, attacked)):
                        roles["victim"][i] += x
                if src in silent or src not in adopters:
                    ro = roles["silent" if src in silent else "other"]
                    for i, x in enumerate((1, delivered, crosses, attacked)):
                        ro[i] += x
                hops.append(len(chosen[0]) - 1)
                copies += len(chosen)
                packets += flow_packets
                if src in adopters:
                    first_try[0] += first_ok
                    first_try[1] += len(chosen)
                if src in adopters and all(any(a in malicious for a in p[1:-1]) for p in cands):
                    allbad[0] += 1
                    allbad[1] += delivered
        if cfg.convict_tau > 0 and (epoch - cfg.watch + 1) % cfg.convict_batch == 0:
            # H-A4: pooled receipt-narrowed evidence of the adopters; convictions are permanent
            tbs = [pooled] if cfg.policy == "shared" else [tables[s] for s in adopters if s in tables]
            if cfg.evidence == "tunnel":
                works = {a for p, (n, bad) in tunnel.items() if n >= 3 and bad / n < 0.5 for a in p[1:-1]}
                named = hitting_set([set(p[1:-1]) - works for p, (n, bad) in tunnel.items() if n >= 3 and bad / n >= 0.5])
                pending += [(epoch + cfg.convict_delay, a, judgements) for a in named if a in is_transit and a not in convicted]
            if ledger:  # how many attackers share suspicion with an honest AS when it is judged
                for a in transit:
                    if a not in malicious:
                        shared[a] = max(shared.get(a, 0), len(ledger.partners(a, convicted) & malicious))
            while True:
                found: list[tuple[float, int]] = []
                for a in transit if cfg.evidence != "tunnel" else ():
                    if a in convicted or any(a == p[1] for p in pending):
                        continue
                    if ledger:
                        if ledger.guilty(a, convicted):
                            found.append((ledger.wealth(a, frozenset(convicted)), a))
                        continue
                    al = sum(t.alpha[a] - 1.0 for t in tbs if a in t.alpha)
                    be = sum(t.beta[a] - 1.0 for t in tbs if a in t.beta)
                    guilty = (al + be >= cfg.convict_min_obs and be / (al + be) >= cfg.convict_tau
                              and (not cfg.median or half_agree(a, tbs))
                              and (not (cfg.trim or cfg.confirm) or rule(a, tables))
                              and (not cfg.quorum or sum(t.beta.get(a, 1.0) > 1.0 for t in tbs) >= cfg.quorum))
                    share = be / (al + be) if guilty else 0.0
                    if not guilty and cfg.probe_judge:
                        pa, pb = probe_table.alpha.get(a, 1.0) - 1.0, probe_table.beta.get(a, 1.0) - 1.0
                        guilty = (pa + pb >= cfg.convict_min_obs and len(reporters.get(a, ())) >= cfg.quorum and (not cfg.median or half_agree(a, own.values()))
                                  and (not (cfg.trim or cfg.confirm) or rule(a, own)) and (
                            cusum.get(a, 0.0) >= cfg.cusum_h if cfg.cusum_h > 0 else pb / (pa + pb) >= cfg.convict_tau))
                        share = pb / max(pa + pb, 1e-9)
                        guilty = guilty or bool(cfg.persist and persists(a, pa + pb, pb)) or bool(cfg.solo and alone(a))
                    if guilty:
                        found.append((share, a))
                if cfg.explain and found:
                    found = [max(found)]
                    absolve(found[0][1])
                pending += [(epoch + cfg.convict_delay, a, judgements) for _, a in found]
                if not cfg.explain or not found:
                    break
            judgements += 1
            if sleuth is not None:
                sleuth.judge()
        for p in [p for p in pending if p[0] <= epoch]:
            pending.remove(p)
            convicted.add(p[1])
            ever[p[1] in malicious].add(p[1])
            if cfg.enforce < 1.0 and real_rng.random() >= cfg.enforce:
                ignored.add(p[1])
            if cfg.convict_term:
                release[p[1]] = epoch + cfg.convict_term
            convicted_at[p[1]] = p[2]
            first_conviction = epoch if first_conviction < 0 else first_conviction
        for a in [a for a, e in release.items() if e <= epoch]:
            del release[a]
            convicted.discard(a)
            ignored.discard(a)
            for tb in (probe_table, pooled, *tables.values(), *own.values()):
                tb.alpha.pop(a, None)
                tb.beta.pop(a, None)
            cusum.pop(a, None)
            reporters.pop(a, None)
            for p in [p for p in tunnel if a in p]:
                del tunnel[p]
        if sleuth is not None and epoch >= cfg.watch:
            # attackers know the policy: only judgements whose convictions are already enforced tell them anything
            seen_judgements = sum(e + cfg.convict_delay <= epoch for e in range(epoch + 1)
                                  if cfg.convict_tau > 0 and (e - cfg.watch + 1) % cfg.convict_batch == 0)
            sleuth.update(convicted_at, left_shortest, seen_judgements)
            flagged = left_shortest | sleuth.suspects()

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
    # convictable: attackers with enough pooled observations for a conviction
    convictable = sum(obs.get(a, 0.0) >= cfg.convict_min_obs for a in malicious)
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

    def role(num, den, who):
        return roles[who][num] / roles[who][den] if roles[who][den] else math.nan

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
        "convicted_true": len(ever[True]),
        "convicted_false": len(ever[False]),
        "first_conviction_epoch": first_conviction,
        "probes_per_flow": probes_sent / sent if sent else float("nan"),
        "aimed_per_flow": aims_sent / sent if sent else float("nan"),
        "framed_convicted": len(convicted & framed),
        "lies_reported": lies[0],
        "lies_exposed": lies[1],
        "flagged_adopters": len(flagged & adopters) / len(adopters) if adopters else float("nan"),
        "flagged_others": len(flagged - adopters) / (len(sources) - len(adopters)) if len(adopters) < len(sources) else float("nan"),
        "sleuth_auc": sleuth.auc(silent, left_shortest) if sleuth is not None else math.nan,
        "spared_silent": len(flagged & silent) / len(silent) if silent else math.nan,
        "receipts_per_flow": overhead[0] / sent if sent else math.nan,
        "marked_per_flow": overhead[1] / sent if sent else math.nan,
        "reports_per_flow": overhead[2] / sent if sent else math.nan,
        "crossing_malicious": crossing,
        "dropped_malicious": dropped_mal,
        "delivery_silent": role(1, 0, "silent"),
        "delivery_victims": role(1, 0, "victim"),  # victims that do not adopt
        "drop_silent": role(3, 2, "silent"),  # share of crossing flows that an attacker dropped
        "drop_others": role(3, 2, "other"),
        "mean_suspects": suspects[0] / suspects[1] if suspects[1] else float("nan"),
        "convictable": convictable,
        "shared_max": max(shared.values(), default=0),
        "shared_beyond": sum(n > cfg.certify_cover for n in shared.values()),
        "beyond_liars": sum(len({r for r, _ in ledger.bad.get(a, ())}) > cfg.certify_liars for a in malicious) if ledger else 0,
        "unreachable": unreachable,
        "loc_auc": auc,
        "loc_auc_mle": auc_mle,
        "loc_observed_malicious": len(bad),
    }
