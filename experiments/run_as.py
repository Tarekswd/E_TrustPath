"""AS-level experiments (NOVELTY_PLAN.md section 3). All values are SIMULATED.

    python3 experiments/run_as.py <grid> [seeds=30] [out_root=results]

grid:
  T1  adoption curve: adopt_frac x policy x attacker placement x malicious fraction, attacker "always"
  T2  attacker strategies: adopt_frac x attacker strategy x policy, top placement, 5 % malicious
  T3  partial receipts: receipt_frac x receipt placement x attacker x drop rate, full adoption, local policy
  AUC control runs explaining the adopter_aware localisation AUC (attackers that never drop)
  FULL  headline T1-T3 cells on the whole CAIDA graph (no subsample)
  B   baselines: trust vs oracle vs random K-path choice, full adoption
  G   on-off attackers vs (asymmetric) forgetting, full adoption
  S   sensitivity: trust penalty x K candidate paths
  FULL2  whole CAIDA graph with 14 attackers (the subsample's count) + oracle/random ceilings
  A   when every candidate is bad: more paths, redundancy, replicas, accountability, decoys (docs/PREREG_ALLBAD.md)
  N   disguised probes, framing attack on conviction, copies on demand (docs/PREREG_NOVEL.md)
  D   per-AS trust vs path switching: chooser x destinations per source x retries (docs/PREREG_SWITCH.md)
  E1, E3 .. E9  nine follow-up ideas, seeds 61-90 (docs/PREREG_IDEAS.md; H-E2 reuses E1's cells)
  F   combined attacks against the full defence, seeds 91-120 (docs/PREREG_COMBINED.md)
  F2  quiet phase before the attack, forgetting probe table, seeds 121-150 (same file)
  K   what gives a watcher away, seeds 211-240 (docs/PREREG_LEAKS.md)
  V, CW, CT, R, AL, M, FULL3  visible receipts, published systems, robustness, low adoption, trained attackers, whole graph, seeds 241-270
      (docs/PREREG_REALISM.md); RS-<date>  the snapshot rows of grid R on an earlier CAIDA file in data/
  L   infiltrators among the adopters, seeds 271-300 (docs/PREREG_INFILTRATORS.md)
  ZD        certified rule with accounts per destination, seeds 601-630
  P1 .. P5  patient attackers and the slow rule, framing by attackers, few victims, volunteers, dropped replies, seeds 331-360
      (docs/PREREG_ADAPTIVE.md)
  smoke  a few runs for CI (needs the CAIDA snapshot)
Downloads the CAIDA AS-relationships snapshot (serial-2, 2026-11-01) into data/ if missing. Use is subject to
the CAIDA Acceptable Use Agreement: https://www.caida.org/about/legal/aua/
"""
import csv
import os
import platform
import subprocess
import sys
import time
import urllib.request
from multiprocessing import Pool
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from dataclasses import asdict  # noqa: E402

from trustpath.assim import DATA, ASConfig, run  # noqa: E402

URL = "https://publicdata.caida.org/datasets/as-relationships/serial-2/" + DATA.name


# docs/PREREG_HIDDEN.md: the eight defences and what all cells of grid H share (also used by train_attacker.py)
DEFENCES_H = (dict(), dict(probes=0.5), dict(silent=0.25), dict(silent=0.5), dict(silent=1.0), dict(hide=0.5),
              dict(bluff=0.2), dict(bluff=0.2, silent=0.5))
DEFENCE_H2 = dict(probes=0.5, bluff=0.2)
# docs/PREREG_LEAKS.md, part 2: private path choice; silent 1 is the limit eps = 0
DEFENCES_K = (dict(bluff=0.2, silent=1.0), *(dict(bluff=0.2, private=e) for e in (0.5, 1.0, 2.0)))
COMMON_H = dict(mal_placement="top", receipt_frac=0.05, receipt_placement="top", blame_silent=True, probe_judge=True,
                convict_tau=0.2, watch=10)
# docs/PREREG_REALISM.md: common base, the systems compared, and the defences that attackers are trained on (also used by train_attacker.py)
COMMON_R = dict(COMMON_H, mal_placement="weighted", natural=0.2, react=0.2, dests=10, flows_per_epoch=900, withhold=True)
SYSTEMS = {
    "none": dict(adopt_frac=0.0, convict_tau=0.0),
    "switching": dict(chooser="path", retries=3, convict_tau=0.0, receipt_frac=0.0),
    "stealth probing": dict(evidence="tunnel", chooser="shortest", receipt_frac=0.0),
    "requested 5 %": dict(receipt_mode="request"),
    "requested 100 %": dict(receipt_mode="request", receipt_frac=1.0),
    "transit": dict(evidence="transit", adopt_frac=0.0),
    "silent": dict(silent=0.5),
    "probes": dict(probes=0.5),
    "silent + transit": dict(silent=0.5, evidence="both"),
}
INFER3 = dict(attacker="infer", theta=0.3)
ATTACKS = {"always": dict(attacker="always"), "infer 0": dict(attacker="infer"), "infer 0.3": INFER3,
           "always, coward": dict(attacker="always", coward=True), "infer 0, coward": dict(attacker="infer", coward=True)}
RECEIPTS = {"free": {}, "sample 0.5": dict(receipt_mode="sample", receipt_share=0.5), "sample 0.1": dict(receipt_mode="sample", receipt_share=0.1),
            "request": dict(receipt_mode="request"), "none": dict(receipt_frac=0.0)}
CHANGES = {"natural 0": dict(natural=0.0, react=0.0), "natural 0.5": dict(natural=0.5), "congestion": dict(congest=0.05),
           "links down": dict(link_down=0.02), "term 5": dict(convict_term=5), "enforce 0.5": dict(enforce=0.5),
           "exposed 0.25": dict(exposed=0.25), "exposed 0.5": dict(exposed=0.5), "top placement": dict(mal_placement="top")}
# docs/PREREG_ADAPTIVE.md: the slow rule, chosen in a pilot on seeds 1-5; "off" = silent adopters whose evidence is not used
SLOW = dict(persist=6, tau_slow=0.08, explain=True)
RULES_P = {"none": SYSTEMS["none"], "now": SYSTEMS["silent"], "slow": dict(SYSTEMS["silent"], **SLOW)}
OFF = dict(SYSTEMS["silent"], convict_tau=0.0)
DEFENCES_M = {"none": {}, "probes": dict(probes=0.5), "silent": dict(silent=0.5)}


def grid(name, seeds):
    for s in seeds:
        if name == "T1":
            for f in (0.0, 0.05, 0.1, 0.25, 0.5, 0.75, 1.0):
                for policy in ("local", "shared", "agreement"):
                    for place in ("random", "top"):
                        for m in (0.02, 0.05, 0.1):
                            yield ASConfig(seed=s, adopt_frac=f, policy=policy, mal_placement=place, mal_frac=m)
        elif name == "T2":
            for f in (0.1, 0.25, 0.5, 0.75):
                for att in ("always", "on_off", "adopter_aware", "conflicting"):
                    for policy in ("local", "shared", "agreement"):
                        yield ASConfig(seed=s, adopt_frac=f, attacker=att, policy=policy, mal_placement="top")
        elif name == "T3":
            # H-T3 as pre-registered (g x placement, f = 1). attacker/drop beyond "always, 0.8" added after T1/T2
            # showed e2e localisation already saturates there (AUC >= 0.99), which would make H-T3 trivially true.
            # Placebo (drop=0) and random attacker placement added after the AUC control grid showed that, with
            # attackers on the top-degree ASes, localisation AUC is shifted by position alone (both scores).
            for g in (0.0, 0.01, 0.05, 0.1, 0.25, 1.0):
                for rp in ("top", "random"):
                    for att in ("always", "on_off", "conflicting"):
                        for drop in (0.8, 0.2):
                            yield ASConfig(seed=s, adopt_frac=1.0, attacker=att, drop=drop, mal_placement="top",
                                           receipt_frac=g, receipt_placement=rp)
                        yield ASConfig(seed=s, adopt_frac=1.0, attacker=att, drop=0.2, mal_placement="random",
                                       receipt_frac=g, receipt_placement=rp)
                    for place in ("top", "random"):
                        yield ASConfig(seed=s, adopt_frac=1.0, attacker="always", drop=0.0, mal_placement=place,
                                       receipt_frac=g, receipt_placement=rp)
        elif name == "AUC":
            # control for the adopter_aware AUC < 0.5 in T2: same placement with attackers that never drop (drop=0)
            for att, drop, place in (("adopter_aware", 0.8, "top"), ("adopter_aware", 0.0, "top"), ("always", 0.0, "top"),
                                     ("adopter_aware", 0.8, "random"), ("always", 0.0, "random")):
                for f in (0.25, 0.5):
                    yield ASConfig(seed=s, adopt_frac=f, attacker=att, drop=drop, mal_placement=place)
        elif name == "FULL":
            # Headline cells of T1-T3 on the whole CAIDA graph (no subsample; COMPLETION_PLAN 3.3). Agreement runs
            # are ~20x slower, so only the H-T4 cell (conflicting attackers) uses that policy.
            full = dict(seed=s, n_transit=10**6, n_stubs=10**6, mal_placement="top")
            for f in (0.1, 0.5, 1.0):
                for policy in ("local", "shared"):
                    yield ASConfig(**full, adopt_frac=f, policy=policy)
            for att in ("adopter_aware", "conflicting"):
                for policy in ("local", "shared") + (("agreement",) if att == "conflicting" else ()):
                    yield ASConfig(**full, adopt_frac=0.5, attacker=att, policy=policy)
            for g in (0.0, 0.05, 0.25):
                yield ASConfig(**full, adopt_frac=1.0, receipt_frac=g, receipt_placement="top")
                yield ASConfig(**{**full, "mal_placement": "random"}, adopt_frac=1.0, drop=0.2, receipt_frac=g,
                               receipt_placement="top")
        elif name == "B":
            # Baselines (COMPLETION_PLAN phase 4): learned trust vs oracle (upper bound) vs random K-path choice
            # (lower bound), full adoption, local policy, both placements and three attacker fractions.
            for chooser in ("trust", "oracle", "random"):
                for place in ("random", "top"):
                    for m in (0.02, 0.05, 0.1):
                        yield ASConfig(seed=s, adopt_frac=1.0, chooser=chooser, mal_placement=place, mal_frac=m)
        elif name == "G":
            # On-off attackers vs forgetting at AS level (COMPLETION_PLAN 1.1/1.2, H-T5-AS pre-registered there).
            # "always" is the control: there forgetting can only cost.
            for att, period in (("always", 4), ("on_off", 4), ("on_off", 8), ("on_off", 16)):
                for pos, neg in ((1.0, 1.0), (0.9, 0.9), (0.7, 0.7), (0.7, 1.0), (0.8, 0.95)):
                    for policy in ("local", "shared"):
                        yield ASConfig(seed=s, adopt_frac=1.0, attacker=att, period=period, mal_placement="top",
                                       policy=policy, decay_pos=pos, decay_neg=neg)
        elif name == "S":
            # Sensitivity (COMPLETION_PLAN phase 6): trust penalty x number of candidate paths, both placements,
            # full and half adoption, local policy, 5 % attackers. Default cell: penalty 5, K = 8.
            for pen in (2.0, 5.0, 10.0):
                for k in (4, 8, 16):
                    for place in ("random", "top"):
                        for f in (0.5, 1.0):
                            yield ASConfig(seed=s, penalty=pen, k_paths=k, mal_placement=place, adopt_frac=f)
        elif name == "FULL2":
            # Whole CAIDA graph with the subsample's absolute attacker count (14 = 5 % of its 300 transit ASes):
            # FULL's mal_frac = 0.05 gives 645 top attackers there, which no candidate path avoids. Oracle and random
            # choosers at both definitions show the ceiling and the floor.
            full = dict(seed=s, n_transit=10**6, n_stubs=10**6, mal_placement="top")
            for f in (0.1, 0.5, 1.0):
                for policy in ("local", "shared"):
                    yield ASConfig(**full, mal_count=14, adopt_frac=f, policy=policy)
            for att in ("adopter_aware", "conflicting"):
                for policy in ("local", "shared"):
                    yield ASConfig(**full, mal_count=14, adopt_frac=0.5, attacker=att, policy=policy)
            for count in (14, 0):  # 0 = mal_frac 0.05 as in FULL
                for chooser in ("oracle", "random"):
                    yield ASConfig(**full, mal_count=count, adopt_frac=1.0, chooser=chooser)
            yield ASConfig(**{**full, "mal_placement": "random"}, mal_count=14, adopt_frac=1.0)
        elif name == "A":
            # When every candidate is bad: H-A1..H-A5 exactly as pre-registered in docs/PREREG_ALLBAD.md.
            for m in (0.05, 0.1):
                base = dict(seed=s, mal_placement="top", mal_frac=m)
                for k in (8, 16, 32):  # H-A1
                    for chooser in ("trust", "oracle"):
                        yield ASConfig(**base, adopt_frac=1.0, k_paths=k, chooser=chooser)
                for n, need in ((1, 1), (2, 1), (3, 1), (4, 2), (6, 3)):  # H-A2
                    yield ASConfig(**base, adopt_frac=1.0, shards=n, shards_needed=need)
                for r in (1, 2, 4):  # H-A3
                    for f in (0.5, 1.0):
                        yield ASConfig(**base, adopt_frac=f, replicas=r)
                    yield ASConfig(**base, adopt_frac=1.0, replicas=r, chooser="oracle")
                for g in (0.05, 0.25):  # H-A4
                    for tau in (0.0, 0.5):
                        for att in ("always", "adopter_aware"):
                            yield ASConfig(**base, adopt_frac=0.5, attacker=att, receipt_frac=g,
                                           receipt_placement="top", convict_tau=tau)
                for att in ("budget", "always"):  # H-A5
                    for d in (0, 1, 3):
                        yield ASConfig(**base, adopt_frac=1.0, attacker=att, decoys=d)
        elif name == "A0":
            # EXPLORATORY (not pre-registered, added after grid A; see docs/PREREG_ALLBAD.md, deviations): does
            # conviction need receipts? Same H-A4 cells with g = 0 (end-to-end evidence only).
            for m in (0.05, 0.1):
                for tau in (0.0, 0.5):
                    for att in ("always", "adopter_aware"):
                        yield ASConfig(seed=s, mal_placement="top", mal_frac=m, adopt_frac=0.5, attacker=att,
                                       receipt_frac=0.0, convict_tau=tau)
        elif name == "N":
            # H-B1..H-B3 exactly as pre-registered in docs/PREREG_NOVEL.md, plus the exploratory arm B3x declared there.
            for m in (0.05, 0.1):
                base = dict(seed=s, mal_placement="top", mal_frac=m)
                for p in (0.0, 0.1, 0.5):  # H-B1
                    yield ASConfig(**base, adopt_frac=0.5, attacker="adopter_aware", receipt_frac=0.05,
                                   receipt_placement="top", convict_tau=0.5, probes=p)
                for liars in (0.0, 0.1, 0.3):  # H-B2
                    for g in (0.0, 0.05, 0.25):
                        yield ASConfig(**base, adopt_frac=0.5, convict_tau=0.5, liar_frac=liars, receipt_frac=g,
                                       receipt_placement="top")
                for policy in ("local", "shared"):  # H-B3 (local) and exploratory B3x (shared)
                    yield ASConfig(**base, adopt_frac=1.0, policy=policy)
                    yield ASConfig(**base, adopt_frac=1.0, policy=policy, copy_on_demand=True)
                    yield ASConfig(**base, adopt_frac=1.0, policy=policy, shards=2)
        elif name == "N1":
            # EXPLORATORY (declared in docs/PREREG_NOVEL.md before running): H-B1 cells with probes judged apart.
            for m in (0.05, 0.1):
                for p in (0.1, 0.5):
                    yield ASConfig(seed=s, mal_placement="top", mal_frac=m, adopt_frac=0.5, attacker="adopter_aware",
                                   receipt_frac=0.05, receipt_placement="top", convict_tau=0.5, probes=p,
                                   probe_judge=True)
        elif name == "C":
            # H-C1 confirmation (docs/PREREG_CONFIRM.md): N1's cells plus the p = 0 baseline on NEW seeds 31-60.
            for m in (0.05, 0.1):
                for p in (0.0, 0.1, 0.5):
                    yield ASConfig(seed=s + 30, mal_placement="top", mal_frac=m, adopt_frac=0.5, attacker="adopter_aware",
                                   receipt_frac=0.05, receipt_placement="top", convict_tau=0.5, probes=p,
                                   probe_judge=True)
        elif name == "D":
            # H-D1..H-D4 exactly as pre-registered in docs/PREREG_SWITCH.md.
            for place, m in (("top", 0.05), ("top", 0.1), ("random", 0.05)):
                for d in (0, 10, 3):
                    for r in (1, 3):
                        base = dict(seed=s, adopt_frac=1.0, mal_placement=place, mal_frac=m, dests=d, retries=r)
                        for chooser in ("shortest", "sticky", "path", "trust", "oracle"):
                            yield ASConfig(**base, chooser=chooser)
                        yield ASConfig(**base, policy="shared")
        elif name[0] == "E" and name[1:] in tuple("13456789"):
            # H-E1..H-E9 exactly as pre-registered in docs/PREREG_IDEAS.md, on new seeds 61-90.
            for m in (0.05, 0.1):
                base = dict(seed=s + 60, mal_placement="top", mal_frac=m)
                full = dict(receipt_frac=1.0, receipt_placement="top")
                if name == "E1":
                    for b in (0.0, 0.2):
                        for theta in (0.0, 0.15, 0.3, 0.5):
                            yield ASConfig(**base, watch=10, attacker="infer", theta=theta, bluff=b)
                        yield ASConfig(**base, watch=10, bluff=b)
                    yield ASConfig(**base, watch=10, attacker="adopter_aware")
                    yield ASConfig(**base, watch=10, drop=0.0)
                elif name == "E3":
                    for tau, d, ps in ((0.5, 0.8, (0.5, 1.0, 2.5, 4.0)), (0.2, 0.8, (0.1, 0.25, 0.5, 1.0)), (0.5, 0.4, (1.0, 4.0))):
                        for p in ps:
                            yield ASConfig(**base, **full, attacker="adopter_aware", drop=d, convict_tau=tau, probes=p)
                elif name == "E4":
                    for tau, ds in ((0.2, (0.0, 0.1, 0.16, 0.25, 0.32)), (0.5, (0.0, 0.25, 0.4, 0.625, 0.8))):
                        for d in ds:
                            yield ASConfig(**base, **full, drop=d, convict_tau=tau)
                elif name == "E5":
                    for g in (0.05, 0.25, 1.0):
                        for hide in (False, True):
                            for fix in (False, True):
                                yield ASConfig(**base, receipt_frac=g, receipt_placement="top", convict_tau=0.5,
                                               withhold=hide, blame_silent=fix)
                elif name in ("E6", "E7") and m == 0.05:
                    for place in ("top", "random"):
                        cell = dict(base, mal_placement=place, adopt_frac=1.0, drop=0.2)
                        for rp in ("top", "greedy") if name == "E6" else ("rov", "rov_top", "rov_random"):
                            for g in (0.01, 0.02, 0.05) if name == "E6" else (0.0,):
                                yield ASConfig(**cell, receipt_frac=g, receipt_placement=rp)
                elif name == "E8":
                    for f in (0.1, 0.25, 0.5, 0.75):
                        for att, d in (("always", 0.8), ("adopter_aware", 0.8), ("always", 0.0)):
                            yield ASConfig(**base, adopt_frac=f, attacker=att, drop=d)
                elif name == "E9":
                    for onset in (0, 20):
                        for g in (1.0, 0.9, 0.7):
                            for policy in ("local", "shared"):
                                yield ASConfig(**base, adopt_frac=1.0, epochs=40, warmup=20, watch=onset, policy=policy,
                                               decay_pos=g, decay_neg=g)
        elif name == "F":
            # H-F1..H-F5 exactly as pre-registered in docs/PREREG_COMBINED.md, on new seeds 91-120.
            for m in (0.05, 0.1):
                base = dict(seed=s + 90, mal_placement="top", mal_frac=m, watch=10)
                yield ASConfig(**base)
                yield ASConfig(**base, attacker="infer")
                for tau in (0.5, 0.2):
                    for b in (0.0, 0.2):
                        d = dict(base, receipt_frac=0.05, receipt_placement="top", blame_silent=True, probes=0.5,
                                 probe_judge=True, convict_tau=tau, bluff=b)
                        yield ASConfig(**d)
                        yield ASConfig(**d, drop=0.0)
                        for theta in (0.0, 0.3):
                            for hide in (False, True):
                                for rate in (0.4, 0.6, 0.8):
                                    yield ASConfig(**d, attacker="infer", theta=theta, withhold=hide, drop=rate)
        elif name == "F2":
            # H-G1..H-G3 exactly as pre-registered in docs/PREREG_COMBINED.md (follow-up), on new seeds 121-150.
            for m in (0.05, 0.1):
                d = dict(seed=s + 120, mal_placement="top", mal_frac=m, receipt_frac=0.05, receipt_placement="top",
                         blame_silent=True, probes=0.5, probe_judge=True, convict_tau=0.5)
                yield ASConfig(**d)
                for g in (1.0, 0.9, 0.8):
                    q = dict(d, watch=10, probe_decay=g)
                    yield ASConfig(**q)
                    yield ASConfig(**q, drop=0.0)
                    yield ASConfig(**q, attacker="infer", withhold=True)
                    yield ASConfig(**q, attacker="infer", withhold=True, drop=0.6)
        elif name == "F3":
            # H-I1..H-I6 exactly as pre-registered in docs/PREREG_COMBINED.md (second follow-up), on new seeds 151-180.
            for m in (0.05, 0.1):
                d = dict(seed=s + 150, mal_placement="top", mal_frac=m, receipt_frac=0.05, receipt_placement="top",
                         blame_silent=True, probes=0.5, probe_judge=True)
                for det in (dict(convict_tau=0.5), dict(convict_tau=0.2), dict(convict_tau=0.5, probe_decay=0.9),
                            dict(convict_tau=0.5, cusum_h=5.0), dict(convict_tau=0.2, cusum_h=8.0)):
                    q = dict(d, watch=10, **det)
                    yield ASConfig(**q)
                    yield ASConfig(**q, drop=0.0)
                    yield ASConfig(**q, attacker="on_off")
                    for rate in (0.8, 0.6, 0.4):
                        yield ASConfig(**q, attacker="infer", withhold=True, drop=rate)
                for h in (0.0, 5.0):
                    yield ASConfig(**d, convict_tau=0.5, cusum_h=h)
                    yield ASConfig(**d, convict_tau=0.5, cusum_h=h, attacker="infer", withhold=True)
        elif name == "H":
            # H-J1..H-J7 exactly as pre-registered in docs/PREREG_HIDDEN.md, on new seeds 181-210.
            for m in (0.05, 0.1):
                for defence in DEFENCES_H:
                    q = dict(COMMON_H, seed=s + 180, mal_frac=m, **defence)
                    for rate in (0.1, 0.2, 0.4, 0.6, 0.8):
                        yield ASConfig(**q, attacker="infer", withhold=True, drop=rate)
                    for rate in (0.4, 0.8):
                        yield ASConfig(**q, attacker="learned", theta=0.5, withhold=True, drop=rate)
                    yield ASConfig(**q, drop=0.8)
                    yield ASConfig(**q, drop=0.0)
        elif name == "H2":
            # Exploratory follow-up of grid H (docs/PREREG_HIDDEN.md): conviction off; probes and bluffing together.
            for m in (0.05, 0.1):
                q = dict(COMMON_H, seed=s + 180, mal_frac=m, withhold=True)
                off = dict(q, convict_tau=0.0, silent=0.5)
                yield ASConfig(**off, attacker="infer")
                yield ASConfig(**off, attacker="learned", theta=0.5)
                yield ASConfig(**off, bluff=0.2, attacker="learned", theta=0.5)
                yield ASConfig(**q, **DEFENCE_H2, attacker="infer")
                for rate in (0.4, 0.8):
                    yield ASConfig(**q, **DEFENCE_H2, attacker="learned", theta=0.5, drop=rate)
        elif name == "K":
            # H-K1..H-K8 exactly as pre-registered in docs/PREREG_LEAKS.md, on new seeds 211-240.
            policies = (dict(), dict(convict_batch=5), dict(convict_delay=5), dict(convict_batch=10), dict(quorum=5))
            for m in (0.05, 0.1):
                q = dict(COMMON_H, seed=s + 210, mal_frac=m, drop=0.8, withhold=True)
                for silent, pols in ((0.5, policies), (0.25, policies[:2])):
                    for pol in pols:
                        for att in (dict(attacker="infer"), dict(attacker="sleuth"), dict(attacker="sleuth", test_share=0.5)):
                            yield ASConfig(**q, silent=silent, **pol, **att)
                for defence in DEFENCES_K:
                    yield ASConfig(**q, **defence, attacker="infer")
                    yield ASConfig(**q, **defence, attacker="learned", theta=0.5)
        elif name in ("V", "CW", "CT", "R", "AL", "M", "FULL3") or name.startswith("RS-"):
            # exactly as pre-registered in docs/PREREG_REALISM.md, on new seeds 241-270
            q = dict(COMMON_R, seed=s + 240, mal_frac=0.05)
            if name == "V":
                for m in (0.05, 0.1):
                    for d in ("silent", "probes"):
                        for receipts in RECEIPTS.values():
                            for att in ("always", "infer 0", "infer 0.3"):
                                yield ASConfig(**{**q, "mal_frac": m, **SYSTEMS[d], **receipts, **ATTACKS[att]})
            elif name in ("CW", "CT"):
                q["mal_placement"] = "top" if name == "CT" else "weighted"
                for m in (0.05, 0.1):
                    for system in SYSTEMS.values():
                        for att in ATTACKS.values():
                            yield ASConfig(**{**q, "mal_frac": m, **system, **att})
            elif name == "R":
                for change, c in CHANGES.items():
                    for d in ("none", "silent", "probes", "silent + transit"):
                        if "exposed" in change and "silent" not in d:
                            continue
                        for att in ("infer 0", "infer 0.3"):
                            yield ASConfig(**{**q, **SYSTEMS[d], **ATTACKS[att], **c})
            elif name.startswith("RS-"):
                for d in ("none", "silent", "probes", "silent + transit"):
                    yield ASConfig(**{**q, **SYSTEMS[d], **INFER3, "snapshot": name[3:]})
            elif name == "AL":
                big = dict(q, n_sources=600, flows_per_epoch=3600, **INFER3)
                yield ASConfig(**{**big, **SYSTEMS["none"]})
                for f in (0.01, 0.05, 0.1, 0.25):
                    yield ASConfig(**big, adopt_frac=f, silent=1.0)
                    yield ASConfig(**big, adopt_frac=f, probes=0.5)
            elif name == "M":
                for m in (0.05, 0.1):
                    for d in DEFENCES_M.values():
                        for att in ("learned", "mlp", "mlp_mix"):
                            yield ASConfig(**{**q, "mal_frac": m, **d}, attacker=att, theta=0.5)
            else:
                for d in ("none", "requested 5 %", "silent", "probes", "silent + transit"):
                    yield ASConfig(**{**q, **SYSTEMS[d], **INFER3, "n_transit": 10**6, "n_stubs": 10**6, "mal_count": 14})
        elif name == "L":
            # exactly as pre-registered in docs/PREREG_INFILTRATORS.md, on new seeds 271-300
            for m in (0.05, 0.1):
                for liars in (0.0, 0.1, 0.3):
                    for median in (False, True):
                        for receipts in ("free", "none"):
                            yield ASConfig(**{**COMMON_R, **SYSTEMS["silent"], **INFER3, **RECEIPTS[receipts]}, seed=s + 270, mal_frac=m,
                                           liar_frac=liars, median=median)
        elif name in ("Y", "Z", "L2", "L2N"):
            # exactly as pre-registered in docs/PREREG_REMAINING.md, on new seeds 301-330
            q = dict(COMMON_R, seed=s + 300, mal_frac=0.05, **INFER3)
            if name == "Y":
                for m in (0.05, 0.1):
                    for d in ("none", "requested 5 %", "silent", "probes"):
                        for held in (2.0, 5.0, 10.0):
                            yield ASConfig(**{**q, **SYSTEMS[d], "mal_frac": m, "delay": held})
            elif name == "Z":
                for more in ({}, dict(n_sources=600, flows_per_epoch=3600), dict(epochs=120)):
                    for d in ("none", "silent"):
                        yield ASConfig(**{**q, **SYSTEMS[d], "n_transit": 10**6, "n_stubs": 10**6, "mal_count": 14, **more})
            elif name == "L2N":  # added after the results: no defence, for comparison with L2
                for m in (0.05, 0.1):
                    yield ASConfig(**{**q, **SYSTEMS["none"], "mal_frac": m})
            else:
                for m in (0.05, 0.1):
                    for liars in (0.0, 0.1, 0.3):
                        for rule in ({}, dict(trim=0.3), dict(confirm=True)):
                            for receipts in ("free", "none"):
                                yield ASConfig(**{**q, **SYSTEMS["silent"], **RECEIPTS[receipts], "mal_frac": m, "liar_frac": liars, **rule})
        elif name == "W":
            # exactly as pre-registered in docs/PREREG_CERTIFY.md, on new seeds 421-450
            cert, lies = dict(SYSTEMS["silent"], certify=0.05), dict(liar_frac=0.3)
            for m in (0.05, 0.1):
                q = dict(COMMON_R, seed=s + 420, mal_frac=m, **INFER3)
                rules = (SYSTEMS["silent"], RULES_P["slow"], cert)
                for c in ({}, dict(drop=0.2), dict(drop=0.3), dict(victims=15), dict(victim_dests=0.25), dict(congest=0.05), dict(drop=0.0, congest=0.05), dict(receipt_frac=0.0),
                          *(dict(lies, vouched=v) for v in (0.0, 0.5, 0.9, 1.0))):
                    for rule in rules:
                        yield ASConfig(**{**q, **rule, **c})
                for c in ({}, dict(drop=0.3)):
                    yield ASConfig(**{**q, **SYSTEMS["none"], **c})
                for c in (dict(receipt_frac=0.0, vouched=1.0), dict(receipt_frac=0.25), dict(receipt_frac=1.0)):
                    yield ASConfig(**{**q, **SYSTEMS["silent"], **lies, **c})
                for n in (1, 3, 8):
                    yield ASConfig(**{**q, **cert, "certify_liars": n})
                for n in (1, 3, 8, 22):  # a bound that is never reached: evidence only
                    yield ASConfig(**{**q, **cert, "certify": 1e-300, "certify_liars": n})
                for n in (3, 8):
                    yield ASConfig(**{**q, **cert, "certify": 1e-300, "certify_liars": n, "n_sources": 600, "flows_per_epoch": 3600})
        elif name == "X":
            # exactly as pre-registered in docs/PREREG_AIM.md, on new seeds 451-480
            cert, lies, roam = dict(SYSTEMS["silent"], certify=0.05), dict(liar_frac=0.3), dict(roam=0.3)
            named = {n: dict(aim=n, aim_at="suspects") for n in (1, 3)}
            for m in (0.05, 0.1):
                q = dict(COMMON_R, seed=s + 450, mal_frac=m, **INFER3)
                for rule in (SYSTEMS["silent"], cert):
                    for aim in ({}, dict(aim=3, aim_at="anywhere"), dict(aim=3), *named.values()):
                        yield ASConfig(**{**q, **rule, **aim})
                    for c in (*(dict(drop=d) for d in (0.1, 0.2, 0.3, 0.5)), dict(victims=15), dict(victim_dests=0.25)):
                        for aim in ({}, named[3]):
                            yield ASConfig(**{**q, **rule, **c, **aim})
                    for c in (lies, dict(lies, vouched=1.0)):
                        yield ASConfig(**{**q, **rule, **c, **named[3]})
                for d in (0.1, 0.2, 0.3, 0.5, 0.8):
                    yield ASConfig(**{**q, **SYSTEMS["none"], "drop": d})
                for aim in ({}, *named.values()):
                    for e in (0, 10, 20, 30):
                        yield ASConfig(**{**q, **cert, **roam, **aim, "eyes": e})
                for aim in ({}, named[3]):
                    yield ASConfig(**{**q, **cert, **aim, "eyes": 10})
                    yield ASConfig(**{**q, **cert, **aim, "receipt_frac": 0.0})
                    for n in (3, 8):
                        yield ASConfig(**{**q, **cert, **aim, "certify_liars": n})
                few = dict(named[3], liar_frac=0.04)  # 3 of the 75 members
                yield ASConfig(**{**q, **SYSTEMS["silent"], **few})
                yield ASConfig(**{**q, **cert, **few, "certify_liars": 3})
        elif name == "J":
            # exactly as pre-registered in docs/PREREG_COVER.md, on new seeds 481-510 (and 511-600 for the bound)
            cert, named, none = dict(SYSTEMS["silent"], certify=0.05), dict(aim=3, aim_at="suspects"), dict(receipt_frac=0.0)
            for m in (0.05, 0.1):
                q = dict(COMMON_R, seed=s + 480, mal_frac=m, **INFER3)
                yield ASConfig(**{**q, **SYSTEMS["none"]})
                for c in ({}, none):
                    for aim in ({}, named):
                        for j in (1, 2, 3, 99):
                            yield ASConfig(**{**q, **cert, **c, **aim, "certify_cover": j})
                for j in (1, 2):
                    yield ASConfig(**{**q, **cert, **named, "receipt_frac": 1.0, "certify_cover": j})
                yield ASConfig(**{**q, **cert, **named, "certify_liars": 3, "certify_cover": 2})
            for extra in (30, 60, 90):
                q = dict(COMMON_R, seed=s + 480 + extra, mal_frac=0.1, **INFER3)
                for j in (1, 2):
                    yield ASConfig(**{**q, **cert, **none, **named, "certify_cover": j})
        elif name == "ZD":
            # exactly as pre-registered in docs/PREREG_DEST.md, on new seeds 601-630
            cert, named = dict(SYSTEMS["silent"], certify=0.05), dict(aim=3, aim_at="suspects")
            dest = dict(cert, certify_by_dest=True)
            for m in (0.05, 0.1):
                q = dict(COMMON_R, seed=s + 600, mal_frac=m, **INFER3)
                for f in (0.1, 0.25, 0.0):
                    for rule in (SYSTEMS["none"], RULES_P["slow"], cert, dest, dict(cert, **named), dict(dest, **named)):
                        yield ASConfig(**{**q, **rule, "victim_dests": f})
                for rule in (cert, dest):
                    for c in (dict(receipt_frac=0.0), dict(certify_liars=3)):
                        yield ASConfig(**{**q, **rule, **c, "victim_dests": 0.1})
        elif name in ("P1", "P2", "P3", "P4", "P5"):
            # exactly as pre-registered in docs/PREREG_ADAPTIVE.md, on new seeds 331-360
            for m in (0.05, 0.1):
                q = dict(COMMON_R, seed=s + 330, mal_frac=m, **INFER3)
                fair = dict(SYSTEMS["silent"], explain=True)
                if name == "P1":
                    for g in (0.0, 0.05):
                        for d in (0.2, 0.3, 0.5, 0.8):
                            for rule in RULES_P.values():
                                yield ASConfig(**{**q, **rule, "drop": d, "congest": g})
                        yield ASConfig(**{**q, **fair, "congest": g})
                        for rule in ("now", "slow") if m == 0.05 else ():
                            yield ASConfig(**{**q, **RULES_P[rule], "drop": 0.0, "congest": g})
                    for rule in RULES_P.values():
                        yield ASConfig(**{**q, **rule, "pulse": 4})
                    for rule in ("now", "slow"):
                        yield ASConfig(**{**q, **RULES_P[rule], "liar_frac": 0.3})
                        yield ASConfig(**{**q, **RULES_P[rule], "receipt_frac": 0.0})
                elif name == "P2":
                    for receipts in ("free", "none"):
                        for rule in RULES_P.values():
                            yield ASConfig(**{**q, **rule, **RECEIPTS[receipts], "scapegoats": 5})
                elif name == "P3":
                    for v in (3, 15, 45):
                        for rule in (OFF, SYSTEMS["silent"], dict(SYSTEMS["silent"], solo=0.3)):
                            yield ASConfig(**{**q, **rule, "victims": v})
                    for liars in (0.0, 0.3):
                        yield ASConfig(**{**q, **SYSTEMS["silent"], "solo": 0.3, "liar_frac": liars})
                elif name == "P4":
                    for who in ("", "cone", "irregular"):
                        for rule in (OFF, SYSTEMS["silent"]):
                            yield ASConfig(**{**q, **rule, "volunteer": who})
                else:
                    for way in ("one-way", "two-way"):
                        for rule in RULES_P.values():
                            yield ASConfig(**{**q, **rule, "replies": way})
        elif name == "Q":
            # exactly as pre-registered in docs/PREREG_GAPS.md, on new seeds 361-390
            for m in (0.05, 0.1):
                q = dict(COMMON_R, seed=s + 360, mal_frac=m, **INFER3)
                yield ASConfig(**{**q, **RULES_P["none"]})
                for rule in ("now", "slow"):
                    for a in (0.0, 0.5, 1.0):
                        yield ASConfig(**{**q, **RULES_P[rule], "avoid": a})
                for rule in RULES_P.values():
                    for f in (0.1, 0.25, 0.5):
                        yield ASConfig(**{**q, **rule, "victim_dests": f})
                    yield ASConfig(**{**q, **rule, "skew": 1.0})
                for share in (0.1, 0.25, 0.75, 1.0):
                    yield ASConfig(**{**q, **RULES_P["now"], "silent": share})
        elif name == "U":
            # exactly as pre-registered in docs/PREREG_GAPS.md (follow-up), on new seeds 391-420
            for m in (0.05, 0.1):
                q = dict(COMMON_R, seed=s + 390, mal_frac=m)
                for att in (INFER3, dict(attacker="infer", theta=0.0), dict(attacker="mlp_mix", theta=0.5)):
                    yield ASConfig(**{**q, **att, **RULES_P["none"]})
                    for share in (0.0, 0.5, 1.0):
                        yield ASConfig(**{**q, **att, "silent": share})
                for angry in (True, False):
                    yield ASConfig(**{**q, **INFER3, **RULES_P["now"], "avoid": 1.0, "retaliate": angry})
                for rule, a in (("none", 0.0), ("now", 0.0), ("now", 1.0)):
                    yield ASConfig(**{**q, **RULES_P[rule], "attacker": "always", "avoid": a})
        elif name == "smoke":
            yield ASConfig(seed=s, adopt_frac=0.5, epochs=6, warmup=2, flows_per_epoch=100)
        else:
            raise SystemExit(f"unknown grid {name}")


def main():
    name = sys.argv[1] if len(sys.argv) > 1 else "smoke"
    seeds = range(1, 1 + int(sys.argv[2] if len(sys.argv) > 2 else 30))
    if not DATA.exists():
        DATA.parent.mkdir(exist_ok=True)
        urllib.request.urlretrieve(URL, DATA)
    # Fixed directory per grid and seed count: rows are appended as runs finish, and a rerun after a crash
    # skips configurations already in raw.csv (resume).
    out = Path(sys.argv[3] if len(sys.argv) > 3 else "results") / f"as-{name}-{len(seeds)}seeds"
    out.mkdir(parents=True, exist_ok=True)
    raw = out / "raw.csv"
    fields = list(asdict(ASConfig()))
    done = set()
    if raw.exists():
        default = {k: str(v) for k, v in asdict(ASConfig()).items()}  # rows written before a field existed
        done = {tuple(r.get(k) or default[k] for k in fields) for r in csv.DictReader(open(raw, newline=""))}
    items = [c for c in grid(name, seeds) if tuple(str(v) for v in asdict(c).values()) not in done]
    # agreement runs are ~20x slower; start them first so the pool does not idle at the end
    items.sort(key=lambda c: c.policy != "agreement")
    print(f"{len(done)} runs already done, {len(items)} to go", flush=True)
    t0 = time.time()
    # each worker caches the full CAIDA graph (~250 MB); 6 workers keep WSL memory (and the host pagefile) small
    # the full graph (81k ASes, grid FULL) needs far more per worker, so fewer workers there
    with Pool(max(1, min((os.cpu_count() or 2) - 1, int(os.environ.get("WORKERS", 6)), 3 if name.startswith("FULL") else 6))) as pool, open(raw, "a", newline="") as fh:
        w = None
        for k, row in enumerate(pool.imap_unordered(run, items, chunksize=1), 1):
            if w is None:
                w = csv.DictWriter(fh, fieldnames=list(row))
                if not done:
                    w.writeheader()
            w.writerow(row)
            fh.flush()
            if k % 100 == 0:
                print(f"{k}/{len(items)} {time.time() - t0:.0f} s", flush=True)
    rows = list(csv.DictReader(open(raw, newline="")))
    git = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    import networkx
    import numpy

    (out / "environment.txt").write_text(
        f"date_utc: {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}\ngrid: {name}\n"
        f"runs: {len(rows)} ({len(seeds)} seeds), wall time of last session {time.time() - t0:.0f} s\ngit: {git}\n"
        f"topology: CAIDA AS relationships serial-2 {DATA.name}\n"
        f"python: {platform.python_version()} ({platform.platform()})\n"
        f"networkx: {networkx.__version__}, numpy: {numpy.__version__}\n"
        "all metrics are simulated\n"
    )
    subprocess.run([sys.executable, str(Path(__file__).parent / "analyze_as.py"), str(out / "raw.csv"), str(out)], check=False)
    print(f"results in {out}")


if __name__ == "__main__":
    main()
