import dataclasses
import itertools
import math
from pathlib import Path

import numpy as np
import pytest

from trustpath import astopo
from trustpath.assim import DATA, ASConfig, blame, blame_late, deadline, greedy_receipts, hitting_set, run, transit_split

TINY = Path(__file__).parent / "data" / "tiny.as-rel2.txt"
SMALL = dict(n_transit=3, n_stubs=6, n_sources=4, k_paths=4, epochs=6, warmup=2, flows_per_epoch=40)


def tiny():
    return astopo.subsample(astopo.load(TINY), 3, 6, seed=1)


def test_load_reads_clique_and_relationships():
    g = astopo.load(TINY)
    assert g.core == {1, 2}
    assert g.customers[12] == {100, 104, 105} and g.providers[11] == {1, 2} and 11 in g.peers[10]


def test_paths_are_valley_free_and_include_shortcut():
    g = tiny()
    pf = astopo.PathFinder(g, k=8)
    ps = pf.paths(100, 104)
    assert ps[0] == (100, 12, 104)  # shortcut at the shared provider 12
    assert (100, 10, 1, 2, 12, 104) in ps  # through the core
    for s in g.nodes:
        for d in g.nodes:
            if s != d:
                assert all(astopo.valley_free(g, p) and p[0] == s and p[-1] == d for p in pf.paths(s, d))


def test_peering_shortcut():
    pf = astopo.PathFinder(tiny(), k=8)
    assert (101, 10, 11, 102) in pf.paths(101, 102)


def test_valley_free_rejects_valley():
    g = tiny()
    assert not astopo.valley_free(g, (10, 100, 12))  # down to a customer, then up again


def test_blame_receipts():
    p = (0, 1, 2, 3, 4, 9)  # source 0, intermediates 1-4, destination 9; packet last received at index 3
    assert blame(p, 3, set()) == ([], [1, 2, 3, 4])  # no receipts: e2e, everyone is a suspect
    assert blame(p, 3, {1, 2, 3, 4}) == ([1, 2], [3])  # full receipts: exactly the dropper
    assert blame(p, 3, {2}) == ([1], [2, 3, 4])  # 2 received; the drop is at 2 or later
    assert blame(p, 3, {4}) == ([], [1, 2, 3])  # 4 did not receive; the drop is before 4


def test_run_deterministic_and_groups():
    cfg = ASConfig(seed=3, adopt_frac=0.5, mal_frac=0.34, **SMALL)
    a, b = run(cfg, TINY), run(cfg, TINY)
    assert a == b
    assert a["n_malicious"] == 1 and a["flows"] > 0
    assert 0.0 <= a["delivery_adopters"] <= 1.0 and 0.0 <= a["delivery_others"] <= 1.0


def test_adopter_aware_attacker_never_hits_adopters():
    r = run(ASConfig(seed=2, adopt_frac=1.0, mal_frac=0.34, drop=1.0, attacker="adopter_aware", **SMALL), TINY)
    # only link loss (<= 1% per link) remains for adopters
    assert r["delivery_adopters"] > 0.9


def test_agreement_rejects_receipts():
    with pytest.raises(ValueError):
        run(ASConfig(policy="agreement", receipt_frac=0.5, **SMALL), TINY)


@pytest.mark.parametrize("policy", ["local", "shared", "agreement"])
def test_policies_run(policy):
    r = run(ASConfig(seed=1, adopt_frac=0.5, mal_frac=0.34, policy=policy, **SMALL), TINY)
    assert r["flows"] > 0


def test_baseline_choosers_bound_trust():
    base = dict(seed=3, adopt_frac=1.0, mal_frac=0.34, drop=1.0, **SMALL)
    trust, oracle, rand = (run(ASConfig(**base, chooser=c), TINY) for c in ("trust", "oracle", "random"))
    # the oracle is exposed only when every candidate crosses an attacker, so never more than any other chooser
    assert oracle["exposure_adopters"] <= min(trust["exposure_adopters"], rand["exposure_adopters"])
    assert oracle["delivery_adopters"] >= trust["delivery_adopters"] - 0.02  # link loss draws differ per path
    assert repr(run(ASConfig(**base, chooser="random"), TINY)) == repr(rand)  # seeded (repr: nan != nan)
    with pytest.raises(ValueError):
        run(ASConfig(**base, chooser="x"), TINY)


def test_decay_options():
    base = dict(seed=3, adopt_frac=1.0, mal_frac=0.34, attacker="on_off", period=2, **SMALL)
    plain = run(ASConfig(**base), TINY)
    assert repr(run(ASConfig(**base, decay_pos=1.0, decay_neg=1.0), TINY)) == repr(plain)  # 1.0 = off
    assert run(ASConfig(**base, decay_pos=0.7, decay_neg=1.0), TINY)["flows"] == plain["flows"]
    for bad in (dict(policy="agreement", decay_pos=0.9), dict(decay_neg=0.0), dict(decay_pos=1.5)):
        with pytest.raises(ValueError):
            run(ASConfig(**{**base, **bad}), TINY)


def test_mal_count_overrides_fraction():
    r = run(ASConfig(seed=1, mal_count=1, mal_frac=0.9, **SMALL), TINY)
    assert r["n_malicious"] == 1


def test_penalty_zero_means_shortest_candidate():
    base = dict(seed=3, adopt_frac=1.0, mal_frac=0.34, drop=1.0, **SMALL)
    with pytest.raises(ValueError):
        run(ASConfig(**base, penalty=-1.0), TINY)
    r0 = run(ASConfig(**base, penalty=0.0), TINY)
    none = run(ASConfig(**{**base, "adopt_frac": 0.0}), TINY)  # nobody adopts: everyone takes the shortest candidate
    assert r0["delivery_adopters"] == none["delivery_others"]  # penalty 0: trust is ignored, same paths and packets


# --- When every candidate is bad (docs/PREREG_ALLBAD.md) -----------------------------------------------------------
ALLBAD = dict(seed=3, adopt_frac=1.0, mal_frac=0.34, drop=1.0, **SMALL)


def test_allbad_options_off_by_default():
    plain = run(ASConfig(**ALLBAD), TINY)
    off = run(ASConfig(**ALLBAD, shards=1, shards_needed=1, replicas=1, convict_tau=0.0, decoys=0), TINY)
    assert repr(off) == repr(plain)
    assert plain["convicted_true"] == plain["convicted_false"] == 0 and plain["first_conviction_epoch"] == -1
    assert plain["packets_per_flow"] == 1.0


def test_allbad_option_validation():
    for bad in (dict(shards=2, shards_needed=3), dict(shards_needed=0), dict(shards=2, multipath=True),
                dict(replicas=0), dict(decoys=-1), dict(budget=-1), dict(convict_tau=1.5),
                dict(policy="agreement", convict_tau=0.5)):
        with pytest.raises(ValueError):
            run(ASConfig(**{**ALLBAD, **bad}), TINY)


def test_shards_and_decoys_overhead():
    assert run(ASConfig(**ALLBAD, shards=3), TINY)["copies_per_flow"] == 3.0
    assert run(ASConfig(**ALLBAD, shards=4, shards_needed=2), TINY)["packets_per_flow"] == 4.0
    assert run(ASConfig(**ALLBAD, decoys=3), TINY)["packets_per_flow"] == 4.0


def test_budget_attacker_bounds():
    # The budget attacker draws the same random numbers as "always": a zero budget never drops (= drop 0) and an
    # unlimited budget is the "always" attacker.
    base = {**ALLBAD, "drop": 0.8}
    zero = run(ASConfig(**{**base, "attacker": "budget", "budget": 0}), TINY)
    never = run(ASConfig(**{**base, "drop": 0.0}), TINY)
    unlimited = run(ASConfig(**{**base, "attacker": "budget", "budget": 10**9}), TINY)
    always = run(ASConfig(**base), TINY)
    for key in ("delivery_adopters", "exposure_adopters", "loc_auc"):
        assert repr(zero[key]) == repr(never[key])
        assert repr(unlimited[key]) == repr(always[key])


def test_replicas_never_increase_allbad_share():
    one = run(ASConfig(**ALLBAD), TINY)
    three = run(ASConfig(**ALLBAD, replicas=3), TINY)
    assert three["allbad_share_adopters"] <= one["allbad_share_adopters"]


def test_conviction():
    rec = dict(receipt_frac=1.0, convict_tau=0.5, convict_min_obs=5.0)
    r = run(ASConfig(**ALLBAD, **rec), TINY)
    assert r["convicted_true"] == 1 and r["first_conviction_epoch"] >= 0
    # adopters never see the adopter-aware attacker drop, so their evidence cannot convict it
    aa = run(ASConfig(**{**ALLBAD, "attacker": "adopter_aware"}, **rec), TINY)
    assert aa["convicted_true"] == 0


# --- Disguised probes, framing, copies on demand (docs/PREREG_NOVEL.md) --------------------------------------------
def test_novel_options_off_by_default():
    plain = run(ASConfig(**ALLBAD), TINY)
    off = run(ASConfig(**ALLBAD, probes=0.0, liar_frac=0.0, copy_on_demand=False), TINY)
    assert repr(off) == repr(plain)
    assert plain["lies_reported"] == plain["lies_exposed"] == plain["framed_convicted"] == 0
    for bad in (dict(probes=-0.1), dict(liar_frac=-0.1), dict(liar_targets=-1), dict(policy="agreement", liar_frac=0.5),
                dict(copy_on_demand=True, shards=2), dict(copy_on_demand=True, chooser="oracle")):
        with pytest.raises(ValueError):
            run(ASConfig(**{**ALLBAD, **bad}), TINY)


def test_disguised_probes_expose_adopter_aware_attacker():
    base = {**ALLBAD, "attacker": "adopter_aware", "receipt_frac": 1.0, "convict_tau": 0.5, "convict_min_obs": 5.0}
    assert run(ASConfig(**base), TINY)["convicted_true"] == 0  # adopters never see it drop
    r = run(ASConfig(**base, probes=1.0), TINY)
    assert r["convicted_true"] == 1 and 0.9 < r["probes_per_flow"] <= 1.0


def test_receipts_expose_framing():
    base = {**ALLBAD, "drop": 0.0, "liar_frac": 1.0}  # attackers never drop: every report against a framed AS is a lie
    blind = run(ASConfig(**base), TINY)
    assert blind["lies_reported"] > 0 and blind["lies_exposed"] == 0  # no receipts: nothing can be checked
    seen = run(ASConfig(**base, receipt_frac=1.0), TINY)
    assert seen["lies_exposed"] > 0


def test_copy_on_demand_without_disjoint_alternative_is_single_path():
    # The tiny graph has no node-disjoint second candidate, so a second copy is never possible: copies on demand must
    # then behave exactly like one copy. (On the CAIDA subsample it sends 1.01 copies per flow, seed 1.)
    r = run(ASConfig(**ALLBAD, copy_on_demand=True), TINY)
    single = run(ASConfig(**ALLBAD), TINY)
    for key in ("delivery_adopters", "copies_per_flow", "exposure_adopters", "loc_auc"):
        assert repr(r[key]) == repr(single[key])


def test_probe_judge_off_by_default_and_judges_probes_apart():
    base = {**ALLBAD, "attacker": "adopter_aware", "receipt_frac": 1.0, "convict_tau": 0.5, "convict_min_obs": 5.0,
            "probes": 0.5}
    plain = run(ASConfig(**base), TINY)
    assert repr(run(ASConfig(**base, probe_judge=False), TINY)) == repr(plain)
    judged = run(ASConfig(**base, probe_judge=True), TINY)
    assert judged["convicted_true"] == 1 and judged["convicted_false"] == 0


def test_path_switching_arms_retry_and_learn():
    # docs/PREREG_SWITCH.md: more attempts never lower delivery, attempts stay within the budget, r = 1 is one attempt
    base = dict(SMALL, adopt_frac=1.0, mal_count=1, mal_placement="top", drop=1.0, dests=2)
    for chooser in ("shortest", "sticky", "path", "trust", "oracle"):
        one = run(ASConfig(**base, chooser=chooser), TINY)
        three = run(ASConfig(**base, chooser=chooser, retries=3), TINY)
        assert one["attempts_adopters"] == 1.0 and one["first_try_adopters"] == one["delivery_adopters"]
        assert 1.0 <= three["attempts_adopters"] <= 3.0
        assert three["delivery_adopters"] >= one["delivery_adopters"]
        assert three["first_try_adopters"] <= three["delivery_adopters"]


def test_shortest_chooser_equals_non_adopters():
    a = run(ASConfig(**SMALL, adopt_frac=1.0, chooser="shortest"), TINY)
    b = run(ASConfig(**SMALL, adopt_frac=0.0), TINY)
    assert a["delivery_all"] == b["delivery_all"] and a["mean_hops"] == b["mean_hops"]


def test_retries_reject_incompatible_modes():
    with pytest.raises(ValueError):
        run(ASConfig(**SMALL, retries=2, shards=2), TINY)


# docs/PREREG_IDEAS.md
def test_blame_with_a_withheld_receipt():
    path = (0, 1, 2, 3, 4, 9)
    assert blame(path, 3, {1, 3}) == ([1, 2], [3, 4])  # honest receipt: the dropper is a suspect
    assert blame(path, 3, {1, 3}, withheld=True) == ([], [1, 2])  # withheld: it is cleared
    assert blame(path, 3, {1, 3}, withheld=True, blame_silent=True) == ([], [1, 2, 3])
    assert blame(path, 1, {1}, withheld=True) == ([], [])
    assert blame(path, 4, {1}, blame_silent=True) == ([], [1, 2, 3, 4])  # the destination is never a suspect


def test_greedy_receipts_split_paths_best():
    def suspects(paths, chosen):
        return sum(len(blame(p, i, set(chosen))[1]) for p in paths for i in range(1, len(p) - 1))

    paths = [(0, 1, 2, 3, 4, 9), (0, 5, 3, 6, 9), (0, 1, 7, 3, 9)]
    ases = {a for p in paths for a in p[1:-1]}
    assert greedy_receipts(paths, 0) == []
    for n in (1, 2, 3):
        got = greedy_receipts(paths, n)
        none, best = suspects(paths, ()), min(suspects(paths, c) for c in itertools.combinations(ases, n))
        assert len(got) == n and none - suspects(paths, got) >= (1 - 1 / math.e) * (none - best)
    assert suspects(paths, greedy_receipts(paths, 1)) == min(suspects(paths, (a,)) for a in ases)


def test_inferring_attacker_flags_and_bluffing_hides():
    base = dict(SMALL, mal_count=1, mal_placement="top", drop=1.0, watch=2)
    r = run(ASConfig(**base, attacker="infer"), TINY)
    assert r["flagged_others"] == 0.0  # without bluffing a non-adopter never leaves the shortest candidate
    assert run(ASConfig(**base, attacker="infer", bluff=1.0), TINY)["flagged_others"] > 0.0
    never = run(ASConfig(**{**base, "watch": SMALL["epochs"]}), TINY)
    assert never["dropped_malicious"] == 0 and never["crossing_malicious"] > 0


def test_more_than_one_probe_per_flow():
    r = run(ASConfig(**SMALL, adopt_frac=1.0, attacker="adopter_aware", probes=2.5), TINY)
    assert 2.2 < r["probes_per_flow"] < 2.8


def test_measured_adopters_get_receipts():
    from trustpath.assim import _rov_safe
    assert {174, 1299, 3356} <= _rov_safe()
    if DATA.exists():
        kw = dict(epochs=1, warmup=0, flows_per_epoch=5)
        n = {p: run(ASConfig(**kw, receipt_placement=p))["n_receipting"] for p in ("rov", "rov_top", "rov_random")}
        assert n["rov"] == n["rov_top"] == n["rov_random"] > 10


def test_forgetting_probe_table_convicts_attackers_that_start_late():
    base = {**ALLBAD, "attacker": "adopter_aware", "receipt_frac": 1.0, "convict_tau": 0.5, "convict_min_obs": 3.0,
            "probes": 1.0, "probe_judge": True, "drop": 1.0, "epochs": 12, "watch": 8}
    keep, forget = run(ASConfig(**base), TINY), run(ASConfig(**base, probe_decay=0.5), TINY)
    assert forget["convicted_true"] > keep["convicted_true"]
    with pytest.raises(ValueError):
        run(ASConfig(**base, probe_decay=0.0), TINY)


def test_cusum_convicts_late_starters_and_spares_honest_ases():
    base = {**ALLBAD, "attacker": "adopter_aware", "receipt_frac": 1.0, "convict_tau": 0.5, "convict_min_obs": 3.0,
            "probes": 1.0, "probe_judge": True, "drop": 1.0, "epochs": 12, "watch": 8}
    count, change = run(ASConfig(**base), TINY), run(ASConfig(**base, cusum_h=1.0), TINY)
    assert change["convicted_true"] > count["convicted_true"]
    assert change["convicted_false"] == 0
    assert change["first_conviction_epoch"] >= 8
    never = run(ASConfig(**base, cusum_h=1e9), TINY)
    assert never["convicted_true"] <= count["convicted_true"]
    with pytest.raises(ValueError):
        run(ASConfig(**{**base, "probe_judge": False}, cusum_h=1.0), TINY)


HIDDEN = {**ALLBAD, "adopt_frac": 0.5, "attacker": "infer", "receipt_frac": 1.0, "probe_judge": True, "convict_tau": 0.5,
          "convict_min_obs": 3.0, "epochs": 12}


def test_silent_adopters_are_never_flagged_and_give_evidence():
    none, silent = run(ASConfig(**HIDDEN), TINY), run(ASConfig(**HIDDEN, silent=1.0), TINY)
    assert silent["flagged_adopters"] == 0.0  # they never leave the shortest candidate
    assert silent["convicted_true"] >= max(1, none["convicted_true"]) and silent["convicted_false"] == 0
    assert math.isnan(none["delivery_silent"]) and 0.0 <= silent["drop_silent"] <= 1.0
    # silent adopters without a judge that acts change nothing for anybody: same paths as with no adopters at all
    quiet = {**HIDDEN, "convict_tau": 0.0}
    a, b = run(ASConfig(**quiet, silent=1.0), TINY), run(ASConfig(**{**quiet, "adopt_frac": 0.0}), TINY)
    assert a["delivery_all"] == b["delivery_all"]
    with pytest.raises(ValueError):
        run(ASConfig(**{**HIDDEN, "probe_judge": False}, silent=0.5), TINY)


def test_hide_mixes_shortest_paths():
    never, always = run(ASConfig(**HIDDEN, hide=0.0), TINY), run(ASConfig(**HIDDEN, hide=1.0), TINY)
    assert always["flagged_adopters"] == 0.0
    assert repr(never) == repr(run(ASConfig(**HIDDEN), TINY))


def test_learned_attacker_uses_its_weights():
    cfg = ASConfig(**{**HIDDEN, "attacker": "learned", "theta": 0.5, "convict_tau": 0.0})
    log: list = []
    spare_all = run(cfg, TINY, log, [50.0] + [0.0] * 7)
    assert spare_all["dropped_malicious"] == 0 and spare_all["crossing_malicious"] > 0 and len(log[0]) == 11
    assert run(cfg, TINY, None, [-50.0] + [0.0] * 7)["dropped_malicious"] > 0
    # weight only on "ever off the shortest candidate" is attacker "infer" with theta = 0
    rule = run(cfg, TINY, None, [-1.0, 0.0, 2.0, 0.0, 0.0, 0.0, 0.0, 0.0])
    same = run(ASConfig(**{**HIDDEN, "convict_tau": 0.0}), TINY)
    assert rule["delivery_all"] == same["delivery_all"] and rule["flagged_adopters"] == same["flagged_adopters"]


def test_sleuth_finds_the_watchers_from_convictions():
    from trustpath.sleuth import Sleuth
    # 6 attackers with separate victims, 12 sources, 3 watchers: exactly the attackers whose victims include a watcher are convicted
    sources, watchers = list(range(100, 112)), {100, 103, 104}
    s = Sleuth(list(range(6)), sources, 3, 0.5, 5.0, 0, 1)
    for a in range(6):
        for u in (2 * a, 2 * a + 1):
            s.bad[a, u] = 10.0
    s.judge()
    s.update({a: 0 for a in range(6) if {sources[2 * a], sources[2 * a + 1]} & watchers}, set(), 1)
    clean = {x for a in (3, 4, 5) for x in sources[2 * a:2 * a + 2]}
    assert all(s.posterior[s.col[x]] < 0.05 for x in clean)
    assert s.auc(watchers, set()) > 0.8 and abs(s.posterior.sum() - 3) < 1e-6
    s.update({}, set(sources[:2]), 1)
    assert s.posterior[0] == s.posterior[1] == 0.0
    t = Sleuth([0], sources, 3, 0.5, 5.0, 0, 1)
    t.update({}, set(), 0)  # nothing public yet: the prior
    assert np.allclose(t.posterior, 3 / 12) and t.auc(watchers, set()) == 0.5


def test_conviction_policies():
    base = {**HIDDEN, "silent": 1.0, "watch": 2, "drop": 1.0}
    now = run(ASConfig(**base), TINY)
    assert repr(now) == repr(run(ASConfig(**base, convict_delay=0, convict_batch=1, quorum=0), TINY))
    late = run(ASConfig(**base, convict_delay=3), TINY)
    assert late["first_conviction_epoch"] == now["first_conviction_epoch"] + 3
    batch = run(ASConfig(**base, convict_batch=5), TINY)
    assert (batch["first_conviction_epoch"] - 2 + 1) % 5 == 0
    assert run(ASConfig(**base, quorum=10**6), TINY)["convicted_true"] == 0
    r = run(ASConfig(**{**base, "attacker": "sleuth", "silent": 0.5}), TINY)
    assert 0.0 <= r["sleuth_auc"] <= 1.0 and 0.0 <= r["spared_silent"] <= 1.0
    assert run(ASConfig(**{**base, "attacker": "sleuth", "test_share": 0.0}), TINY)["dropped_malicious"] == 0
    with pytest.raises(ValueError):
        run(ASConfig(**base, private=1.0), TINY)


def test_private_choice_keeps_its_promise():
    from trustpath.assim import act_share
    for eps in (0.1, 0.5, 1.0, 2.0):
        for k in (2, 4, 8):
            for b in (0.1, 0.5, 1.0):
                r = act_share(eps, b, k)
                other = [1 - b + b / k] + [b / k] * (k - 1)
                for favourite in range(k):
                    mine = [(1 - r) * q + r * (j == favourite) for j, q in enumerate(other)]
                    assert all(math.exp(-eps) - 1e-9 <= x / y <= math.exp(eps) + 1e-9 for x, y in zip(mine, other))
    assert run(ASConfig(**HIDDEN, bluff=0.2, private=2.0), TINY)["delivery_adopters"] > 0


# docs/PREREG_REALISM.md
REAL = {**HIDDEN, "receipt_frac": 1.0, "attacker": "infer", "natural": 0.3, "react": 0.3}


def test_transit_receipts_judge_only_between_receipting_ases():
    p = (9, 1, 2, 3, 4, 8)
    assert transit_split(p, 5, True, {1, 3}, False) == ([1, 2], [])
    assert transit_split(p, 2, False, {1, 3}, False) == ([], [1, 2, 3])
    assert transit_split(p, 4, False, {1, 3}, False) == ([1, 2], [])  # dropped after the last receipt: receipts alone cannot see it
    assert transit_split(p, 3, False, {1, 3}, True) == ([], [1, 2, 3])  # 3 hides that it had the packet
    assert transit_split(p, 1, False, {3}, False) == ([], [])


def test_hitting_set_names_the_common_as_and_ignores_single_failures():
    assert hitting_set([{1, 2}, {2, 3}, {2, 4}, {7, 8}]) == [2]
    assert hitting_set([]) == hitting_set([set(), {1}]) == []


def test_a_visible_request_makes_the_attacker_spare_silent_adopters():
    free = run(ASConfig(**REAL, silent=1.0), TINY)
    asked = run(ASConfig(**REAL, silent=1.0, receipt_mode="request"), TINY)
    assert free["convicted_true"] > 0
    assert run(ASConfig(**{**REAL, "convict_tau": 0.0}, silent=1.0), TINY)["drop_silent"] > 0
    assert asked["drop_silent"] == 0 and asked["convicted_true"] == 0 and asked["drop_others"] > 0
    assert 0 < asked["receipts_per_flow"] < free["receipts_per_flow"] and free["marked_per_flow"] == 0
    known = run(ASConfig(**REAL, silent=1.0, exposed=1.0), TINY)
    assert known["drop_silent"] == 0


def test_sampled_receipts_give_less_evidence():
    free, some = (run(ASConfig(**REAL, silent=1.0, receipt_mode=mode, receipt_share=q), TINY) for mode, q in (("free", 1.0), ("sample", 0.2)))
    assert 0 < some["reports_per_flow"] < 0.5 * free["reports_per_flow"]


def test_coward_never_drops_before_another_receipting_as():
    base = {**REAL, "attacker": "always", "convict_tau": 0.0}
    brave, coward = run(ASConfig(**base), TINY), run(ASConfig(**base, coward=True), TINY)
    assert 0 < coward["dropped_malicious"] < brave["dropped_malicious"]


def test_conviction_can_expire_or_be_ignored():
    forever, expires, ignored = (run(ASConfig(**REAL, silent=1.0, **c), TINY) for c in ({}, dict(convict_term=1), dict(enforce=0.0)))
    assert forever["dropped_malicious"] < expires["dropped_malicious"] and forever["dropped_malicious"] < ignored["dropped_malicious"]
    assert ignored["convicted_true"] > 0


def test_natural_behaviour_fools_the_simple_attacker():
    assert run(ASConfig(**{**REAL, "natural": 0.0, "react": 0.0}), TINY)["flagged_others"] == 0
    assert run(ASConfig(**REAL), TINY)["flagged_others"] > 0


def test_congestion_and_failed_links_cost_delivery():
    base = {**REAL, "drop": 0.0}
    ok, busy = run(ASConfig(**base), TINY)["delivery_all"], run(ASConfig(**base, congest=1.0), TINY)["delivery_all"]
    assert busy < ok - 0.1
    down = run(ASConfig(**base, link_down=0.3), TINY)
    assert down["unreachable"] > 0 and down["flows"] < run(ASConfig(**base), TINY)["flows"]


def test_network_attacker_uses_its_net_and_tunnels_are_recognised():
    def net(b):
        return dict(mean=np.zeros(9), sd=np.ones(9), w1=np.zeros((9, 2)), b1=np.zeros(2), w2=np.zeros(2), b2=b)
    cfg = ASConfig(**{**REAL, "attacker": "mlp", "theta": 0.5, "convict_tau": 0.0})
    assert run(cfg, TINY, None, net(5.0))["dropped_malicious"] == 0 < run(cfg, TINY, None, net(-5.0))["dropped_malicious"]
    tunnel = {**REAL, "evidence": "tunnel", "chooser": "shortest", "receipt_frac": 0.0, "dests": 2, "flows_per_epoch": 200}
    assert run(ASConfig(**{**tunnel, "attacker": "always"}), TINY)["convicted_true"] > 0
    assert run(ASConfig(**tunnel), TINY)["convicted_true"] == 0


def test_weighted_placement_prefers_large_ases_but_varies():
    outs = [run(ASConfig(**{**REAL, "mal_placement": "weighted", "mal_frac": 0.34, "seed": s}), TINY) for s in range(1, 9)]
    assert len({o["crossing_malicious"] for o in outs}) > 1 and {o["n_malicious"] for o in outs} == {1}


def test_median_rule_resists_a_minority_of_liars():
    # docs/PREREG_INFILTRATORS.md: without receipts nothing refutes a lie
    base = {**REAL, "receipt_frac": 0.0, "drop": 0.0, "n_sources": 6, "adopt_frac": 1.0, "flows_per_epoch": 120, "liar_frac": 0.17, "liar_targets": 1, "convict_tau": 0.1}
    fooled, robust = (run(ASConfig(**base, silent=1.0, median=x), TINY) for x in (False, True))
    assert fooled["lies_reported"] > 0 and fooled["framed_convicted"] == 1 and robust["framed_convicted"] == 0
    caught = run(ASConfig(**{**REAL, "attacker": "always"}, silent=1.0, median=True), TINY)
    assert caught["convicted_true"] > 0


def test_deadline_is_the_99_percent_quantile_of_the_sum():
    assert deadline(1) == pytest.approx(math.log(100))
    rng = np.random.default_rng(1)
    assert (rng.exponential(size=(200_000, 4)).sum(axis=1) > deadline(4)).mean() == pytest.approx(0.01, abs=0.001)


def test_late_packets_are_blamed_on_the_slowest_stretch_with_both_borders():
    path, times = (1, 2, 3, 4, 5, 6), [0.0, 1.0, 1.0, 1.0, 9.0, 1.0]  # AS 4 held it back
    assert blame_late(path, times, set()) == ([], [2, 3, 4, 5])
    assert blame_late(path, times, {3, 5}) == ([2], [3, 4, 5])
    assert blame_late(path, times, {2, 3, 4, 5}) == ([2, 3], [4, 5])


def test_delaying_attackers_are_convicted_like_dropping_ones():
    base = {**REAL, "attacker": "always"}
    held, none, honest = (run(ASConfig(**{**base, **c}, silent=1.0), TINY) for c in (dict(delay=20.0), dict(delay=20.0, convict_tau=0.0), dict(delay=20.0, drop=0.0)))
    assert held["convicted_true"] > 0 and held["delivery_others"] > none["delivery_others"]
    assert honest["dropped_malicious"] == 0 and honest["convicted_false"] == 0


def test_trim_and_confirm_still_convict_and_trim_resists_a_minority_of_liars():
    caught = [run(ASConfig(**{**REAL, "attacker": "always"}, silent=1.0, **c), TINY) for c in (dict(trim=0.3), dict(confirm=True))]
    assert all(r["convicted_true"] > 0 for r in caught)
    base = {**REAL, "receipt_frac": 0.0, "drop": 0.0, "n_sources": 6, "adopt_frac": 1.0, "flows_per_epoch": 120, "liar_frac": 0.17, "liar_targets": 1, "convict_tau": 0.1}
    fooled, robust = (run(ASConfig(**base, silent=1.0, trim=x), TINY) for x in (0.0, 0.3))
    assert fooled["framed_convicted"] == 1 and robust["framed_convicted"] == 0


def test_the_slow_rule_catches_a_patient_attacker_and_ignores_passing_congestion():
    base = {**REAL, "attacker": "always", "epochs": 12, "flows_per_epoch": 200, "convict_tau": 0.3}
    slow = dict(persist=4, tau_slow=0.08, explain=True)
    weak = {**base, "drop": 0.2}
    assert run(ASConfig(**weak, silent=1.0), TINY)["convicted_true"] == 0 < run(ASConfig(**weak, silent=1.0, **slow), TINY)["convicted_true"]
    busy = {**base, "drop": 0.0, "congest": 0.1}
    quick, patient = (sum(run(ASConfig(**{**busy, "seed": s}, silent=1.0, persist=p, tau_slow=0.08), TINY)["convicted_false"] for s in range(1, 6)) for p in (1, 6))
    assert patient < quick


def test_explain_absolves_the_neighbours_of_a_convicted_attacker():
    base = {**REAL, "attacker": "always", "receipt_frac": 0.0, "flows_per_epoch": 200, "convict_tau": 0.1}
    plain, fair = ([run(ASConfig(**{**base, "seed": s}, silent=1.0, explain=x), TINY) for s in range(1, 9)] for x in (False, True))
    assert sum(r["convicted_false"] for r in fair) < sum(r["convicted_false"] for r in plain)
    assert sum(r["convicted_true"] for r in fair) > 0


def test_attackers_can_pulse_and_pick_victims():
    base = {**REAL, "attacker": "always", "convict_tau": 0.0, "adopt_frac": 0.0}
    full, pulse, few = (run(ASConfig(**base, **c), TINY) for c in ({}, dict(pulse=3), dict(victims=1)))
    assert 0 < pulse["dropped_malicious"] < full["dropped_malicious"] and 0 < few["dropped_malicious"] < full["dropped_malicious"]
    assert few["delivery_victims"] < few["delivery_others"] and math.isnan(full["delivery_victims"])
    everybody = run(ASConfig(**base, victims=4), TINY)
    assert everybody["dropped_malicious"] == full["dropped_malicious"] and everybody["delivery_victims"] == everybody["delivery_others"]


def test_solo_rule_finds_an_attack_on_one_source_that_pooling_hides():
    base = {**REAL, "attacker": "always", "victims": 1, "epochs": 12, "flows_per_epoch": 200, "convict_tau": 0.4, "adopt_frac": 1.0}
    pooled, solo = (sum(run(ASConfig(**{**base, "seed": s}, silent=1.0, solo=x), TINY)["convicted_true"] for s in range(1, 6)) for x in (0.0, 0.4))
    assert solo > pooled


def test_scapegoats_take_blame_and_attackers_drop_less():
    base = {**REAL, "attacker": "always", "receipt_frac": 0.0, "convict_tau": 0.0, "dests": 6, "flows_per_epoch": 200}
    out = [(run(ASConfig(**{**base, "seed": s}), TINY), run(ASConfig(**{**base, "seed": s}, scapegoats=1), TINY)) for s in range(1, 6)]
    assert sum(b["dropped_malicious"] for _, b in out) <= sum(a["dropped_malicious"] for a, _ in out)
    with pytest.raises(ValueError):
        run(ASConfig(**{**base, "dests": 0}, scapegoats=1), TINY)


def test_dropped_replies_need_receipts_for_replies():
    base = {**REAL, "attacker": "always", "flows_per_epoch": 200, "adopt_frac": 1.0, "silent": 1.0}
    one, two = (run(ASConfig(**{**base, "convict_tau": 0.0}, replies=x), TINY) for x in ("one-way", "two-way"))
    assert one["dropped_malicious"] == two["dropped_malicious"] > 0  # the evidence differs, the harm does not
    one, two = (run(ASConfig(**base, replies=x), TINY) for x in ("one-way", "two-way"))
    assert one["convicted_true"] == 0 < two["convicted_true"]  # every AS confirms: the data arrived, so nobody is a suspect


def test_volunteers_are_as_many_as_drawn_adopters_but_not_random():
    for who in ("cone", "irregular"):
        r = run(ASConfig(**REAL, volunteer=who), TINY)
        assert r["flows"] > 0 and not math.isnan(r["delivery_adopters"])
    with pytest.raises(ValueError):
        run(ASConfig(**{**REAL, "natural": 0.0}, volunteer="irregular"), TINY)


def test_convicted_attackers_that_go_on_are_avoided():
    base = {**REAL, "attacker": "always", "epochs": 12, "flows_per_epoch": 300, "silent": 1.0}
    off, stop, shun = (run(ASConfig(**{**base, **c}), TINY) for c in (dict(convict_tau=0.0), {}, dict(avoid=1.0)))
    assert stop["convicted_true"] and shun["convicted_true"]
    assert shun["dropped_malicious"] < off["dropped_malicious"]
    assert stop["dropped_malicious"] <= shun["dropped_malicious"]
    assert shun["exposure_others"] < stop["exposure_others"]
    spare = {**base, "attacker": "infer", "avoid": 1.0}
    revenge, same = (run(ASConfig(**spare, retaliate=x), TINY) for x in (True, False))
    assert same["dropped_malicious"] <= revenge["dropped_malicious"]
    with pytest.raises(ValueError):
        run(ASConfig(**base, avoid=1.0, convict_term=3), TINY)


def test_attackers_can_pick_destinations():
    base = {**REAL, "attacker": "always", "convict_tau": 0.0}
    full, every, some = (run(ASConfig(**base, victim_dests=x), TINY) for x in (0.0, 1.0, 0.3))
    assert every["dropped_malicious"] == full["dropped_malicious"] > some["dropped_malicious"] > 0
    assert some["delivery_victims"] < some["delivery_others"]


def test_skewed_sources_send_most_of_the_traffic():
    even, skewed = (run(ASConfig(**REAL, skew=x), TINY) for x in (0.0, 1.0))
    assert even["delivery_all"] != skewed["delivery_all"] and skewed["flows"] > 0


def test_certified_rule_convicts_attackers_and_confirming_destinations_expose_lies():
    # docs/PREREG_CERTIFY.md
    caught = run(ASConfig(**{**REAL, "attacker": "always"}, silent=1.0, certify=0.05), TINY)
    assert caught["convicted_true"] > 0 and caught["convicted_false"] == 0
    base = {**REAL, "receipt_frac": 0.0, "drop": 0.0, "n_sources": 6, "adopt_frac": 1.0, "flows_per_epoch": 120, "liar_frac": 0.17, "liar_targets": 1, "convict_tau": 0.1}
    fooled, checked = (run(ASConfig(**base, silent=1.0, vouched=v), TINY) for v in (0.0, 1.0))
    assert fooled["framed_convicted"] == 1 and checked["framed_convicted"] == 0
    with pytest.raises(ValueError):
        run(ASConfig(**REAL, certify=0.05, convict_term=3), TINY)


def test_aimed_packets_add_witnesses_and_change_nothing_when_off():
    # docs/PREREG_AIM.md
    base = ASConfig(**{**REAL, "attacker": "always"}, silent=1.0, certify=1e-300)
    plain, aimed, off = (run(dataclasses.replace(base, **c), TINY) for c in ({}, dict(aim=3), dict(aim_at="suspects", aim_turn=5)))
    assert plain["aimed_per_flow"] == 0 < aimed["aimed_per_flow"] and aimed["beyond_liars"] >= plain["beyond_liars"]
    same = [k for k in plain if k not in ("aim_at", "aim_turn") and plain[k] == plain[k]]
    assert all(plain[k] == off[k] for k in same)
    spared = run(dataclasses.replace(base, eyes=1), TINY)
    assert spared["dropped_malicious"] < plain["dropped_malicious"]
    for wrong in (dict(aim=1, silent=0.0), dict(aim_at="all ASes"), dict(roam=0.5)):
        with pytest.raises(ValueError):
            run(dataclasses.replace(base, **wrong), TINY)
