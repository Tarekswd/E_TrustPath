from pathlib import Path

import pytest

from trustpath import astopo
from trustpath.assim import ASConfig, blame, run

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
