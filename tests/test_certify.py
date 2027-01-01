import math
import random

import pytest

from trustpath.certify import BETS, STAKES, Ledger


def test_honest_as_is_almost_never_convicted_however_often_one_looks():
    rng, hits = random.Random(1), 0
    for _ in range(300):
        book = Ledger(0.05, 0.05, 0, 1)
        for i in range(200):
            lost = rng.random() < 0.05
            book.record(i % 5, [] if lost else [1], [1] if lost else [])
            if book.guilty(1, set()):
                hits += 1
                break
    assert hits <= 25  # 15 expected at most


def _feed(book, reporters, n=20):
    for r in reporters:
        for _ in range(n):
            book.record(r, [], [1, 2])


def test_dropper_is_convicted_even_if_it_spares_most_reporters():
    book = Ledger(0.05, 0.05, 0, 300)
    for r in range(40):
        for _ in range(20):
            book.record(r, [] if r < 4 else [1], [1] if r < 4 else [])
    assert book.guilty(1, set())


def test_a_co_suspect_that_explains_everything_prevents_conviction():
    book = Ledger(0.05, 0.05, 0, 300)
    _feed(book, range(5))
    assert not book.guilty(1, set()) and not book.guilty(1, {2})
    for _ in range(20):
        book.record(9, [], [1])
    assert book.guilty(1, set()) and not book.guilty(2, {1})


def test_up_to_that_many_liars_achieve_nothing():
    book = Ledger(0.05, 0.05, 3, 300)
    for r in range(3):
        for _ in range(500):
            book.record(r, [], [1])
    assert not book.guilty(1, set())
    for _ in range(100):
        book.record(3, [], [1])
    assert book.guilty(1, set())


def test_ledger_rejects_bad_bounds():
    with pytest.raises(ValueError):
        Ledger(0.2, 0.05, 0, 10)


def test_an_as_that_is_not_convicted_stays_below_the_ceiling():
    # docs/THEORY.md, Theorem 17, inequality (1), for reporters whose failures nobody else can explain
    rng = random.Random(2)
    for _ in range(300):
        book, reporters, share = Ledger(0.05, 0.05, 0, 280), rng.randint(1, 12), rng.random() * 0.5
        n, b = rng.randint(1, 400), 0
        for i in range(n):
            lost = rng.random() < share
            b += lost
            book.record(i % reporters, [] if lost else [1], [1] if lost else [])
        if not book.guilty(1, set()):
            for win, lose in zip(book.win, book.lose):
                for w in STAKES:
                    assert b * win + (n - b) * lose < math.log(280 * len(STAKES) / 0.05) + min(n, reporters) * math.log(len(BETS) / w)


def test_cover_needs_as_many_other_explanations_and_the_search_is_exact():
    from itertools import combinations
    book = Ledger(0.05, 0.05, 0, 300, 2)
    for r in range(6):
        for i in range(20):
            book.record(r, [], [1, 2 + i % 2])  # 2 and 3 together explain everything
    assert Ledger.guilty(book, 2, {1}) is False and not book.guilty(1, set())
    book.cover = 1
    assert book.guilty(1, set())
    rng, seen = random.Random(3), set()
    for _ in range(150):
        cover = rng.randint(0, 3)
        book = Ledger(0.05, 0.05, 0, 20, cover)
        for _ in range(rng.randint(10, 120)):
            book.record(rng.randint(0, 5), [], [1, *rng.sample(range(2, 9), rng.randint(0, 3))]) if rng.random() < 0.6 else book.record(rng.randint(0, 5), [1], [])
        brute = all(book.wealth(1, frozenset(y)) >= book.limit for k in range(cover + 1) for y in combinations(range(2, 9), k))
        assert book.guilty(1, set()) == brute
        seen.add((cover, brute))
    assert len(seen) >= 6


def test_accounts_per_destination_find_an_attack_on_one_destination_and_keep_the_bound():
    for by_dest in (False, True):
        book = Ledger(0.05, 0.05, 0, 300, 1, by_dest)
        for r in range(10):
            for d in range(20):
                for _ in range(10):
                    hit = d == 0 and r < 3
                    book.record(r, [] if hit else [1], [1] if hit else [], d)
        assert book.guilty(1, set()) == by_dest
    rng, hits = random.Random(4), 0
    for _ in range(300):
        book = Ledger(0.05, 0.05, 0, 1, 1, True)
        for i in range(200):
            lost = rng.random() < 0.05
            book.record(i % 5, [] if lost else [1], [1] if lost else [], rng.randrange(3))
            if book.guilty(1, set()):
                hits += 1
                break
    assert hits <= 25  # 15 expected at most
    book = Ledger(0.05, 0.05, 2, 300, 1, True)
    for r in range(2):
        for i in range(500):
            book.record(r, [], [1], i % 7)
    assert not book.guilty(1, set())
