"""Certified conviction (docs/THEORY.md, Theorem 15): evidence as bets against the claim that an AS is honest.

Each reporter r bets on each of its flows over AS x. If every suspect of a failure is honest, a stretch loses a packet with
probability at most q0, so the wealth of r is a nonnegative supermartingale however paths are chosen and whenever one looks.
A share 1 - w of the money of each reporter is never bet, so a reporter that the attacker spares costs at most the factor 1 - w.
Leaving out the `liars` richest reporters keeps the bound if at most that many reporters lie; leaving out the failures that any `cover`
other ASes could explain keeps it if at most that many unconvicted attackers share suspicion with x (Theorem 19)."""
import math
from collections import defaultdict

BETS = (0.15, 0.4, 0.8)  # assumed failure shares under attack, mixed in equal parts
STAKES = (0.5, 0.1, 0.02)  # w, mixed in equal parts: many or few reporters see the attack


def _mean_exp(v: list[float]) -> float:
    m = max(v)
    return m + math.log(sum(math.exp(x - m) for x in v) / len(v))


class Ledger:
    def __init__(self, q0: float, alpha: float, liars: int, n_judged: int, cover: int = 1):
        if not (0.0 < q0 < min(BETS) and 0.0 < alpha < 1.0 and liars >= 0 and cover >= 0 and n_judged > 0):
            raise ValueError(f"0 < q0 < {min(BETS)}, 0 < alpha < 1, liars >= 0, cover >= 0, n_judged > 0")
        self.liars, self.cover, self.limit = liars, cover, math.log(n_judged / alpha)
        self.win = [math.log(q / q0) for q in BETS]
        self.lose = [math.log((1 - q) / (1 - q0)) for q in BETS]
        self.good: dict = defaultdict(lambda: defaultdict(int))  # AS -> reporter -> packets forwarded
        self.bad: dict = defaultdict(lambda: defaultdict(list))  # AS -> reporter -> suspect sets of its failures

    def record(self, reporter: int, forwarded: list[int], suspects: list[int]) -> None:
        for a in forwarded:
            self.good[a][reporter] += 1
        named = frozenset(suspects)
        for a in named:
            self.bad[a][reporter].append(named)

    def wealth(self, x: int, without: frozenset = frozenset()) -> float:
        """Log wealth against x, without failures that an AS in `without` could explain."""
        good, bad = self.good.get(x, {}), self.bad.get(x, {})
        logs = []
        for r in good.keys() | bad.keys():
            n, b = good.get(r, 0), sum(without.isdisjoint(s) for s in bad.get(r, ()))
            logs.append(_mean_exp([b * u + n * v for u, v in zip(self.win, self.lose)]))
        logs = sorted(logs, reverse=True)[self.liars:]
        if not logs:
            return 0.0
        return _mean_exp([sum(_log_mix(w, z) for z in logs) for w in STAKES])

    def guilty(self, x: int, convicted: set[int]) -> bool:
        """Is the wealth high enough whichever `cover` other ASes explain failures? Leaving out more only lowers it."""
        others = self.partners(x, convicted)

        def holds(out: frozenset, free: frozenset, more: int) -> bool:
            if self.wealth(x, out) < self.limit:
                return False
            if not more or not free or self.wealth(x, out | free) >= self.limit:
                return True
            y = max(free, key=lambda a: (sum(a in s and out.isdisjoint(s) for v in self.bad[x].values() for s in v), a))
            return holds(out | {y}, free - {y}, more - 1) and holds(out, free - {y}, more)

        return holds(frozenset(convicted), frozenset(others), self.cover)

    def partners(self, x: int, convicted: set[int]) -> set[int]:
        """The other suspects of the failures at x that no convicted AS explains."""
        return {y for sets in self.bad.get(x, {}).values() for s in sets if convicted.isdisjoint(s) for y in s} - {x}


def _log_mix(w: float, z: float) -> float:
    """log(1 - w + w e^z) without overflow."""
    return z + math.log(w + (1 - w) * math.exp(-z)) if z > 0 else math.log(1 - w + w * math.exp(z))
