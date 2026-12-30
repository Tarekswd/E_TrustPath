"""Attacker "sleuth" (docs/PREREG_LEAKS.md): who is watching, given who was convicted and who was not?

Colluding attackers sample sets of k watchers with probability proportional to exp(-MISMATCH * contradicted outcomes).
Column u of every matrix belongs to source `sources[u]`; row c is one outcome (this attacker, judged at this epoch: convicted or not).
"""
from __future__ import annotations

import math

import numpy as np

CHAINS, STEPS, MISMATCH = 32, 400, math.log(19)


class Sleuth:
    def __init__(self, attackers: list[int], sources: list[int], k: int, tau: float, min_obs: float, quorum: int, seed: int):
        self.row = {a: i for i, a in enumerate(attackers)}
        self.col = {s: i for i, s in enumerate(sources)}
        self.k, self.tau, self.min_obs, self.quorum = k, tau, min_obs, quorum
        self.good = np.zeros((len(attackers), len(sources)))
        self.bad = np.zeros((len(attackers), len(sources)))
        self.judged: list[tuple[np.ndarray, np.ndarray]] = []  # evidence at each judgement
        self.rng = np.random.default_rng(seed)
        self.sets: np.ndarray | None = None  # chains x sources, bool
        self.posterior = np.full(len(sources), k / max(1, len(sources)))

    def judge(self) -> None:
        self.judged.append((self.good.copy(), self.bad.copy()))

    def _outcomes(self, convicted_at: dict[int, int], known: int):
        """convicted_at: attacker -> index of the judgement that convicted it. Two outcomes for it (not before, then yes), else one (not yet)."""
        good, bad, want = [], [], []
        for a, i in self.row.items():
            at = convicted_at.get(a)
            for j, yes in ([(at - 1, False), (at, True)] if at is not None else [(known - 1, False)]):
                if j >= 0:
                    good.append(self.judged[j][0][i])
                    bad.append(self.judged[j][1][i])
                    want.append(yes)
        return np.array(good), np.array(bad), np.array(want)

    def _wrong(self, g, b, q, want):
        n = g + b
        said = (n >= self.min_obs - 1e-9) & (b >= self.tau * n - 1e-9) & (q >= self.quorum)
        return (said != want).sum(axis=1)

    def update(self, convicted_at: dict[int, int], cleared: set[int], known: int) -> None:
        """known: number of judgements whose result is public. cleared: sources known not to be silent watchers (they left the shortest path)."""
        free = np.array([s not in cleared for s in self.col])
        k = min(self.k, int(free.sum()))
        if not known or k == 0 or k == free.sum():
            self.posterior = np.where(free, k / max(1, free.sum()), 0.0)
            return
        good, bad, want = self._outcomes(convicted_at, known)
        rng, cols, sets = self.rng, np.flatnonzero(free), self.sets
        if sets is None:
            sets = np.zeros((CHAINS, len(free)), bool)
        sets &= free
        for c in range(CHAINS):  # members cleared since the last update are replaced at random
            out = np.flatnonzero(free & ~sets[c])
            sets[c, rng.choice(out, k - int(sets[c].sum()), replace=False)] = True
        inside = np.array([np.flatnonzero(s) for s in sets])
        outside = np.array([cols[~s[cols]] for s in sets])
        named = (bad > 0).astype(float)
        g, b, q = sets @ good.T, sets @ bad.T, sets @ named.T
        wrong, count, rows = self._wrong(g, b, q, want), np.zeros(len(free)), np.arange(CHAINS)
        for step in range(STEPS):
            i, o = rng.integers(inside.shape[1], size=CHAINS), rng.integers(outside.shape[1], size=CHAINS)
            u, v = inside[rows, i], outside[rows, o]
            g2, b2, q2 = g + (good[:, v] - good[:, u]).T, b + (bad[:, v] - bad[:, u]).T, q + (named[:, v] - named[:, u]).T
            wrong2 = self._wrong(g2, b2, q2, want)
            yes = rng.random(CHAINS) < np.exp(np.minimum(0.0, -MISMATCH * (wrong2 - wrong)))
            inside[rows[yes], i[yes]], outside[rows[yes], o[yes]] = v[yes], u[yes]
            g[yes], b[yes], q[yes], wrong[yes] = g2[yes], b2[yes], q2[yes], wrong2[yes]
            if step >= STEPS // 4:
                np.add.at(count, inside.ravel(), 1.0)
        self.sets = np.zeros_like(sets)
        self.sets[rows[:, None], inside] = True
        self.posterior = count / (CHAINS * (STEPS - STEPS // 4))

    def suspects(self) -> set[int]:
        return {s for s, u in self.col.items() if self.posterior[u] > 0.5}

    def auc(self, watchers: set[int], cleared: set[int]) -> float:
        yes = [self.posterior[u] for s, u in self.col.items() if s in watchers and s not in cleared]
        no = [self.posterior[u] for s, u in self.col.items() if s not in watchers and s not in cleared]
        return sum((y > n) + 0.5 * (y == n) for y in yes for n in no) / (len(yes) * len(no)) if yes and no else math.nan
