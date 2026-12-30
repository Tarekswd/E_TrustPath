"""Train attacker "learned" (docs/PREREG_HIDDEN.md): one logistic regression per defence of grid H, on seeds 1001-1010.

    python experiments/train_attacker.py [H2|K]   # writes trustpath/learned_attacker.json; H2 or K: adds only those models

Round 1 fits what the attackers saw while "infer" attacked; round 2 adds what they saw while the round-1 model attacked.
"""
import json
import os
import sys
from multiprocessing import Pool
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run_as import COMMON_H, DEFENCE_H2, DEFENCES_H, DEFENCES_K  # noqa: E402

from trustpath.assim import LEARNED, ASConfig, defence_key, run  # noqa: E402

EXTRA = {"H2": (DEFENCE_H2,), "K": DEFENCES_K}.get("".join(sys.argv[1:]))  # adds only these models
if EXTRA:
    DEFENCES_H = EXTRA
SEEDS = range(1001, 1011)
KEYS = [defence_key(ASConfig(**d)) for d in DEFENCES_H]


def fit(rows: np.ndarray, l2: float = 1.0) -> list[float]:
    """Newton's method on standardised inputs; returns weights for the raw inputs. Column 0 is the label, 1 the constant."""
    y, x = rows[:, 0], rows[:, 2:]
    mean, sd = x.mean(0), x.std(0)
    sd[sd < 1e-9] = 1.0
    z = np.column_stack([np.ones(len(y)), (x - mean) / sd])
    ridge = l2 * np.diag([0.0] + [1.0] * x.shape[1])
    w = np.zeros(z.shape[1])
    for _ in range(100):
        p = 1.0 / (1.0 + np.exp(-np.clip(z @ w, -30, 30)))
        step = np.linalg.solve((z.T * (p * (1 - p))) @ z + ridge + 1e-9 * np.eye(len(w)), z.T @ (y - p) - ridge @ w)
        w += step
        if np.abs(step).max() < 1e-8:
            break
    raw = w[1:] / sd
    return [float(w[0] - raw @ mean), *map(float, raw)]


def job(a):
    d, seed, m, drop, weights = a
    log: list = []
    run(ASConfig(**COMMON_H, **DEFENCES_H[d], seed=seed, mal_frac=m, drop=drop, withhold=True, theta=0.5 if weights else 0.0,
                 attacker="learned" if weights else "infer"), view_log=log, weights=weights)
    return d, log


def main():
    data = [[] for _ in DEFENCES_H]
    models = [None] * len(DEFENCES_H)
    with Pool(max(1, min((os.cpu_count() or 2) - 1, 6))) as pool:
        for rnd in (1, 2):
            jobs = [(d, s, m, r, models[d]) for d in range(len(DEFENCES_H)) for s in SEEDS for m in (0.05, 0.1) for r in (0.4, 0.8)]
            for d, log in pool.imap(job, jobs):
                data[d] += log
            for d, rows in enumerate(data):
                a = np.array(rows, dtype=float)
                models[d] = fit(a)
                flag = a[:, 1:] @ np.array(models[d]) > 0
                print(f"round {rnd} {KEYS[d]}: {len(a)} views, flags adopters {flag[a[:, 0] == 1].mean():.3f}, "
                      f"others {flag[a[:, 0] == 0].mean():.3f}", flush=True)
    old = json.loads(LEARNED.read_text(encoding="utf-8")) if EXTRA else {}
    LEARNED.write_text(json.dumps({**old, **dict(zip(KEYS, models))}, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
