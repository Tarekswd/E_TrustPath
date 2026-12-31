"""Train attacker "learned" (docs/PREREG_HIDDEN.md): one logistic regression per defence of grid H, on seeds 1001-1010.

    python experiments/train_attacker.py [H2|K|M]   # writes trustpath/learned_attacker.json; H2, K or M: adds only those models
                                                 # M (docs/PREREG_REALISM.md) also writes trustpath/mlp_attacker.json

Round 1 fits what the attackers saw while "infer" attacked; round 2 adds what they saw while the round-1 model attacked.
"""
import json
import os
import sys
from multiprocessing import Pool
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run_as import COMMON_H, COMMON_R, DEFENCE_H2, DEFENCES_M, DEFENCES_H, DEFENCES_K  # noqa: E402

from trustpath.assim import LEARNED, NETS, ASConfig, defence_key, run  # noqa: E402

EXTRA = {"H2": (DEFENCE_H2,), "K": DEFENCES_K, "M": tuple(DEFENCES_M.values())}.get("".join(sys.argv[1:]))  # adds only these models
if EXTRA:
    DEFENCES_H = EXTRA
REAL = sys.argv[1:] == ["M"]
if REAL:
    COMMON_H = {k: v for k, v in COMMON_R.items() if k != "withhold"}
SEEDS = range(1001, 1011)
KEYS = [defence_key(ASConfig(**{**COMMON_H, **d})) for d in DEFENCES_H]


def fit(rows: np.ndarray, l2: float = 1.0) -> list[float]:
    """Newton's method on standardised inputs; returns weights for the raw inputs. Column 0 is the label, 1 the constant."""
    y, x = rows[:, 0], rows[:, 2:9]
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


def fit_net(rows: np.ndarray, seed: int, hidden: int = 32, steps: int = 1500) -> dict:
    """One tanh layer, log loss, Adam on random batches; all nine features."""
    rng = np.random.default_rng(seed)
    y, x = rows[:, 0], rows[:, 2:]
    mean, sd = x.mean(0), np.maximum(x.std(0), 1e-9)
    z = (x - mean) / sd
    par = [rng.normal(0, 0.3, (z.shape[1], hidden)), np.zeros(hidden), rng.normal(0, 0.3, hidden), np.zeros(1)]
    m1, m2 = [np.zeros_like(p) for p in par], [np.zeros_like(p) for p in par]
    for t in range(1, steps + 1):
        i = rng.integers(len(z), size=2048)
        h = np.tanh(z[i] @ par[0] + par[1])
        e = (1.0 / (1.0 + np.exp(-(h @ par[2] + par[3]))) - y[i]) / len(i)
        back = np.outer(e, par[2]) * (1.0 - h * h)
        for j, g in enumerate((z[i].T @ back + 1e-5 * par[0], back.sum(0), h.T @ e + 1e-5 * par[2], np.array([e.sum()]))):
            m1[j], m2[j] = 0.9 * m1[j] + 0.1 * g, 0.999 * m2[j] + 0.001 * g * g
            par[j] -= 0.01 * (m1[j] / (1 - 0.9**t)) / (np.sqrt(m2[j] / (1 - 0.999**t)) + 1e-8)
    return dict(mean=mean.tolist(), sd=sd.tolist(), w1=par[0].tolist(), b1=par[1].tolist(), w2=par[2].tolist(), b2=float(par[3][0]))


def job(a):
    d, seed, m, drop, weights = a
    log: list = []
    run(ASConfig(**COMMON_H, **DEFENCES_H[d], seed=seed, mal_frac=m, drop=drop, withhold=True, theta=0.5 if weights else 0.0,
                 attacker="learned" if weights else "infer"), view_log=log, weights=weights)
    return d, log


def main():
    data = [[] for _ in DEFENCES_H]
    models = [None] * len(DEFENCES_H)
    with Pool(max(1, min((os.cpu_count() or 2) - 1, int(os.environ.get("WORKERS", 6))))) as pool:
        for rnd in (1, 2):
            jobs = [(d, s, m, r, models[d]) for d in range(len(DEFENCES_H)) for s in SEEDS for m in (0.05, 0.1) for r in ((0.8,) if REAL else (0.4, 0.8))]
            for d, log in pool.imap(job, jobs):
                data[d] += log
            for d, rows in enumerate(data):
                a = np.array(rows, dtype=float)
                models[d] = fit(a)
                flag = a[:, 1:9] @ np.array(models[d]) > 0
                print(f"round {rnd} {KEYS[d]}: {len(a)} views, flags adopters {flag[a[:, 0] == 1].mean():.3f}, "
                      f"others {flag[a[:, 0] == 0].mean():.3f}", flush=True)
    if REAL:
        sets = [np.array(rows, dtype=float) for rows in data]
        nets = {k: fit_net(a, i) for i, (k, a) in enumerate(zip(KEYS, sets))}
        nets["mixture"] = fit_net(np.concatenate(sets), len(sets))
        for name, net in nets.items():
            for k, a in zip(KEYS, sets):
                if name in (k, "mixture"):
                    z = (a[:, 2:] - net["mean"]) / net["sd"]
                    flag = np.tanh(z @ net["w1"] + net["b1"]) @ net["w2"] + net["b2"] > 0
                    print(f"mlp [{name}] on [{k}]: flags adopters {flag[a[:, 0] == 1].mean():.3f}, others {flag[a[:, 0] == 0].mean():.3f}")
        NETS.write_text(json.dumps(nets) + "\n", encoding="utf-8")
    old = json.loads(LEARNED.read_text(encoding="utf-8")) if EXTRA else {}
    LEARNED.write_text(json.dumps({**old, **dict(zip(KEYS, models))}, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
