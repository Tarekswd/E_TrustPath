"""The conviction rules on real SCIONLab pings with added attackers (docs/PREREG_SCIONLAB.md).

    python experiments/scionlab.py extract <dir with raw_data_1.zip .. raw_data_3.zip>   -> results/scionlab/*.csv.gz
    python experiments/scionlab.py run > results/scionlab.md
    python experiments/scionlab.py apart >> results/scionlab.md
"""
import csv
import gzip
import json
import random
import re
import statistics as st
import sys
import zipfile
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime
from itertools import combinations
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "experiments")]
from stats_as import signflip_p  # noqa: E402
from trustpath.certify import Ledger, _log_mix, _mean_exp  # noqa: E402

DATA, OFFERED = ROOT / "results/scionlab/pings.csv.gz", ROOT / "results/scionlab/shortest_offered.csv.gz"
HALF_HOUR, BEFORE, AFTER, STARTS = 1800, 48, 144, 30  # rounds of 30 minutes
RULES = ("now", 1, 2, 99)


def extract(folder):
    rows, offered = [], []
    for lab in "123":
        with zipfile.ZipFile(Path(folder) / f"raw_data_{lab}.zip") as z:
            for name in z.namelist():
                m = re.match(r"AS-\d_(\d{4}-\d\d-\d\dT\d\d:\d\d)_.*\.json$", name.split("/")[-1])
                if m and m[1] >= "2025-07-16":
                    d = json.loads(z.read(name))
                    if d.get("paths"):
                        _, p = min((len(s), s) for s in (x["sequence"].split(" ") for x in d["paths"]))
                        offered.append((m[1], lab, " ".join(p)))
                m = re.match(r"(?:mp-)?prober_(\d{4}-\d\d-\d\dT\d\d:\d\d)_.*\.json$", name.split("/")[-1])
                if not m or m[1] < "2025-07-16":
                    continue
                for p in json.loads(z.read(name)).get("probes") or []:
                    s = (p.get("ping_result") or {}).get("statistics")
                    if s and s["sent"]:
                        rows.append((m[1], lab, " ".join(h.split("#")[0] for h in p["sequence"].split(" ")), s["sent"], s["received"]))
    for file, head, body in ((DATA, ("time", "vantage", "path", "sent", "received"), rows), (OFFERED, ("time", "vantage", "path"), offered)):
        with gzip.open(file, "wt", newline="", encoding="utf8") as f:
            w = csv.writer(f)
            w.writerow(head)
            w.writerows(sorted(body))
        print(len(body), "rows in", file.name)


def load(view):
    """round -> [(vantage, transit ASes, sent, received)]"""
    rounds = defaultdict(list)
    with gzip.open(DATA, "rt", newline="", encoding="utf8") as f:
        for r in csv.DictReader(f):
            rounds[int(datetime.fromisoformat(r["time"] + "+00:00").timestamp()) // HALF_HOUR].append((r["vantage"], tuple(r["path"].split()), int(r["sent"]), int(r["received"])))
    if view == "shortest":
        for t, v in rounds.items():
            best = {}
            for b in sorted(v, key=lambda b: (len(b[1]), b[1])):
                best.setdefault((b[0], b[1][-1]), b)
            rounds[t] = list(best.values())
    return {t: [(a, p[1:-1], n, k) for a, p, n, k in v] for t, v in sorted(rounds.items())}


class Counted(Ledger):
    """The same rule with equal failures counted once, for long records."""
    def add(self, who, path, good, bad):
        for a in path:
            self.good[a][who] += good
            if bad:
                box = self.bad[a]
                box[who] = box.get(who) or Counter()
                box[who][frozenset(path)] += bad

    def wealth(self, x, without=frozenset()):
        good, bad, logs = self.good.get(x, {}), self.bad.get(x, {}), []
        for r in good.keys() | bad.keys():
            n, b = good.get(r, 0), sum(c for s, c in bad.get(r, {}).items() if without.isdisjoint(s))
            logs.append(_mean_exp([b * u + n * v for u, v in zip(self.win, self.lose)]))
        logs = sorted(logs, reverse=True)[self.liars:]
        return _mean_exp([sum(_log_mix(w, z) for z in logs) for w in (0.5, 0.1, 0.02)]) if logs else 0.0


def judge(rounds, judged, attacker=None, drop=0.0, start=0, seed=0):
    """rule -> {convicted AS: round}"""
    rng, out = random.Random(seed), {r: {} for r in RULES}
    books = {j: Counted(0.05, 0.05, 0, len(judged), j) for j in RULES[1:]}
    al, be = Counter(), Counter()
    for t, batches in rounds.items():
        for who, path, sent, back in batches:
            if attacker in path and t >= start:
                back -= sum(rng.random() < drop for _ in range(back))
            for a in path:
                al[a] += back
                be[a] += (sent - back) / len(path)
            for b in books.values():
                b.add(who, path, back, sent - back)
        for a in judged:
            if a not in out["now"] and al[a] + be[a] >= 20 and be[a] / (al[a] + be[a]) >= 0.2:
                out["now"][a] = t
        for j, b in books.items():
            # convicted ASes explain failures from then on; the attacker does not stop here, so its failures go on
            for a in [a for a in judged if a not in out[j] and b.guilty(a, set(out[j]))]:
                out[j][a] = t
    return out


def attack(job):
    view, x, drop, n, judged = job
    global _rounds
    try:
        rounds = _rounds[view]
    except (NameError, KeyError):
        _rounds = {v: load(v) for v in ("all", "shortest")}
        rounds = _rounds[view]
    times = list(rounds)
    start = random.Random(f"start-{n}").randint(times[0] + BEFORE, times[-1] - AFTER)
    part = {t: b for t, b in rounds.items() if start - BEFORE <= t < start + AFTER}
    got = judge(part, judged, x, drop, start, f"{x}-{drop}-{n}")
    return view, x, drop, n, {r: (None if x not in c else (c[x] - start + 1) / 2, sum(a != x for a in c)) for r, c in got.items()}


def run():
    views = {v: load(v) for v in ("all", "shortest")}
    crossed = Counter(a for b in views["all"].values() for _, p, _, _ in b for a in p)
    total = sum(map(len, views["all"].values()))
    judged = sorted(a for a, n in crossed.items() if n >= 0.01 * total)
    sent = sum(n for b in views["all"].values() for *_, n, _ in b)
    lost = sum(n - k for b in views["all"].values() for *_, n, k in b)
    print("# The conviction rules on real SCIONLab pings\n\nGenerated by experiments/scionlab.py. Plan: docs/PREREG_SCIONLAB.md. Paths and losses are real (arXiv 2509.04695), attackers are added.\n")
    print(f"{total} batches, {sent} pings, {lost / sent:.2%} lost, {len(judged)} judged ASes, {len(views['all'])} rounds.\n")
    worst = Counter()
    for v, r in views.items():
        for b in r.values():
            for _, _, n, k in b:
                worst[v, "batches with more than 5 % loss"] += (n - k) / n > 0.05
                worst[v, "batches without any answer"] += k == 0
                worst[v, "batches"] += 1
    print("| view | batches | more than 5 % lost | nothing answered |\n|---|---|---|---|")
    for v in views:
        print(f"| {v} | {worst[v, 'batches']} | {worst[v, 'batches with more than 5 % loss']} | {worst[v, 'batches without any answer']} |")
    print("\n## No attack: ASes convicted on the whole record (H-S1)\n\n| view | " + " | ".join("now" if r == "now" else f"certify J = {r}" for r in RULES) + " |\n|---|---|---|---|---|")
    for v, r in views.items():
        got = judge(r, judged)
        print(f"| {v} | " + " | ".join(", ".join(got[k]) or "none" for k in RULES) + " |")
    sys.stdout.flush()
    jobs = [(v, x, d, n, judged) for v in views for d in (0.8, 0.3) for x in judged for n in range(STARTS)]
    with ProcessPoolExecutor(2) as e:
        res = list(e.map(attack, jobs, chunksize=12))
    print("\n## One added attacker: share of runs in which it is convicted within 72 h, hours until then (median), runs with an honest AS convicted\n")
    print("| view | drop | rule | convicted | hours | false |\n|---|---|---|---|---|---|")
    for v in views:
        for d in (0.8, 0.3):
            for r in RULES:
                q = [g[r] for a, _, c, _, g in res if a == v and c == d]
                h = [t for t, _ in q if t is not None]
                print(f"| {v} | {d} | {'now' if r == 'now' else f'certify J = {r}'} | {len(h) / len(q):.2f} | {st.median(h) if h else float('nan'):.1f} | {sum(f > 0 for _, f in q)} of {len(q)} |")
    print("\n## By attacker: share of runs in which it is convicted, drop 0.8\n\n| AS | share of batches that cross it | " + " | ".join(f"{v}, {'now' if r == 'now' else f'J = {r}'}" for v in views for r in RULES) + " |\n|---|---|" + "---|" * 8)
    for x in judged:
        print(f"| {x} | {crossed[x] / total:.2f} | " + " | ".join(f"{st.mean(g[r][0] is not None for a, y, c, _, g in res if (a, y, c) == (v, x, 0.8)):.2f}" for v in views for r in RULES) + " |")
    by = {(a, x, n): g[1][0] is not None for a, x, c, n, g in res if c == 0.8}
    diff = [st.mean(by["shortest", x, n] - by["all", x, n] for x in judged) for n in range(STARTS)]
    print(f"\nH-S3: certify J = 1, drop 0.8, convicted, shortest - all, mean over ASes, {STARTS} starts: {st.mean(diff):+.3f}, p = {signflip_p(diff):.4f}")
    print("\n## How often the shortest path on offer changes\n\n| vantage point, destination | rounds | changed since the last round | share of rounds on the most frequent one |\n|---|---|---|---|")
    last, seen, moved = {}, defaultdict(Counter), Counter()
    with gzip.open(OFFERED, "rt", newline="", encoding="utf8") as f:
        for r in csv.DictReader(f):  # in order of time; a path is its ASes and interfaces
            k = r["vantage"], r["path"].split()[-1].split("#")[0]
            moved[k] += last.get(k, r["path"]) != r["path"]
            last[k] = r["path"]
            seen[k][r["path"]] += 1
    for k, c in seen.items():
        if c.total() >= 100:
            print(f"| {k[0]}, {k[1]} | {c.total()} | {moved[k] / c.total():.3f} | {max(c.values()) / c.total():.2f} |")


def apart():
    """Which ASes cannot be told apart (Proposition 20): the smallest set of other ASes that is on every path through x."""
    views = {v: {frozenset(p) for b in load(v).values() for _, p, _, _ in b} for v in ("all", "shortest")}
    crossed = Counter(a for b in load("all").values() for _, p, _, _ in b for a in p)
    total = sum(len(b) for b in load("all").values())
    print("\n## How many other ASes cover all paths through an AS (if J is at least this, no rule with the guarantee can convict it)\n\n| AS | all | shortest |\n|---|---|---|")
    for x in sorted(a for a, n in crossed.items() if n >= 0.01 * total):
        out = []
        for v, paths in views.items():
            others = [p - {x} for p in paths if x in p]
            ases = sorted(set().union(*others))
            k = next((k for k in range(4) if any(all(p & set(c) for p in others) for c in combinations(ases, k))), None)
            out.append("not crossed" if not others else "over 3" if k is None else str(k))
        print(f"| {x} | " + " | ".join(out) + " |")


if __name__ == "__main__":
    {"extract": lambda: extract(sys.argv[2]), "run": run, "apart": apart}[sys.argv[1]]()
