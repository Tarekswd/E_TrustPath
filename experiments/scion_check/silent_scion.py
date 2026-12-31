"""Silent members on released SCION software, end to end (docs/PREREG_ADAPTIVE.md, "Real software"). Linux, no root.

    python3 experiments/scion_check/silent_scion.py <dir with the scion binaries> <new work dir> [seed=1]

The network of local_scion.py. 24 hosts in leaf S send echo requests to leaf D over transit AS X = 111 or Y = 112. The relay at X forwards everything for 4 rounds, then drops 80 % of the
packets of every host that it does not take for an observer. It takes a host for one if the host was missing at X in more than 30 % of the rounds since X first saw it.
6 hosts are silent members and 12 ordinary: both use their usual path, and the other one in 10 % of the rounds. 6 are active members: they use the path with the better record.
The records of silent and of active hosts are judged separately by the rule of the paper: failure share >= 0.2 after 20 packets. In the last rounds the ordinary hosts avoid what the silent ones convicted.
"""
import random
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

from local_scion import BIN, IA, RELAYED, W, Relay, config, ip

SEED = int(sys.argv[3]) if len(sys.argv) > 3 else 1
QUIET, ROUNDS, AFTER, PACKETS = 4, 16, 4, 3
X, Y = 111, 112


class Attacker(Relay):
    """Relay at X. Decides by source host, from nothing but the packets that pass."""

    def __init__(self, *a):
        super().__init__(*a)
        self.active, self.rng = False, random.Random(SEED)
        self.first, self.present, self.now = {}, {}, 0

    def drops(self, src, host):
        self.first.setdefault(host, self.now)
        self.present.setdefault(host, set()).add(self.now)
        since = self.now - self.first[host] + 1
        spared = 1 - len(self.present[host]) / since > 0.3
        return self.active and not spared and self.rng.random() < 0.8


def main():
    config()
    rng, procs, logs = random.Random(SEED), [], open(W / "log.txt", "w")
    names = [f"127.0.113.{100 + i}" for i in range(24)]
    roles = dict(zip(rng.sample(names, 24), ["silent"] * 6 + ["active"] * 6 + ["ordinary"] * 12))
    usual = {h: X if rng.random() < 2 / 3 else Y for h in names}
    own = {h: {X: [1, 1], Y: [1, 1]} for h in names}  # Beta record of each host per path
    pool = {r: {X: [0, 0], Y: [0, 0]} for r in ("silent", "active")}  # answered, lost
    got = {}  # (phase, role) -> answered, sent
    relays = {X: Attacker(X, RELAYED[(X, 113)], 1, 2), Y: Relay(Y, RELAYED[(Y, 113)], 2, 2)}
    convicted = {"silent": {}, "active": {}}

    def start(name, toml):
        procs.append(subprocess.Popen([BIN / name, "--config", toml], stdout=logs, stderr=logs))

    def ping(host, via):
        p = subprocess.run([BIN / "scion", "ping", f"{IA[114]},{ip(114, 50)}", "-c", str(PACKETS), "--interval", "50ms", "--timeout", "400ms", "--sequence",
                            f"{IA[113]} {IA[via]} {IA[114]}", "--sciond", f"{ip(113, 3)}:30255", "--local", host], capture_output=True, text=True, timeout=60)
        m = re.search(r"(\d+) packets transmitted, (\d+) received", p.stdout + p.stderr)
        if not m or int(m[1]) != PACKETS:
            raise RuntimeError((p.stdout + p.stderr)[-400:])
        return int(m[2])

    try:
        for r in relays.values():
            r.start()
        start("scion-dispatcher", W / "disp.toml")
        for n in IA:
            d = W / "gen" / f"ASff00_0_{n}"
            start("scion-router", d / "br.toml")
            start("scion-control", d / "cs.toml")
        start("scion-daemon", W / "gen" / "ASff00_0_113" / "sd.toml")
        t0 = time.time()
        while True:  # both paths up?
            time.sleep(3)
            try:
                if ping(names[0], X) == ping(names[0], Y) == PACKETS:
                    break
            except RuntimeError as e:
                if time.time() - t0 > 60:
                    raise SystemExit(f"no paths: {e}")
        relays[X].first.clear()
        relays[X].present.clear()
        print(f"seed {SEED}, paths after {time.time() - t0:.0f} s; usual path X for", {r: sum(usual[h] == X for h in names if roles[h] == r) for r in ("silent", "active", "ordinary")})
        with ThreadPoolExecutor(6) as ex:
            for rnd in range(ROUNDS + AFTER):
                relays[X].now, relays[X].active = rnd, rnd >= QUIET
                phase = "before" if rnd < QUIET else "attack" if rnd < ROUNDS else "after"
                via = {}
                for h in names:
                    other = {X: Y, Y: X}[usual[h]]
                    if roles[h] == "active":
                        via[h] = max((usual[h], other), key=lambda v: own[h][v][0] / sum(own[h][v]))
                    else:
                        via[h] = other if rng.random() < 0.1 else usual[h]
                    if phase == "after" and roles[h] == "ordinary" and via[h] in convicted["silent"]:
                        via[h] = Y if via[h] == X else X
                for h, ok in zip(names, ex.map(lambda h: ping(h, via[h]), names)):
                    g = got.setdefault((phase, roles[h]), [0, 0])
                    g[0] += ok
                    g[1] += PACKETS
                    own[h][via[h]][0] += ok
                    own[h][via[h]][1] += PACKETS - ok
                    if roles[h] in pool:
                        pool[roles[h]][via[h]][0] += ok
                        pool[roles[h]][via[h]][1] += PACKETS - ok
                for r, rec in pool.items():
                    for v, (a, b) in rec.items():
                        if a + b >= 20 and b / (a + b) >= 0.2:
                            convicted[r].setdefault(v, rnd)
        for phase in ("before", "attack", "after"):
            print(f"  {phase}: answered", {r: f"{got[(phase, r)][0]}/{got[(phase, r)][1]}" for r in ("silent", "active", "ordinary")})
        for r, rec in pool.items():
            print(f"  records of {r} hosts (answered, lost):", {f"AS {v}": tuple(c) for v, c in rec.items()}, "-> convicted (round):", {f"AS {v}": n for v, n in convicted[r].items()} or "nobody")
        return 0
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            p.wait(10)


if __name__ == "__main__":
    sys.exit(main())
