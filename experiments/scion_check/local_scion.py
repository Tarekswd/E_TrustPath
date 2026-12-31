"""What does an on-path AS see in real SCION software? (docs/PREREG_LEAKS.md, SCION check). Linux, no root.

    python3 experiments/scion_check/local_scion.py <dir with scion, scion-pki, scion-router, scion-control, scion-daemon, scion-dispatcher> <work dir>

Five ASes on 127.0.0.0/8: core 110, transit X = 111 and Y = 112, leaf S = 113 and leaf D = 114, both leaves customers of X and Y.
A relay sits on each of the two links of S, reads the plaintext SCION header of what passes, and can drop packets of chosen sources.
"""
import json
import re
import select
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

BIN, W = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
IA = {n: f"1-ff00:0:{n}" for n in (110, 111, 112, 113, 114)}
# (upper AS, its interface, lower AS, its interface); links of S (113) run through a relay
LINKS = [(110, 1, 111, 1), (110, 2, 112, 1), (111, 2, 113, 1), (112, 2, 113, 2), (111, 3, 114, 1), (112, 3, 114, 2)]
RELAYED = {(111, 113): 1, (112, 113): 2}


def ip(n, k):
    return f"127.0.{n}.{k}"


def config():
    W.mkdir(parents=True)
    topo = "ASes:\n" + "".join(f'  "{ia}": {{' + ("core: true, voting: true, authoritative: true, issuing: true" if n == 110 else
                                                    f'cert_issuer: "{IA[110]}"') + "}\n" for n, ia in IA.items())
    (W / "t.topo").write_text(topo)
    subprocess.run([BIN / "scion-pki", "testcrypto", "-t", W / "t.topo", "-o", W / "gen"], check=True, capture_output=True)
    trc = next((W / "gen").rglob("*.trc"))
    for n, ia in IA.items():
        d = W / "gen" / f"ASff00_0_{n}"
        (d / "certs").mkdir(exist_ok=True)
        (d / "certs" / trc.name).write_bytes(trc.read_bytes())
        (d / "keys").mkdir(exist_ok=True)
        for k in (0, 1):
            (d / "keys" / f"master{k}.key").write_text("MDEyMzQ1Njc4OWFiY2RlZg==")  # local test only, protects nothing
        ifs = {}
        for up, ui, lo, li in LINKS:
            if n not in (up, lo):
                continue
            me, mi, other, oi, rel = (up, ui, lo, li, "CHILD") if n == up else (lo, li, up, ui, "PARENT")
            r = RELAYED.get((up, lo))
            remote = f"{ip(other, 10 + oi)}:50000" if not r else f"127.0.{200 + r}.{1 if n == lo else 2}:50000"
            ifs[str(mi)] = {"underlay": {"local": f"{ip(me, 10 + mi)}:50000", "remote": remote}, "isd_as": IA[other], "link_to": rel, "mtu": 1472}
        cs = {"cs": {"addr": f"{ip(n, 1)}:31000"}}
        (d / "topology.json").write_text(json.dumps({
            "attributes": ["core"] if n == 110 else [], "isd_as": ia, "mtu": 1472, "dispatched_ports": "31000-32767",
            "control_service": cs, "discovery_service": cs, "border_routers": {"br": {"internal_addr": f"{ip(n, 2)}:30001", "interfaces": ifs}}}, indent=1))
        db = "".join(f'[{x}_db]\nconnection = "{d}/{x}.db"\n' for x in ("trust", "path", "beacon"))
        g = f'config_dir = "{d}"\n[log.console]\nlevel = "error"\n'
        (d / "cs.toml").write_text(f'[general]\nid = "cs"\n{g}{db}[beaconing]\norigination_interval = "2s"\npropagation_interval = "2s"\nregistration_interval = "2s"\n')
        (d / "br.toml").write_text(f'[general]\nid = "br"\n{g}[metrics]\nprometheus = "{ip(n, 2)}:30442"\n')
        (d / "sd.toml").write_text(f'[general]\nid = "sd"\n{g}[sd]\naddress = "{ip(n, 3)}:30255"\n'
                                   f'[trust_db]\nconnection = "{d}/sd_trust.db"\n[path_db]\nconnection = "{d}/sd_path.db"\n')
    (W / "disp.toml").write_text('[dispatcher]\nid = "disp"\nlocal_udp_forwarding = false\n[log.console]\nlevel = "error"\n')


class Relay(threading.Thread):
    """Forwards UDP between S's router and the transit AS's router; logs (time, direction, source AS) of data packets."""

    def __init__(self, transit, r, s_if, t_if):
        super().__init__(daemon=True)
        self.a, self.b = socket.socket(socket.AF_INET, socket.SOCK_DGRAM), socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.a.bind((f"127.0.{200 + r}.1", 50000))
        self.b.bind((f"127.0.{200 + r}.2", 50000))
        self.to_s, self.to_t = (ip(113, 10 + s_if), 50000), (ip(transit, 10 + t_if), 50000)
        self.seen, self.drop_from = [], set()

    def drops(self, src, host):
        return src in self.drop_from

    def run(self):
        while True:
            for s in select.select([self.a, self.b], [], [])[0]:
                pkt = s.recv(4096)
                out = s is self.a  # leaving S
                src = None
                if len(pkt) >= 36 and pkt[8] == 1:  # path type 1 = SCION path (not one-hop beacons, not BFD on empty paths)
                    isd, hi, lo = struct.unpack("!HHI", pkt[20:28])
                    dst = struct.unpack("!HHI", pkt[12:20])
                    src = f"{isd}-{hi:x}:{lo >> 16:x}:{lo & 0xffff:x}"
                    if out and pkt[4] in (17, 202) and dst[2] & 0xffff == 0x114:  # UDP or SCMP towards D
                        host = socket.inet_ntoa(pkt[32:36])
                        self.seen.append((time.time(), src, host))
                        if self.drops(src, host):
                            continue
                (self.b.sendto(pkt, self.to_t) if out else self.a.sendto(pkt, self.to_s))


def main():
    config()
    procs = []
    logs = open(W / "log.txt", "w")

    def start(name, toml):
        procs.append(subprocess.Popen([BIN / name, "--config", toml], stdout=logs, stderr=logs))
    relays = {n: Relay(n, r, 1 if n == 111 else 2, 2) for (n, _), r in RELAYED.items()}
    try:
        for r in relays.values():
            r.start()
        start("scion-dispatcher", W / "disp.toml")
        for n in IA:
            d = W / "gen" / f"ASff00_0_{n}"
            start("scion-router", d / "br.toml")
            start("scion-control", d / "cs.toml")
        start("scion-daemon", W / "gen" / "ASff00_0_113" / "sd.toml")
        sd, me = f"{ip(113, 3)}:30255", ip(113, 50)

        def cli(*a):
            p = subprocess.run([BIN / "scion", *a, "--sciond", sd, "--local", me], capture_output=True, text=True, timeout=60)
            return p.stdout + p.stderr
        paths, t0 = [], time.time()
        while time.time() - t0 < 60:
            time.sleep(3)
            out = cli("showpaths", IA[114], "--refresh", "--extended", "--no-probe")
            paths = re.findall(r"Hops: \[([^\]]+)\]", out)
            if len([p for p in paths if len(p.split(">")) == 3]) >= 2:
                break
        print(f"paths S -> D after {time.time() - t0:.0f} s:", *paths, sep="\n  ")
        if not paths:
            print(out)
            return 1

        def ping(via, n=10):
            for r in relays.values():
                r.seen.clear()
            seq = f"{IA[113]} {IA[via]} {IA[114]}"
            out = cli("ping", f"{IA[114]},{ip(114, 50)}", "-c", str(n), "--interval", "100ms", "--timeout", "500ms", "--sequence", seq)
            got = re.search(r"(\d+) packets transmitted, (\d+) received", out)
            return (f"{got[2]}/{got[1]} answered" if got else out[-300:]), {f"AS {k}": len(r.seen) for k, r in relays.items()}, {
                (s, h) for r in relays.values() for _, s, h in r.seen}
        print("1. path choice is visible to both transit ASes (packets of S towards D seen on each link):")
        for via in (111, 112):
            print(f"   S uses {via}:", *ping(via))
        print("2. an on-path AS can drop by source AS, read from the plaintext header, and S records it per path without help:")
        relays[111].drop_from = {IA[113]}
        for via in (111, 112):
            print(f"   {via}:", ping(via)[0])
        relays[111].drop_from = {IA[110]}
        print("   111 drops only another source:", ping(111)[0])
        return 0
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            p.wait(10)


if __name__ == "__main__":
    sys.exit(main())
