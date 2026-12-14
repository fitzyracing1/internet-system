"""Command line: run a goal on the simulated internet, or poke at the network itself.

Every command builds a fresh deterministic world (--seed, --loss) and runs entirely in memory.
"""
from __future__ import annotations

import argparse
import json
import sys
from typing import Optional

from .dns import DnsError
from .net import NetError
from .offline import offline_guard
from .sim import SimError
from .web import HttpClientError
from .world import World, build_world


def _world(a) -> World:
    return build_world(seed=a.seed, loss=a.loss)


def _resolve_ip(w: World, target: str) -> str:
    return w.inet.wait(w.laptop.resolve(target))


def cmd_run(a) -> int:
    w = _world(a)
    start = len(w.inet.trace)
    t0 = w.clock.now
    try:
        out = w.run(" ".join(a.goal))
    except (NetError, SimError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if a.json:
        print(json.dumps(out, indent=2, sort_keys=True))
        return 0 if out.get("ok") else 1
    print(f"goal:  {out['goal']}")
    print("plan:")
    for i, s in enumerate(out["plan"], 1):
        print(f"  {i}. {s['action']:<22} {s['description']}")
    print("output:")
    for line in out.get("output", "").splitlines() or ["(none)"]:
        print(f"  {line}")
    pk = sum(1 for e in w.inet.trace[start:] if e[1] == "tx")
    print(f"network: {pk} packets over {w.clock.now - t0} ms of virtual time; "
          f"{w.resolver.stats['upstream_queries']} upstream DNS queries; {w.bus.stats['requests']} requests through the bus")
    if a.trace:
        print(w.inet.format_trace(limit=a.trace))
    if not out.get("ok"):
        print(f"failed: {out.get('error')}", file=sys.stderr)
        return 1
    return 0


def cmd_dig(a) -> int:
    w = _world(a)
    try:
        m = w.inet.wait(w.laptop.stub.query(a.name, a.type.upper()))
    except (NetError, SimError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    print(f";; {m.qname} {m.qtype}  rcode={m.rcode}  ra={m.ra}  upstream queries={w.resolver.stats['upstream_queries']}")
    for r in m.answers:
        print(f"{r.name}.\t{r.ttl}\tIN\t{r.type}\t{r.data}")
    return 0 if m.rcode == "NOERROR" else 1


def cmd_ping(a) -> int:
    w = _world(a)
    try:
        ip = _resolve_ip(w, a.host)
        r = w.inet.wait(w.laptop.ping(ip))
    except (NetError, SimError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    print(f"reply from {r.src}: time={r.rtt}ms ttl={r.ttl}")
    return 0


def cmd_traceroute(a) -> int:
    w = _world(a)
    try:
        ip = _resolve_ip(w, a.host)
        hops = w.inet.wait(w.laptop.traceroute(ip))
    except (NetError, SimError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    print(f"traceroute to {a.host} ({ip}) from {w.laptop.name} ({w.laptop.ip})")
    for h in hops:
        print(f" {h.ttl:>2}  {h.ip or '*':<16} {'' if h.rtt is None else str(h.rtt) + ' ms'}")
    return 0 if hops and hops[-1].reached else 1


def cmd_get(a) -> int:
    w = _world(a)
    try:
        r = w.get(a.url)
    except (NetError, SimError, HttpClientError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    for h in r.history:
        print(f"{h.status} {h.headers.get('location')}")
    print(f"HTTP {r.status} {r.url}  ({r.elapsed_ms} ms)")
    for k, v in r.headers.items():
        print(f"{k}: {v}")
    print()
    print(r.text())
    return 0 if r.ok else 1


def cmd_topology(a) -> int:
    w = _world(a)
    print("segments:")
    for s in w.inet.segments.values():
        who = ", ".join(f"{i.node.name}={i.ip}" for i in s.ifaces.values())
        print(f"  {s.name:<11} {str(s.network):<17} {s.latency:>2} ms  {'' if s.advertise else '(private, NAT) '}{who}")
    print("routes:")
    for n in w.inet.nodes.values():
        if hasattr(n, "acl"):
            for r in sorted(n.routes, key=lambda r: str(r.network)):
                print(f"  {n.name:<8} {str(r.network):<18} via {r.via or 'connected':<13} metric {r.metric}")
    return 0


def cmd_demo(a) -> int:
    from .demo import main as demo_main
    return demo_main(["--outdir", a.outdir] if a.outdir else [])


def main(argv: Optional[list[str]] = None) -> int:
    raw = sys.argv[1:] if argv is None else list(argv)
    if raw and raw[0] == "quno":
        # The Quno buyer client talks to the REAL internet (and can spend real USDC), so it
        # runs outside the offline guard and is imported only on this command.
        from .quno.cli import main as quno_main
        return quno_main(raw[1:])
    ap = argparse.ArgumentParser(prog="internet-system", description=__doc__)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--loss", type=float, default=0.0, help="packet loss probability on the core links (0..1)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("run", help="run a goal through planner -> bus -> memory/io")
    p.add_argument("goal", nargs="+")
    p.add_argument("--json", action="store_true")
    p.add_argument("--trace", type=int, default=0, metavar="N", help="also print the first N packets")
    p.set_defaults(fn=cmd_run)
    p = sub.add_parser("dig", help="resolve a name through the simulated DNS")
    p.add_argument("name")
    p.add_argument("type", nargs="?", default="A")
    p.set_defaults(fn=cmd_dig)
    p = sub.add_parser("ping")
    p.add_argument("host")
    p.set_defaults(fn=cmd_ping)
    p = sub.add_parser("traceroute")
    p.add_argument("host")
    p.set_defaults(fn=cmd_traceroute)
    p = sub.add_parser("get", help="HTTP GET from the laptop")
    p.add_argument("url")
    p.set_defaults(fn=cmd_get)
    p = sub.add_parser("topology")
    p.set_defaults(fn=cmd_topology)
    sub.add_parser("quno", help="REAL network: Quno buyer client (discover/match/quote/buy/stats); see README")
    p = sub.add_parser("demo")
    p.add_argument("--outdir")
    p.set_defaults(fn=cmd_demo)
    a = ap.parse_args(argv)
    if not 0.0 <= a.loss <= 1.0:
        ap.error("--loss must be between 0 and 1")
    try:
        with offline_guard():
            return a.fn(a)
    except DnsError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
