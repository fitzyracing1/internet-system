# internet-system

A real, working **System on an Agent whose parts live on the internet**. The planner, the memory, the connectors and the
bus are four services on four hosts of a simulated internet. They find each other with DNS, reach each other through
routers (one of them a NAT, one of them a firewall), hold TCP-like connections open, and talk plain HTTP/1.1. There is no
shortcut: every step of every goal is packets on a wire you can read.

Everything is **simulated, offline and deterministic**. No real socket is ever opened (the tests and the demo run inside a
guard that makes any real network call raise), there are no secrets, no keys and no wallets, and the same seed gives a
byte-identical packet trace. Pure Python 3.10+ standard library, no dependencies at all.

It is the next one in the series: [system-on-an-agent](https://github.com/fitzyracing1/system-on-an-agent) (a system in
an agent), header-system (a system in HTTP header lines), wifi-system (a system in raw 802.11 frames), door (a system on a
radio wave), ai-system. This one lives on the network itself.

```
   home LAN (private, NAT)                ISP                 two backbone paths           datacenter (firewall)
  ┌─────────┐ ┌───────┐        ┌────────┐  ┌────────┐      ┌────────┐     ┌────────┐      ┌───────────────────────────────┐
  │ laptop  │ │ phone │        │resolver│  │        │──────│ core-a │─────│        │──┬── │ front: bus .10  planner .11   │
  │.1.10    │ │.1.11  │        │ .53    │  │ isp-r  │      └───┬────┘     │  dc-r  │  │   │        shop .12               │
  └────┬────┘ └───┬───┘        └───┬────┘  │        │      ┌───┴────┐     │        │──┘   ├───────────────────────────────┤
       └────┬─────┘                └───────│        │──────│ core-b │─────│  ACL   │      │ back:  memory .130   io .131  │
         home-gw ──────── NAT ─────────────┴────────┘      └────────┘     └────────┘      └───────────────────────────────┘
                                                      dns: root .1  .net/.com .2  sys.net/shop.com .3
```

## System on an Agent, on the internet

| System on an Agent | System on the Internet | lives at |
| --- | --- | --- |
| Planner (the processor) | **planner service**: turns a goal into steps and runs them by calling the others | `planner.sys.net` |
| Memory + skills (storage) | **memory service**: facts, working memory, the skill library | `memory.sys.net` |
| Connectors (input / output) | **io service**: an echo connector and a file connector | `io.sys.net` |
| Bus / router | **the bus service plus the network itself** (DNS, routers, TCP). Every call goes through `bus.sys.net` | `bus.sys.net` |
| Add-on hooks (`before_step`, `after_step`) | **bus hooks** that run around every forwarded request and can veto or rewrite it | in the bus |

The planner understands the same goal forms as System on an Agent (`echo`, `remember`, `recall`, `read`, `write`,
`list skills`, `list connectors`, `run <skill>`, a bare skill name, steps joined with `then`), and it falls back to the
echo connector the same way. What changed is where the parts are. The planner never touches memory or a file: it sends
an HTTP request to the bus, and the bus (the only host the datacenter firewall lets in) forwards it to the right back end.

```
laptop ──HTTP──▶ planner ──HTTP──▶ bus ──HTTP──▶ memory       POST /memory/facts      remember
 192.168.1.10    203.0.113.11      203.0.113.10 ▶ io           PUT  /io/files/a/b.txt  write
 (behind NAT)                          ▲                       GET  /skills            list skills
                  every arrow is DNS lookup + TCP handshake + HTTP + routers + (maybe) loss
```

## What is simulated

| layer | what is there |
|---|---|
| virtual time | an event queue in integer milliseconds; time only moves when an event runs. Services are plain functions or generators that `yield` futures |
| links | segments with CIDR, latency, seeded jitter, seeded loss, MTU, up/down |
| IP | longest-prefix routing, TTL, ICMP (echo, time-exceeded, unreachable, admin-prohibited, frag-needed), ping, traceroute |
| routing | link-state style convergence (cheapest path by latency); re-run it after a failure and traffic moves to the other backbone path |
| firewall / NAT | ordered ACLs with ICMP rejection; port-address translation that also translates ICMP errors, so traceroute works through it |
| UDP | bind, send, request with retry |
| TCP | handshake, byte stream, cumulative ACKs, retransmission with backoff and RTT estimation, fast retransmit, out-of-order buffering, FIN close, RST, ICMP failures |
| DNS | root, TLD and authoritative servers, referrals with glue, glueless delegations, CNAME chains, NXDOMAIN vs NODATA, TTL and negative caching, retries; a recursive resolver and a stub |
| HTTP/1.1 | strict incremental parser (Content-Length, chunked, pipelining, smuggling guards, size limits), keep-alive server, router, client with DNS and redirects |

Client, resolver, name servers, bus, planner, memory, io and a plain web server (`shop.com`) all run on this.

## How it works

**Time.** `Clock` is a heap of `(time, order, callback)`. `inet.wait(future)` pops events until the future resolves, so a
60 KB upload across 4 routers and 3 TCP connections takes a few milliseconds of real time and some hundreds of virtual
milliseconds. A service that needs to call another one is a generator: `resp = yield client.get(url)`.

**Naming.** A client resolves `planner.sys.net` by asking the ISP's recursive resolver, which walks root → `.net` →
`sys.net`, caches the answer (and the delegation, so the next name in the zone costs one query), and answers with the
CNAME chain it followed. `www.shop.com` is delegated to a name server *outside* `.com` with no glue, so the resolver has
to look that name server up first. DNS messages are compact JSON in UDP datagrams (not the RFC 1035 wire format) so a
trace stays readable.

**Routing.** `Internet.converge()` computes each router's routes from the live topology and gives hosts a default gateway.
The home LAN is private and not advertised: the core has no route to `192.168.1.0/24`. The home gateway hides the LAN behind
`198.51.100.2`; the planner only ever sees that address.

**The firewall.** The datacenter router admits TCP to the back-end subnet only from the bus. The laptop, and even the planner's own
host, get an ICMP *administratively prohibited* if they try to reach memory or io directly. The bus is the only way in.

**Transport.** TCP segments are at most 1000 bytes, eight in flight. A lost segment is retransmitted after a measured timeout
(doubling each time) or sooner after three duplicate ACKs; a dead path ends in a timeout after exactly 250 + 500 + 1000 + 2000 + 4000 ms for a
connect, or an immediate error when a router answers with ICMP.

**The bus.** Longest-prefix routing on path boundaries (`/memory`, `/skills`, `/io`), prefix stripping where configured,
the raw percent-encoded path forwarded untouched, hop-by-hop headers dropped, `Via` and `X-Forwarded-For` added, loop detection
(508), 502 for a dead upstream, 504 for a silent one, per-route stats at `/bus/stats`. Hooks implement `before(req, route)`
(may answer instead of forwarding) and `after(req, resp, route)` (may replace the answer).

## What the network does to the system, and what the system does back

| the network or a service... | result |
|---|---|
| drops 5-10% of packets on every core link | TCP retransmits, DNS retries; every goal still finishes with the right output |
| reorders and delays packets (jitter) | out-of-order segments are buffered and delivered in order |
| duplicates every packet | duplicates are discarded; the stream is intact |
| loses one backbone link | routers reconverge; traffic takes the other path; a goal in flight afterwards works |
| loses both datacenter links | clients fail fast with *net-unreachable*, nothing hangs |
| silently black-holes a link | SYNs are retried with backoff, then `ConnectionTimeout` |
| kills the resolver | lookups time out cleanly; cached names keep working; recovery is immediate |
| kills a back-end host | the bus answers 502/504, the planner reports a failed step and stops the plan; it recovers when the host returns |
| a client opens the back end directly | firewall: ICMP admin-prohibited |
| a path-traversal file name (`../`, `//`, `%2e%2e`) | refused by the file connector (400); the bus never decodes it first |
| a request that already passed the bus | 508 loop detected |
| Content-Length with Transfer-Encoding, garbage, huge bodies | 400 / 413 and the server keeps serving |
| an `https://` URL | refused: no TLS is simulated, nothing is silently downgraded |

`tests/test_world.py` and the demo exercise each of these end to end.

## Honest limits

* **It is a model.** Timings, queues and loss are plausible, not measured against real routers. TCP has a fixed window (no slow start or
  congestion control, no SACK, no window scaling, sequence numbers never wrap). There is no IPv6, no multicast, no fragmentation
  (an oversized packet is dropped with ICMP frag-needed), no BGP (one link-state domain), no DNSSEC and no TLS.
* **DNS is not RFC 1035 on the wire.** Same behaviour, readable JSON encoding.
* **Not confidential or authenticated.** Plain HTTP; there is nothing here to protect, because it is a closed simulation with no secrets.
  If you point real services at the same design, add TLS and authentication.
* **State is in memory.** Facts and files live in the service objects for the life of the world; nothing is persisted.
* **The planner is rule-based.** Like System on an Agent's default planner: deterministic, no language model.
* **One thread, cooperative.** Concurrency is many futures interleaved by the event loop, not parallelism.
* A node that is "down" behaves like an unplugged neighbour: the router that would have delivered to it answers host-unreachable.
  Use loss=1.0 on a segment for a true black hole.

## Quick start

```
python3 -m unittest -q                  # or: python3 -m pytest -q   (pytest is optional)
python3 demo.py                         # 55 numbered checks, writes artifacts/wire_sample.txt
```

### Library

```python
from internet_system.world import build_world

w = build_world(seed=1, loss=0.02)             # the whole internet, 2% loss on the core links
out = w.run("remember the sky is blue then recall sky")
out["output"]                                  # 'remembered #1: the sky is blue\nthe sky is blue'
w.get("http://planner.sys.net/status").json()  # all four parts, asked over the network
w.fail("core-a-dc")                            # cut a backbone link; routes reconverge
w.run("echo still here")["output"]             # 'still here', now over the other path
w.inet.format_trace(limit=10)                  # tcpdump-style lines for what just happened
```

### CLI

```
python3 -m internet_system run "echo hello then remember the sky is blue then recall sky"
python3 -m internet_system run --json "write hi to notes/a.txt then read notes/a.txt"
python3 -m internet_system --loss 0.05 --seed 7 run "reverse stressed"      # lossy network, same answer
python3 -m internet_system run --trace 20 "echo hi"                         # first 20 packets
python3 -m internet_system dig agent.sys.net                                # CNAME chain through root, .net, sys.net
python3 -m internet_system ping planner.sys.net
python3 -m internet_system traceroute planner.sys.net                       # through the NAT, 4 routers
python3 -m internet_system get http://shop.com/                             # follows the redirect to www.shop.com
python3 -m internet_system topology
python3 -m internet_system demo [--outdir DIR]
```

## Layout

```
internet_system/sim.py        virtual clock, futures, generator tasks
internet_system/net.py        packets, segments, hosts, routers (forwarding, ACL, NAT), ICMP, ping/traceroute, topology + convergence
internet_system/tcp.py        TCP-like transport
internet_system/dns.py        zones, authoritative server, recursive resolver, stub
internet_system/web.py        HTTP/1.1 parser, server, router, client
internet_system/services.py   planner, bus (+ hooks), memory + skills, io, static site
internet_system/world.py      the standard topology and build_world()
internet_system/offline.py    guard that makes any real socket call raise
internet_system/cli.py demo.py
tests/                        unittest suite (also runs under pytest)
```

## Tests

408 tests (`python3 -m unittest` or `pytest`): the event loop and futures; packet, segment, routing, ICMP, ACL, NAT and
convergence behaviour; TCP under loss, jitter, duplication and reordering (integrity checked byte for byte, several seeds), handshakes,
refusals, resets, timeouts and closes; DNS zone files, wire messages, every authoritative answer type, referrals, glueless
delegation, caching, TTL expiry, CNAME loops and lossy retries; the HTTP parser (every split point, one byte at a time, smuggling and
size limits), server, router and client (redirects, timeouts, keep-alive, pipelining); each service; the bus and its hooks;
the whole world (firewall, NAT, failover, partitions, black holes, 12 concurrent clients, big files, determinism); the CLI;
static checks that no module imports real networking, anything outside the standard library, or anything secret-shaped; and the
demo itself.

## License

MIT, same as the siblings that carry one (system-on-an-agent, header-system).
