"""A TCP-like transport: three-way handshake, byte stream, cumulative ACKs, retransmission, fast retransmit, FIN close.

Deliberately small (no window scaling, no congestion control beyond a fixed window, no SACK, sequence numbers do not
wrap) but honest: a lost, reordered or duplicated packet never corrupts the stream, a dead peer ends in a timeout, a
closed port answers RST, and an ICMP unreachable fails the connect immediately.
"""
from __future__ import annotations

from typing import Callable, Optional

from .net import (ADMIN_PROHIBITED, HOST_UNREACH, NET_UNREACH, PORT_UNREACH, IcmpError, NetError, NoRoute,
                  Packet)
from .sim import Future

SYN, ACK, FIN, RST = "SYN", "ACK", "FIN", "RST"
CLOSED, LISTEN, SYN_SENT, SYN_RCVD, ESTABLISHED = "CLOSED", "LISTEN", "SYN_SENT", "SYN_RCVD", "ESTABLISHED"
FIN_WAIT_1, FIN_WAIT_2, CLOSE_WAIT, CLOSING, LAST_ACK, TIME_WAIT = (
    "FIN_WAIT_1", "FIN_WAIT_2", "CLOSE_WAIT", "CLOSING", "LAST_ACK", "TIME_WAIT")
HARD_ICMP = {NET_UNREACH, HOST_UNREACH, PORT_UNREACH, ADMIN_PROHIBITED}


class TcpError(NetError):
    pass


class ConnectionRefused(TcpError):
    pass


class ConnectionReset(TcpError):
    pass


class ConnectionTimeout(TcpError):
    pass


class Seg:
    __slots__ = ("seq", "data", "syn", "fin", "sent_at", "retx")

    def __init__(self, seq: int, data: bytes = b"", syn: bool = False, fin: bool = False):
        self.seq, self.data, self.syn, self.fin, self.sent_at, self.retx = seq, data, syn, fin, 0, 0

    @property
    def end(self) -> int:
        return self.seq + len(self.data) + (1 if self.syn else 0) + (1 if self.fin else 0)


class TcpConn:
    def __init__(self, stack: "TcpStack", laddr: str, lport: int, raddr: str, rport: int, state: str):
        self.stack, self.host = stack, stack.host
        self.laddr, self.lport, self.raddr, self.rport = laddr, lport, raddr, rport
        self.state = state
        self.iss = self.host.rng.randrange(1000, 2 ** 30)
        self.snd_una = self.snd_nxt = self.iss
        self.rcv_nxt = 0
        self.sendbuf = bytearray()
        self.inflight: list[Seg] = []
        self.ooo: dict[int, tuple[bytes, bool]] = {}
        self.fin_queued = self.fin_sent = self.peer_fin = False
        self.rto, self.srtt, self.retries, self.dupacks = stack.rto_init, None, 0, 0
        self.timer = None
        self.last_ack_sent = -1
        self.closed = False
        self.error: Optional[BaseException] = None
        self.on_connect: Optional[Callable[["TcpConn"], None]] = None
        self.on_data: Optional[Callable[[bytes], None]] = None
        self.on_eof: Optional[Callable[[], None]] = None
        self.on_close: Optional[Callable[[Optional[BaseException]], None]] = None
        self._accept: Optional[Callable[["TcpConn"], None]] = None
        self.stats = {"segments_tx": 0, "retransmits": 0, "fast_retransmits": 0, "bytes_tx": 0, "bytes_rx": 0,
                      "ooo_buffered": 0}

    # -- plumbing --------------------------------------------------------------------------------------------------
    @property
    def key(self) -> tuple:
        return (self.laddr, self.lport, self.raddr, self.rport)

    @property
    def peer(self) -> tuple[str, int]:
        return (self.raddr, self.rport)

    def _emit(self, flags: set, seq: int, data: bytes = b"") -> str:
        if ACK in flags:
            self.last_ack_sent = self.rcv_nxt
        return self.host.originate(Packet(src=self.laddr, dst=self.raddr, proto="tcp", sport=self.lport,
                                          dport=self.rport, flags=frozenset(flags), seq=seq,
                                          ack=self.rcv_nxt if ACK in flags else 0, payload=data))

    def _transmit(self, seg: Seg, retx: bool = False) -> str:
        flags = set()
        if seg.syn:
            flags.add(SYN)
        if seg.fin:
            flags.add(FIN)
        if not (seg.syn and self.state == SYN_SENT):
            flags.add(ACK)
        if retx:
            seg.retx += 1
            self.stats["retransmits"] += 1
        else:
            seg.sent_at = self.host.clock.now
        self.stats["segments_tx"] += 1
        self.stats["bytes_tx"] += len(seg.data)
        status = self._emit(flags, seg.seq, seg.data)
        self._arm()
        return status

    def _arm(self) -> None:
        if self.timer is None and self.inflight and not self.closed:
            self.timer = self.host.clock.schedule(self.rto, self._on_timeout)

    def _disarm(self) -> None:
        if self.timer is not None:
            self.timer.cancel()
            self.timer = None

    def _on_timeout(self) -> None:
        self.timer = None
        if self.closed or not self.inflight:
            return
        limit = self.stack.syn_retries if self.state in (SYN_SENT, SYN_RCVD) else self.stack.max_retries
        if self.retries >= limit:
            self._finish(ConnectionTimeout(f"{self.laddr}:{self.lport} -> {self.raddr}:{self.rport} timed out"))
            return
        self.retries += 1
        self.rto = min(self.rto * 2, self.stack.rto_max)
        for seg in self.inflight[: self.stack.cwnd]:
            self._transmit(seg, retx=True)

    # -- user api --------------------------------------------------------------------------------------------------
    def send(self, data: bytes) -> None:
        if self.closed or self.fin_queued or self.state not in (ESTABLISHED, CLOSE_WAIT, SYN_SENT, SYN_RCVD):
            raise TcpError(f"cannot send in state {self.state}")
        self.sendbuf += data
        self._pump()

    def close(self) -> None:
        """Orderly close: flush queued data, then FIN."""
        if self.closed or self.fin_queued:
            return
        if self.state in (SYN_SENT, SYN_RCVD):
            self._finish(None)
            return
        self.fin_queued = True
        self._pump()

    def reset(self) -> None:
        """Abortive close: RST and forget."""
        if self.closed:
            return
        if self.state not in (SYN_SENT, CLOSED):
            self._emit({RST, ACK}, self.snd_nxt)
        self._finish(None)

    def _pump(self) -> None:
        if self.state not in (ESTABLISHED, CLOSE_WAIT):
            return
        cap = self.stack.cwnd
        while self.sendbuf and len(self.inflight) < cap:
            chunk = bytes(self.sendbuf[: self.stack.mss])
            del self.sendbuf[: self.stack.mss]
            seg = Seg(self.snd_nxt, chunk)
            self.snd_nxt += len(chunk)
            self.inflight.append(seg)
            self._transmit(seg)
        if not self.sendbuf and self.fin_queued and not self.fin_sent and len(self.inflight) < cap + 1:
            seg = Seg(self.snd_nxt, b"", fin=True)
            self.snd_nxt += 1
            self.fin_sent = True
            self.state = FIN_WAIT_1 if self.state == ESTABLISHED else LAST_ACK
            self.inflight.append(seg)
            self._transmit(seg)

    # -- receive ---------------------------------------------------------------------------------------------------
    def rx(self, p: Packet) -> None:
        if self.closed:
            return
        f = p.flags
        if self.state == SYN_SENT:
            if RST in f:
                if ACK in f and p.ack == self.iss + 1:
                    self._finish(ConnectionRefused(f"{self.raddr}:{self.rport} refused the connection"))
                return
            if SYN in f and ACK in f and p.ack == self.iss + 1:
                self.rcv_nxt = p.seq + 1
                self._ack_progress(p.ack, pure=False)
                self.state = ESTABLISHED
                self._emit({ACK}, self.snd_nxt)
                if self.on_connect:
                    self.on_connect(self)
                self._pump()
            return
        if SYN in f:
            if self.state == SYN_RCVD and ACK not in f and self.inflight:
                self._transmit(self.inflight[0], retx=True)
            elif ACK in f:
                self._emit({ACK}, self.snd_nxt)
            return
        if RST in f:
            if p.seq == self.rcv_nxt or self.state == SYN_RCVD:
                self._finish(ConnectionReset(f"{self.raddr}:{self.rport} reset the connection"))
            return
        if ACK in f:
            self._ack_progress(p.ack, pure=not p.payload and FIN not in f)
            if self.closed:
                return
            if self.state == SYN_RCVD and not self.inflight and self.snd_una > self.iss:
                self.state = ESTABLISHED
                if self._accept:
                    self._accept(self)
                self._pump()
        if self.state in (SYN_RCVD, CLOSED):
            return
        if p.payload or FIN in f:
            self._rx_data(p)

    def _ack_progress(self, ack: int, pure: bool) -> None:
        if ack > self.snd_nxt:
            return
        if ack > self.snd_una:
            newly = [s for s in self.inflight if s.end <= ack]
            if newly and newly[0].retx == 0 and newly[0].sent_at:
                sample = max(1, self.host.clock.now - newly[0].sent_at)
                self.srtt = sample if self.srtt is None else (7 * self.srtt + sample) // 8
                self.rto = max(self.stack.rto_min, min(self.stack.rto_max, 3 * self.srtt + 20))
            self.inflight = [s for s in self.inflight if s.end > ack]
            self.snd_una, self.retries, self.dupacks = ack, 0, 0
            self._disarm()
            self._arm()
            self._after_acked()
            self._pump()
        elif ack == self.snd_una and self.inflight and pure:
            self.dupacks += 1
            if self.dupacks == 3:
                self.stats["fast_retransmits"] += 1
                self._transmit(self.inflight[0], retx=True)

    def _after_acked(self) -> None:
        if self.fin_sent and not self.inflight:
            if self.state == FIN_WAIT_1:
                self.state = TIME_WAIT if self.peer_fin else FIN_WAIT_2
            elif self.state == CLOSING:
                self.state = TIME_WAIT
            elif self.state == LAST_ACK:
                self._finish(None)
                return
            if self.state == TIME_WAIT:
                self._disarm()
                self.host.clock.schedule(self.stack.time_wait, self._finish, None)

    def _rx_data(self, p: Packet) -> None:
        if self.state not in (ESTABLISHED, FIN_WAIT_1, FIN_WAIT_2):
            self._emit({ACK}, self.snd_nxt)  # duplicate after we saw the peer's FIN
            return
        seq, data, fin = p.seq, p.payload, FIN in p.flags
        if seq > self.rcv_nxt:
            if len(self.ooo) < 64 and seq not in self.ooo:
                self.ooo[seq] = (data, fin)
                self.stats["ooo_buffered"] += 1
            self._emit({ACK}, self.snd_nxt)  # duplicate ACK tells the sender what we are missing
            return
        if fin and seq + len(data) < self.rcv_nxt:
            fin = False
        if seq < self.rcv_nxt:
            data = data[self.rcv_nxt - seq:]
        if not data and not fin:
            self._emit({ACK}, self.snd_nxt)
            return
        self._accept_in_order(data, fin)
        while not self.closed and self.rcv_nxt in self.ooo and not self.peer_fin:
            d, fl = self.ooo.pop(self.rcv_nxt)
            self._accept_in_order(d, fl)
        for s in [s for s in self.ooo if s < self.rcv_nxt]:
            del self.ooo[s]
        if not self.closed and self.last_ack_sent != self.rcv_nxt:
            self._emit({ACK}, self.snd_nxt)

    def _accept_in_order(self, data: bytes, fin: bool) -> None:
        if data:
            self.rcv_nxt += len(data)
            self.stats["bytes_rx"] += len(data)
        if fin:
            self.rcv_nxt += 1
            self.peer_fin = True
            if self.state == ESTABLISHED:
                self.state = CLOSE_WAIT
            elif self.state == FIN_WAIT_1:
                self.state = CLOSING
            elif self.state == FIN_WAIT_2:
                self.state = TIME_WAIT
                self.host.clock.schedule(self.stack.time_wait, self._finish, None)
        if data and self.on_data:
            self.on_data(data)
        if fin and self.on_eof and not self.closed:
            self.on_eof()

    # -- teardown --------------------------------------------------------------------------------------------------
    def _finish(self, error: Optional[BaseException]) -> None:
        if self.closed:
            return
        self.closed, self.error, self.state = True, error, CLOSED
        self._disarm()
        self.stack.forget(self)
        if self.on_close:
            self.on_close(error)


class Listener:
    def __init__(self, port: int, on_accept: Callable[[TcpConn], None], backlog: int):
        self.port, self.on_accept, self.backlog = port, on_accept, backlog


class TcpStack:
    def __init__(self, host, mss: int = 1000, cwnd: int = 8, rto_init: int = 250, rto_min: int = 60,
                 rto_max: int = 4000, max_retries: int = 7, syn_retries: int = 4, time_wait: int = 400):
        self.host = host
        self.mss, self.cwnd, self.rto_init, self.rto_min, self.rto_max = mss, cwnd, rto_init, rto_min, rto_max
        self.max_retries, self.syn_retries, self.time_wait = max_retries, syn_retries, time_wait
        self.conns: dict[tuple, TcpConn] = {}
        self.listeners: dict[int, Listener] = {}
        self.stats = {"resets_sent": 0, "syn_dropped": 0}

    def port_in_use(self, port: int) -> bool:
        return port in self.listeners or any(c.lport == port for c in self.conns.values())

    def listen(self, port: int, on_accept: Callable[[TcpConn], None], backlog: int = 32) -> Listener:
        if port in self.listeners:
            raise TcpError(f"tcp port {port} already listening on {self.host.name}")
        lis = Listener(port, on_accept, backlog)
        self.listeners[port] = lis
        return lis

    def unlisten(self, port: int) -> None:
        self.listeners.pop(port, None)

    def forget(self, conn: TcpConn) -> None:
        if self.conns.get(conn.key) is conn:
            del self.conns[conn.key]

    def connect(self, dst: str, dport: int, sport: Optional[int] = None) -> TcpConn:
        route = self.host.lookup(dst)
        if route is None:
            raise NoRoute(f"{self.host.name} has no route to {dst}")
        laddr = dst if self.host.owns(dst) else route.iface.ip
        conn = TcpConn(self, laddr, sport or self.host.ephemeral_port(), dst, dport, SYN_SENT)
        self.conns[conn.key] = conn
        seg = Seg(conn.iss, b"", syn=True)
        conn.snd_nxt = conn.iss + 1
        conn.inflight.append(seg)
        if conn._transmit(seg) == "no-host":  # nobody answers for that address on the local segment
            conn._disarm()
            self.forget(conn)
            raise IcmpError(HOST_UNREACH, laddr)
        return conn

    def connect_future(self, dst: str, dport: int) -> Future:
        f = Future()
        try:
            conn = self.connect(dst, dport)
        except NetError as e:
            f.set_error(e)
            return f
        conn.on_connect = lambda c: f.set_result(c)
        conn.on_close = lambda err: f.set_error(err or ConnectionReset("closed before connect"))
        return f

    def _rst_for(self, p: Packet) -> None:
        self.stats["resets_sent"] += 1
        if ACK in p.flags:
            pkt = Packet(src=p.dst, dst=p.src, proto="tcp", sport=p.dport, dport=p.sport, flags=frozenset({RST}), seq=p.ack)
        else:
            seg_len = len(p.payload) + (1 if SYN in p.flags else 0) + (1 if FIN in p.flags else 0)
            pkt = Packet(src=p.dst, dst=p.src, proto="tcp", sport=p.dport, dport=p.sport, flags=frozenset({RST, ACK}),
                         seq=0, ack=p.seq + seg_len)
        self.host.originate(pkt)

    def rx(self, p: Packet) -> None:
        conn = self.conns.get((p.dst, p.dport, p.src, p.sport))
        if conn is not None:
            conn.rx(p)
            return
        lis = self.listeners.get(p.dport)
        if lis and SYN in p.flags and ACK not in p.flags and RST not in p.flags:
            half = sum(1 for c in self.conns.values() if c.lport == p.dport and c.state == SYN_RCVD)
            if half >= lis.backlog:
                self.stats["syn_dropped"] += 1
                return
            c = TcpConn(self, p.dst, p.dport, p.src, p.sport, SYN_RCVD)
            c.rcv_nxt = p.seq + 1
            c._accept = lis.on_accept
            self.conns[c.key] = c
            seg = Seg(c.iss, b"", syn=True)
            c.snd_nxt = c.iss + 1
            c.inflight.append(seg)
            c._transmit(seg)
            return
        if RST not in p.flags:
            self._rst_for(p)

    def icmp_error(self, p: Packet) -> None:
        if p.icmp not in HARD_ICMP or not p.orig:
            return
        _, osrc, osport, odst, odport = p.orig
        conn = self.conns.get((osrc, osport, odst, odport))
        if conn is not None and conn.state in (SYN_SENT, SYN_RCVD):
            conn._finish(IcmpError(p.icmp, p.src))
