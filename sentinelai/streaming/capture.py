"""Live capture: real packets on a lab network -> flow records -> the same live pipeline.

replay.py replays recorded AIT flows. This module builds flow records from packets as they
arrive (scapy on an interface, or a saved .pcap), in the format FlowReplayer emits, so the
Detection Agent and every agent after it run unchanged.

Kept the same as the AIT records (Tstat), because the rules were tuned on them:
* one record per connection, both directions merged; src_ip is the client (who opened it);
* ``bytes`` is PAYLOAD in both directions, not whole packets. AIT scan records have a median
  of 0 bytes and 2 packets, so counting headers would shift every size feature;
* records are handed over in start-time order, which the past-only 5-minute windows need.

Different from AIT, on purpose: a record cannot wait for a long connection to end, because
every later record would wait behind it. A flow is exported when it finishes, or after
``max_wait_s`` with the totals so far (counted in ``stats["cut_at_max_wait"]``). So a long
connection has a shorter duration and fewer bytes here than Tstat would give it. The three
rules do not depend on that; Random Forest scores do, and are not validated on such traffic.

Only addresses, ports, flags, sizes and times are read. Payloads are never kept. IPv4 TCP and
UDP only; other packets, and multicast or broadcast ones, are counted and left out.
"""
from __future__ import annotations

import heapq
import ipaddress
import queue
import threading
import time
from collections import Counter
from typing import NamedTuple

from sentinelai.streaming.replay import ReplayEvent

DNS_PORT = 53
SYN, ACK, FIN, RST = 0x02, 0x10, 0x01, 0x04


class Packet(NamedTuple):
    ts: float            # seconds since the epoch
    src: str
    dst: str
    sport: int
    dport: int
    proto: str           # "TCP" or "UDP"
    payload: int         # transport payload bytes (no headers)
    flags: int = 0       # TCP flags


class _Flow:
    __slots__ = ("seq", "start", "last", "client", "server", "proto", "bytes", "packets", "sides", "fins",
                 "closed", "exported")

    def __init__(self, seq, ts, client, server, proto):
        self.seq, self.start, self.last = seq, ts, ts
        self.client, self.server, self.proto = client, server, proto
        self.bytes = self.packets = 0
        self.sides, self.fins = set(), set()
        self.closed = self.exported = False


class FlowAssembler:
    """Packets in, finished flow records out, in start-time order.

    max_wait_s: the longest a flow may stay open before it is exported as it is.
    quiet_s: an unanswered or one-sided flow is finished after this much silence.
    """

    def __init__(self, network: str, run_id: str, max_wait_s: float = 5.0, quiet_s: float = 2.0,
                 dns_quiet_s: float = 0.3, close_quiet_s: float = 0.1, forget_s: float = 60.0):
        if not 0 < quiet_s <= max_wait_s:
            raise ValueError("need 0 < quiet_s <= max_wait_s")
        self.network, self.run_id = network, run_id
        self.max_wait_s, self.quiet_s, self.forget_s = max_wait_s, quiet_s, forget_s
        self.dns_quiet_s, self.close_quiet_s = dns_quiet_s, close_quiet_s
        self.stats = Counter()
        self.answered: dict[str, bool] = {}   # flow_id -> packets seen in both directions
        self._table: dict[tuple, _Flow] = {}
        self._open: list[tuple[float, int, _Flow]] = []
        self._seq = 0
        self._watermark = float("-inf")      # start of the newest exported flow
        self._last_purge = float("-inf")

    @staticmethod
    def _key(p: Packet):
        a, b = (p.src, p.sport), (p.dst, p.dport)
        return (p.proto, *sorted((a, b)))

    @staticmethod
    def _roles(p: Packet):
        """(client, server). A SYN names the client; otherwise the lower well-known port serves."""
        a, b = (p.src, p.sport), (p.dst, p.dport)
        if p.proto == "TCP" and p.flags & SYN:
            return (b, a) if p.flags & ACK else (a, b)
        return (b, a) if p.sport < 1024 and p.sport < p.dport else (a, b)

    def add(self, p: Packet) -> None:
        self.stats["packets"] += 1
        key = self._key(p)
        flow = self._table.get(key)
        opening = p.proto == "TCP" and p.flags & SYN and not p.flags & ACK
        if flow is not None:
            from_client = (p.src, p.sport) == flow.client
            reused = (p.proto == "TCP" and opening and flow.closed) or (
                p.proto == "UDP" and flow.exported and from_client
                and (flow.server[1] == DNS_PORT or p.ts - flow.last >= self.forget_s))
            if reused:
                flow = None
        if flow is None:
            if p.proto == "TCP" and p.flags & RST:
                self.stats["stray_packets"] += 1       # the reset of a connection we never saw
                return
            start = p.ts
            if start < self._watermark:                # a late packet cannot start in the exported past
                start = self._watermark
                self.stats["late_starts_moved"] += 1
            flow = _Flow(self._seq, start, *self._roles(p), p.proto)
            self._seq += 1
            self._table[key] = flow
            heapq.heappush(self._open, (flow.start, flow.seq, flow))
            self.stats["flows_opened"] += 1
        flow.last = max(flow.last, p.ts)
        if flow.exported:
            self.stats["packets_after_export"] += 1
        flow.bytes += p.payload
        flow.packets += 1
        flow.sides.add(p.src)
        if p.proto == "TCP":
            if p.flags & FIN:
                flow.fins.add((p.src, p.sport))
            if p.flags & RST or len(flow.fins) == 2:
                flow.closed = True

    def _finished(self, flow: _Flow, now: float) -> bool:
        silent = now - flow.last
        if flow.closed:                                # after FINs, leave a moment for the last ACK
            return len(flow.fins) < 2 or silent >= self.close_quiet_s
        if flow.proto == "UDP" and flow.server[1] == DNS_PORT and len(flow.sides) == 2:
            return silent >= self.dns_quiet_s
        return (flow.proto == "UDP" or len(flow.sides) < 2) and silent >= self.quiet_s

    def _record(self, f: _Flow) -> dict:
        flow_id = f"f-{self.network}-live-{self.run_id}-{f.seq:07d}"
        self.answered[flow_id] = len(f.sides) == 2
        return {"flow_id": flow_id, "network": self.network,
                "start_ms": f.start * 1000.0, "end_ms": f.last * 1000.0,
                "src_ip": f.client[0], "dst_ip": f.server[0], "src_port": f.client[1], "dst_port": f.server[1],
                "bytes": f.bytes, "packets": f.packets, "protocol_name": f.proto}

    def due(self, now: float, flush: bool = False) -> list[dict]:
        """Flow records that are finished (or have waited max_wait_s), oldest start first."""
        out = []
        while self._open:
            flow = self._open[0][2]
            finished = self._finished(flow, now)
            if not (finished or flush or now - flow.start >= self.max_wait_s):
                break                                  # a newer flow must not overtake this one
            heapq.heappop(self._open)
            if not finished:
                self.stats["cut_at_end" if flush else "cut_at_max_wait"] += 1
            flow.exported = True
            self._watermark = max(self._watermark, flow.start)
            self.stats["flows_exported"] += 1
            out.append(self._record(flow))
        if now - self._last_purge >= self.forget_s:
            self._last_purge = now
            self._table = {k: f for k, f in self._table.items()
                           if not (f.exported and now - f.last >= self.forget_s)}
        return out


def packet_from_scapy(raw) -> Packet | str:
    """A Packet, or the reason the frame is left out. Header fields and lengths only."""
    from scapy.layers.inet import IP, TCP, UDP

    if IP not in raw:
        return "not_ipv4"
    ip = raw[IP]
    if ip.frag:
        return "ip_fragment"                           # later fragments carry no ports
    if TCP in ip:
        proto, layer, header = "TCP", ip[TCP], (ip[TCP].dataofs or 5) * 4
    elif UDP in ip:
        proto, layer, header = "UDP", ip[UDP], 8
    else:
        return "not_tcp_or_udp"
    dst = ipaddress.ip_address(ip.dst)
    if dst.is_multicast or ip.dst.endswith(".255"):
        return "multicast_or_broadcast"
    # ip.len, not the frame length: Ethernet pads short frames. A sending network card that
    # splits packets itself (TSO) can leave ip.len at 0; then the captured length is used.
    total = ip.len or len(ip)
    # A fragmented datagram's first fragment knows the whole size from the UDP header.
    payload = (layer.len or 8) - 8 if proto == "UDP" else total - (ip.ihl or 5) * 4 - header
    flags = int(layer.flags) if proto == "TCP" else 0
    return Packet(float(raw.time), ip.src, ip.dst, int(layer.sport), int(layer.dport), proto,
                  max(0, int(payload)), flags)


class CaptureSource:
    """Drop-in for FlowReplayer in LivePipeline, fed by real packets instead of a table.

    packets: an iterable of Packet (a saved capture, or a test), or None with ``iface`` set
    for live capture. In live mode batches() also yields empty lists while nothing is due, so
    the dashboard status stays fresh; it ends after ``duration_s`` or when stop() is called.
    """

    def __init__(self, network: str, *, packets=None, iface: str | None = None, bpf: str = "",
                 duration_s: float | None = None, max_wait_s: float = 5.0, clock=time.time, max_queue: int = 200_000):
        if (packets is None) == (iface is None):
            raise ValueError("give either packets or iface")
        self.iface, self.bpf, self.duration_s, self.clock = iface, bpf, duration_s, clock
        self._packets = packets
        run_id = time.strftime("%Y%m%dT%H%M%S", time.gmtime(clock()))
        self.assembler = FlowAssembler(network, run_id, max_wait_s=max_wait_s)
        self.flow_ids: set[str] = set()                # shared with the Reporting Agent, grows as flows arrive
        self.flows: list[dict] = []
        self.speed = 1.0
        self.first_event_ts = self.last_event_ts = None
        self._queue: queue.Queue = queue.Queue(maxsize=max_queue)
        self._stop = threading.Event()
        where = f"interface {iface}" if iface else "a saved capture file"
        self.kind = "capture"
        self.note = f"Real packets from {where}, turned into flows as they arrived (not an AIT replay)."

    def __len__(self) -> int:
        return len(self.flows)

    @property
    def stats(self) -> Counter:
        return self.assembler.stats

    @property
    def answered(self) -> dict[str, bool]:
        return self.assembler.answered

    def replay_clock(self, wall: float | None = None) -> float | None:
        if self.iface:
            return self.clock() if wall is None else wall
        return self.last_event_ts

    def stop(self) -> None:
        self._stop.set()

    def _events(self, records: list[dict], due_now: bool) -> list[ReplayEvent]:
        now = self.clock()
        events = []
        for r in records:
            ts = r["start_ms"] / 1000.0
            self.first_event_ts = ts if self.first_event_ts is None else self.first_event_ts
            self.last_event_ts = ts
            self.flow_ids.add(r["flow_id"])            # before any alert can cite it
            self.flows.append(r)
            # Live: the event is the packet's own time, so latency includes the wait for the flow to end.
            events.append(ReplayEvent(r, ts, now if due_now else ts, now))
        return events

    def _on_frame(self, raw) -> None:
        packet = packet_from_scapy(raw)
        if isinstance(packet, str):
            self.stats[f"left_out_{packet}"] += 1
            return
        try:
            self._queue.put_nowait(packet)
        except queue.Full:
            self.stats["dropped_queue_full"] += 1

    def _start_sniffer(self):
        import scapy.layers.inet  # noqa: F401  registers IP, TCP and UDP; without it every frame stays raw
        import scapy.layers.l2  # noqa: F401
        from scapy.config import conf
        from scapy.sendrecv import AsyncSniffer

        # The default 64 KB socket buffer lost packets of a 100-port nmap burst.
        conf.bufsize = max(conf.bufsize, 8 * 1024 * 1024)
        ready = threading.Event()
        sniffer = AsyncSniffer(iface=self.iface, filter=self.bpf or None, prn=self._on_frame, store=False,
                               started_callback=ready.set)
        sniffer.start()
        deadline = time.monotonic() + 10
        while not ready.wait(0.1):
            if not sniffer.thread.is_alive() or time.monotonic() > deadline:
                raise RuntimeError(f"capture on {self.iface!r} did not start: {getattr(sniffer, 'exception', None)}")
        return sniffer

    def batches(self):
        yield from (self._live() if self.iface else self._saved())

    def _saved(self):
        now = None
        for packet in self._packets:
            now = packet.ts if now is None else max(now, packet.ts)
            due = self.assembler.due(now)              # what had finished before this packet
            if due:
                yield self._events(due, due_now=True)
            self.assembler.add(packet)
            if self._stop.is_set():
                break
        if now is not None:
            rest = self.assembler.due(now, flush=True)
            if rest:
                yield self._events(rest, due_now=True)

    def _live(self):
        sniffer = self._start_sniffer()
        end = None if self.duration_s is None else time.monotonic() + self.duration_s
        try:
            while not self._stop.is_set() and (end is None or time.monotonic() < end):
                if not sniffer.thread.is_alive():
                    raise RuntimeError(f"capture stopped by itself: {getattr(sniffer, 'exception', None)}")
                self._take(timeout=0.1)
                yield self._events(self.assembler.due(self.clock()), due_now=False)
        finally:
            if sniffer.running:
                sniffer.stop()
        self._take(timeout=0)
        yield self._events(self.assembler.due(self.clock(), flush=True), due_now=False)

    def _take(self, timeout: float, limit: int = 5000) -> None:
        try:
            self.assembler.add(self._queue.get(timeout=timeout) if timeout else self._queue.get_nowait())
            for _ in range(limit):
                self.assembler.add(self._queue.get_nowait())
        except queue.Empty:
            pass


def read_pcap(path):
    """Packets of a saved .pcap / .pcapng, in file order (unusable frames are skipped)."""
    import scapy.layers.inet  # noqa: F401  registers IP, TCP and UDP
    import scapy.layers.l2  # noqa: F401
    from scapy.utils import PcapReader

    with PcapReader(str(path)) as reader:
        for raw in reader:
            packet = packet_from_scapy(raw)
            if not isinstance(packet, str):
                yield packet


def write_rules_only_bundle(path):
    """A model bundle whose forest slot is a constant 0: only the three rules can raise alerts.

    For demos on a machine without the trained model. The 0.0 shown as "RF score" is then a
    placeholder, not a prediction.
    """
    import numpy as np
    from sklearn.dummy import DummyClassifier

    from sentinelai.detection.data import FEATURE_COLUMNS
    from sentinelai.detection.rules import RULE_DEFINITIONS
    from sentinelai.detection.training import save_model_bundle

    model = DummyClassifier(strategy="constant", constant=0).fit(np.zeros((2, len(FEATURE_COLUMNS))), [0, 1])
    tuned = {r: float(d["threshold"]) for r, d in RULE_DEFINITIONS.items()}
    save_model_bundle(model, {"threshold": 0.5}, path, columns=FEATURE_COLUMNS, rule_thresholds=tuned)
    return path
