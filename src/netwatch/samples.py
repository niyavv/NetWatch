"""Deterministic synthetic traffic for tests, demos and documentation.

Everything here *constructs* packets in memory and writes them to a capture
file with Scapy's ``wrpcap`` / ``wrpcapng``. Nothing is ever sent on a network.
All addresses come from private (RFC 1918) or documentation (RFC 5737) ranges,
and DNS names use the reserved ``.test`` / ``.example`` TLDs.
"""

from __future__ import annotations

import logging
import random
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

from scapy.layers.dns import DNS, DNSQR, DNSRR  # noqa: E402
from scapy.layers.inet import ICMP, IP, TCP, UDP  # noqa: E402
from scapy.layers.l2 import ARP, Ether  # noqa: E402
from scapy.packet import Raw  # noqa: E402
from scapy.utils import wrpcap, wrpcapng  # noqa: E402

BASE_TIME = 1_767_225_600.0  # 2026-01-01T00:00:00Z
_MAC_A = "02:00:00:00:00:01"
_MAC_B = "02:00:00:00:00:02"


@dataclass
class TrafficBuilder:
    """Accumulates synthetic packets with explicit timestamps."""

    seed: int = 1337
    packets: list[Any] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.rng = random.Random(self.seed)

    # ------------------------------------------------------------------ primitives
    def add(self, pkt: Any, ts: float) -> Any:
        """Append a packet with timestamp ``ts`` (seconds since epoch)."""
        pkt.time = ts
        self.packets.append(pkt)
        return pkt

    def tcp(
        self,
        src: str,
        sport: int,
        dst: str,
        dport: int,
        flags: str,
        ts: float,
        payload: int = 0,
        seq: int = 1000,
        ack: int = 0,
    ) -> Any:
        """Add one TCP segment carrying ``payload`` zero bytes."""
        pkt = (
            Ether(src=_MAC_A, dst=_MAC_B)
            / IP(src=src, dst=dst, ttl=64)
            / TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack, window=64240)
        )
        if payload:
            pkt = pkt / Raw(b"\x00" * payload)
        return self.add(pkt, ts)

    def udp(self, src: str, sport: int, dst: str, dport: int, ts: float, payload: int = 0) -> Any:
        """Add one UDP datagram."""
        pkt = Ether(src=_MAC_A, dst=_MAC_B) / IP(src=src, dst=dst) / UDP(sport=sport, dport=dport)
        if payload:
            pkt = pkt / Raw(b"\x00" * payload)
        return self.add(pkt, ts)

    def icmp_echo(self, src: str, dst: str, ts: float, reply: bool = True) -> None:
        """Add an ICMP echo request and (optionally) its reply."""
        self.add(Ether() / IP(src=src, dst=dst) / ICMP(type=8, id=1, seq=1), ts)
        if reply:
            self.add(Ether() / IP(src=dst, dst=src) / ICMP(type=0, id=1, seq=1), ts + 0.001)

    # ------------------------------------------------------------------ composites
    def tcp_session(
        self,
        client: str,
        cport: int,
        server: str,
        sport: int,
        ts: float,
        out_bytes: int = 500,
        in_bytes: int = 5000,
        mss: int = 1400,
        gap: float = 0.002,
        close: str = "fin",
    ) -> float:
        """Add a full TCP conversation. Returns the timestamp of the last packet."""
        t = ts
        self.tcp(client, cport, server, sport, "S", t)
        t += gap
        self.tcp(server, sport, client, cport, "SA", t)
        t += gap
        self.tcp(client, cport, server, sport, "A", t)
        for direction, total in ((0, out_bytes), (1, in_bytes)):
            remaining = total
            while remaining > 0:
                chunk = min(mss, remaining)
                remaining -= chunk
                t += gap
                if direction == 0:
                    self.tcp(client, cport, server, sport, "PA", t, payload=chunk)
                else:
                    self.tcp(server, sport, client, cport, "PA", t, payload=chunk)
        t += gap
        if close == "fin":
            self.tcp(client, cport, server, sport, "FA", t)
            t += gap
            self.tcp(server, sport, client, cport, "FA", t)
            t += gap
            self.tcp(client, cport, server, sport, "A", t)
        elif close == "rst":
            self.tcp(client, cport, server, sport, "R", t)
        return t

    def dns_query(
        self,
        client: str,
        resolver: str,
        name: str,
        ts: float,
        qtype: str = "A",
        rcode: int = 0,
        answer: str | None = "192.0.2.10",
        respond: bool = True,
    ) -> None:
        """Add a DNS query and (optionally) its response."""
        qid = self.rng.randint(1, 65535)
        cport = self.rng.randint(49152, 65535)
        q = (
            Ether()
            / IP(src=client, dst=resolver)
            / UDP(sport=cport, dport=53)
            / DNS(id=qid, rd=1, qd=DNSQR(qname=name, qtype=qtype))
        )
        self.add(q, ts)
        if not respond:
            return
        an: list[Any] = []
        if rcode == 0 and answer is not None and qtype == "A":
            an = [DNSRR(rrname=name, type="A", rdata=answer, ttl=300)]
        elif rcode == 0 and qtype == "TXT":
            an = [DNSRR(rrname=name, type="TXT", rdata="ok", ttl=60)]
        r = (
            Ether()
            / IP(src=resolver, dst=client)
            / UDP(sport=53, dport=cport)
            / DNS(id=qid, qr=1, rd=1, ra=1, rcode=rcode, qd=[DNSQR(qname=name, qtype=qtype)], an=an)
        )
        self.add(r, ts + 0.01)

    def random_label(self, length: int, alphabet: str = "abcdefghijklmnopqrstuvwxyz234567") -> str:
        """Deterministic pseudo-random DNS label."""
        return "".join(self.rng.choice(alphabet) for _ in range(length))

    def write(self, path: str | Path, fmt: str = "pcap") -> Path:
        """Write all packets, sorted by time, as ``pcap`` or ``pcapng``."""
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        pkts = sorted(self.packets, key=lambda x: float(x.time))
        if fmt == "pcapng":
            wrpcapng(str(p), pkts)
        elif fmt == "pcap":
            wrpcap(str(p), pkts)
        else:
            raise ValueError(f"Unknown capture format {fmt!r}")
        return p


# ---------------------------------------------------------------------- scenarios
def add_benign_traffic(b: TrafficBuilder, t0: float = BASE_TIME, duration: float = 120.0) -> None:
    """Normal office-like traffic: web sessions, DNS lookups, pings."""
    clients = ["192.168.1.10", "192.168.1.11", "192.168.1.12"]
    servers = [("198.51.100.20", 443), ("198.51.100.21", 443), ("198.51.100.22", 80)]
    names = ["www.example.com", "mail.example.com", "intranet.corp.test", "updates.example.org", "cdn.example.net"]
    port = 50000
    t = t0
    while t < t0 + duration:
        c = b.rng.choice(clients)
        srv, sp = b.rng.choice(servers)
        b.dns_query(c, "192.168.1.1", b.rng.choice(names), t)
        port += 1
        b.tcp_session(
            c, port, srv, sp, t + 0.05, out_bytes=b.rng.randint(300, 1200), in_bytes=b.rng.randint(2000, 20000)
        )
        t += b.rng.uniform(1.0, 3.0)
    for i in range(5):
        b.icmp_echo("192.168.1.10", "192.168.1.1", t0 + 10 * i)


def add_port_scan(
    b: TrafficBuilder,
    scanner: str = "192.168.1.66",
    target: str = "192.168.1.20",
    t0: float = BASE_TIME + 20,
    ports: range = range(1, 301),
    open_ports: tuple[int, ...] = (22, 80, 443),
    interval: float = 0.03,
) -> None:
    """Vertical SYN scan: SYN to each port; RST from closed, SYN-ACK from open."""
    for i, port in enumerate(ports):
        t = t0 + i * interval
        sport = 40000 + i
        b.tcp(scanner, sport, target, port, "S", t)
        if port in open_ports:
            b.tcp(target, port, scanner, sport, "SA", t + 0.001)
            b.tcp(scanner, sport, target, port, "R", t + 0.002)
        else:
            b.tcp(target, port, scanner, sport, "RA", t + 0.001)


def add_host_sweep(
    b: TrafficBuilder, scanner: str = "192.168.1.66", port: int = 445, t0: float = BASE_TIME + 40, hosts: int = 60
) -> None:
    """Horizontal sweep: SYN to one port across many hosts, mostly unanswered."""
    for i in range(hosts):
        b.tcp(scanner, 41000 + i, f"192.168.1.{100 + i}", port, "S", t0 + i * 0.05)


def add_syn_flood(
    b: TrafficBuilder,
    target: str = "192.168.1.30",
    port: int = 80,
    t0: float = BASE_TIME + 60,
    count: int = 600,
    sources: int = 40,
) -> None:
    """Many unanswered SYNs from many (documentation-range) sources to one service."""
    for i in range(count):
        src = f"203.0.113.{1 + (i % sources)}"
        b.tcp(src, 1024 + i, target, port, "S", t0 + i * 0.005)


def add_dns_tunnel_like(
    b: TrafficBuilder, client: str = "192.168.1.77", t0: float = BASE_TIME + 30, count: int = 150
) -> None:
    """Many long, random-looking TXT queries under one base domain."""
    for i in range(count):
        label = b.random_label(40)
        b.dns_query(client, "192.168.1.1", f"{label}.{i:04d}.tunnel.exfil-demo.test", t0 + i * 0.2, qtype="TXT")


def add_dga_like(b: TrafficBuilder, client: str = "192.168.1.78", t0: float = BASE_TIME + 50, count: int = 40) -> None:
    """Random-looking domains that mostly fail with NXDOMAIN."""
    for i in range(count):
        name = b.random_label(18, "abcdefghijklmnopqrstuvwxyz0123456789") + ".example"
        b.dns_query(client, "192.168.1.1", name, t0 + i * 0.5, rcode=3 if i % 10 else 0)


def add_sensitive_ports(b: TrafficBuilder, t0: float = BASE_TIME + 70) -> None:
    """Telnet session inside the LAN and an outbound session to port 4444."""
    b.tcp_session("192.168.1.11", 51000, "192.168.1.40", 23, t0, out_bytes=200, in_bytes=800)
    b.tcp_session("192.168.1.50", 51001, "198.51.100.66", 4444, t0 + 5, out_bytes=4000, in_bytes=2000)
    b.tcp("192.168.1.12", 51002, "192.168.1.41", 3389, "S", t0 + 8)  # unanswered RDP attempt


def add_bulk_upload(
    b: TrafficBuilder,
    client: str = "192.168.1.90",
    server: str = "198.51.100.7",
    t0: float = BASE_TIME + 80,
    nbytes: int = 3_000_000,
) -> None:
    """One large outbound TLS-like transfer."""
    b.tcp_session(client, 52000, server, 443, t0, out_bytes=nbytes, in_bytes=3000, gap=0.008)


def add_malformed(b: TrafficBuilder, t0: float = BASE_TIME + 5) -> None:
    """A few broken packets and non-IP frames for robustness tests."""
    ip_tcp = IP(src="192.168.1.13", dst="192.168.1.1", proto=6) / Raw(b"\x01\x02\x03")
    b.add(Ether() / ip_tcp, t0)  # TCP declared, 3-byte header
    ip_udp = IP(src="192.168.1.13", dst="192.168.1.1", proto=17) / Raw(b"\x01")
    b.add(Ether() / ip_udp, t0 + 0.1)  # UDP declared, 1-byte header
    b.add(Ether() / Raw(b"\x45\x00\x00"), t0 + 0.2)  # EtherType IPv4, truncated header
    b.add(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(psrc="192.168.1.1", pdst="192.168.1.13"), t0 + 0.3)
    b.add(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(psrc="192.168.1.1", pdst="192.168.1.14"), t0 + 0.4)


def build_demo_capture(path: str | Path, fmt: str = "pcap", seed: int = 1337) -> Path:
    """Write the demo capture used by the README and end-to-end tests."""
    b = TrafficBuilder(seed=seed)
    add_benign_traffic(b)
    add_malformed(b)
    add_port_scan(b)
    add_host_sweep(b)
    add_dns_tunnel_like(b)
    add_dga_like(b)
    add_syn_flood(b)
    add_sensitive_ports(b)
    add_bulk_upload(b)
    return b.write(path, fmt=fmt)


def build_benign_capture(path: str | Path, fmt: str = "pcap", seed: int = 7) -> Path:
    """Write a capture of benign-looking traffic only (false-positive baseline)."""
    b = TrafficBuilder(seed=seed)
    add_benign_traffic(b, duration=300.0)
    return b.write(path, fmt=fmt)
