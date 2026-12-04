"""Core data models for NetWatch.

All models are plain dataclasses that carry *metadata only*. Packet payloads are
never stored; the most NetWatch keeps from application data is a DNS query name,
which is needed for DNS anomaly detection.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    """Ordered severity levels. Higher value means more severe."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str | int | Severity) -> Severity:
        """Parse a severity from a name (case-insensitive) or integer."""
        if isinstance(value, Severity):
            return value
        if isinstance(value, int):
            return cls(value)
        try:
            return cls[value.strip().upper()]
        except KeyError as exc:
            valid = ", ".join(s.name for s in cls)
            raise ValueError(f"Unknown severity {value!r}; expected one of: {valid}") from exc


class Confidence(IntEnum):
    """How strongly the evidence supports the inference (never 'confirmed')."""

    LOW = 0
    MEDIUM = 1
    HIGH = 2


# TCP flag bit masks (RFC 793 / RFC 3168).
TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10
TCP_URG = 0x20
TCP_ECE = 0x40
TCP_CWR = 0x80

_FLAG_LETTERS = (
    (TCP_FIN, "F"),
    (TCP_SYN, "S"),
    (TCP_RST, "R"),
    (TCP_PSH, "P"),
    (TCP_ACK, "A"),
    (TCP_URG, "U"),
    (TCP_ECE, "E"),
    (TCP_CWR, "C"),
)


def flags_to_str(flags: int | None) -> str:
    """Render TCP flag bits as a compact letter string, e.g. ``0x12 -> 'SA'``."""
    if flags is None:
        return ""
    return "".join(letter for bit, letter in _FLAG_LETTERS if flags & bit)


@dataclass(frozen=True, slots=True)
class PacketRecord:
    """Metadata extracted from a single packet. Contains no payload bytes."""

    index: int
    timestamp: float
    src_ip: str
    dst_ip: str
    protocol: str  # "TCP", "UDP", "ICMP" or "IP-<n>"
    length: int
    ip_version: int = 4
    src_port: int | None = None
    dst_port: int | None = None
    tcp_flags: int | None = None
    icmp_type: int | None = None
    icmp_code: int | None = None
    ttl: int | None = None
    dns_query: str | None = None
    dns_qtype: int | None = None
    dns_is_response: bool | None = None
    dns_rcode: int | None = None

    @property
    def is_syn(self) -> bool:
        """True for an initial SYN (SYN set, ACK clear)."""
        return self.tcp_flags is not None and bool(self.tcp_flags & TCP_SYN) and not (self.tcp_flags & TCP_ACK)

    @property
    def is_syn_ack(self) -> bool:
        """True for a SYN-ACK."""
        return self.tcp_flags is not None and bool(self.tcp_flags & TCP_SYN) and bool(self.tcp_flags & TCP_ACK)


@dataclass(frozen=True, slots=True)
class FlowKey:
    """Canonical bidirectional 5-tuple. ``(a_ip, a_port)`` is the initiator."""

    protocol: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int

    def __str__(self) -> str:
        return f"{self.protocol} {self.src_ip}:{self.src_port} -> {self.dst_ip}:{self.dst_port}"


@dataclass(slots=True)
class Flow:
    """An aggregated, bidirectional network conversation."""

    key: FlowKey
    start_time: float
    end_time: float
    packets_fwd: int = 0
    packets_rev: int = 0
    bytes_fwd: int = 0
    bytes_rev: int = 0
    syn_count: int = 0
    syn_ack_count: int = 0
    fin_count: int = 0
    rst_count: int = 0
    ack_only_count: int = 0
    first_flags: int | None = None  # TCP flags of the first packet seen
    tcp_state: str = "n/a"  # see flow_analyzer.classify_tcp_state

    @property
    def total_packets(self) -> int:
        """Packets in both directions."""
        return self.packets_fwd + self.packets_rev

    @property
    def total_bytes(self) -> int:
        """Bytes (on-wire frame lengths) in both directions."""
        return self.bytes_fwd + self.bytes_rev

    @property
    def duration(self) -> float:
        """Seconds between first and last packet."""
        return max(0.0, self.end_time - self.start_time)

    @property
    def avg_packet_size(self) -> float:
        """Mean frame length, 0.0 for an empty flow."""
        return self.total_bytes / self.total_packets if self.total_packets else 0.0

    def to_dict(self) -> dict[str, Any]:
        """JSON-serialisable representation."""
        return {
            "protocol": self.key.protocol,
            "src_ip": self.key.src_ip,
            "src_port": self.key.src_port,
            "dst_ip": self.key.dst_ip,
            "dst_port": self.key.dst_port,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "duration": round(self.duration, 6),
            "packets": self.total_packets,
            "packets_fwd": self.packets_fwd,
            "packets_rev": self.packets_rev,
            "bytes": self.total_bytes,
            "avg_packet_size": round(self.avg_packet_size, 2),
            "tcp_state": self.tcp_state,
            "first_flags": flags_to_str(self.first_flags),
        }


@dataclass(slots=True)
class HostStats:
    """Per-source-IP behaviour summary built from packets and flows."""

    ip: str
    packets_sent: int = 0
    bytes_sent: int = 0
    first_seen: float = 0.0
    last_seen: float = 0.0
    flows_initiated: int = 0
    unique_dst_ips: set[str] = field(default_factory=set)
    unique_dst_ports: set[int] = field(default_factory=set)
    syn_sent: int = 0
    syn_ack_received: int = 0
    dns_queries: int = 0

    @property
    def active_duration(self) -> float:
        """Seconds between first and last packet sent by this host."""
        return max(0.0, self.last_seen - self.first_seen)

    def to_dict(self) -> dict[str, Any]:
        """JSON-serialisable representation."""
        return {
            "ip": self.ip,
            "packets_sent": self.packets_sent,
            "bytes_sent": self.bytes_sent,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "flows_initiated": self.flows_initiated,
            "unique_dst_ips": len(self.unique_dst_ips),
            "unique_dst_ports": len(self.unique_dst_ports),
            "syn_sent": self.syn_sent,
            "syn_ack_received": self.syn_ack_received,
            "dns_queries": self.dns_queries,
        }


@dataclass(slots=True)
class Finding:
    """A single detection result.

    ``observed_facts`` lists measurable things that are true of the capture.
    ``inference`` is the *interpretation* of those facts and is always hedged:
    heuristic evidence alone never proves an attack.
    """

    rule_id: str
    rule_name: str
    severity: Severity
    confidence: Confidence
    source: str
    destination: str
    protocol: str
    ports: list[int]
    time_start: float
    time_end: float
    observed_facts: list[str]
    evidence: dict[str, Any]
    inference: str
    explanation: str
    recommended_action: str

    def to_dict(self) -> dict[str, Any]:
        """JSON-serialisable representation."""
        data = asdict(self)
        data["severity"] = self.severity.name
        data["confidence"] = self.confidence.name
        return data


@dataclass(slots=True)
class CaptureStats:
    """Counters gathered while reading and parsing a capture."""

    file_path: str = ""
    file_format: str = ""
    file_size: int = 0
    total_frames: int = 0
    parsed_packets: int = 0
    skipped_non_ip: int = 0
    malformed_packets: int = 0
    truncated: bool = False
    first_timestamp: float | None = None
    last_timestamp: float | None = None

    @property
    def duration(self) -> float:
        """Capture span in seconds."""
        if self.first_timestamp is None or self.last_timestamp is None:
            return 0.0
        return max(0.0, self.last_timestamp - self.first_timestamp)

    def to_dict(self) -> dict[str, Any]:
        """JSON-serialisable representation."""
        data = asdict(self)
        data["duration"] = round(self.duration, 6)
        return data
