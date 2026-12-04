"""Metadata extraction from Scapy packets.

The parser turns a raw Scapy packet into a :class:`~netwatch.models.PacketRecord`
holding *only* header metadata. Payload bytes are discarded. The one piece of
application data kept is the DNS query name, because DNS anomaly detection
cannot work without it; it is sanitised and length-capped.

Packet classification:

* ``ok``        - an IPv4/IPv6 packet whose transport header (if any) decoded.
* ``non_ip``    - ARP, LLDP, STP and other frames without an IP layer. Counted,
  not analysed.
* ``malformed`` - an IP packet whose own header or declared transport header
  could not be decoded (truncated, bad header length, dissector error).
  Counted and excluded from flow analysis.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from enum import Enum
from typing import Any

logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

from scapy.layers.dns import DNS  # noqa: E402
from scapy.layers.inet import ICMP, IP, TCP, UDP  # noqa: E402
from scapy.layers.inet6 import IPv6  # noqa: E402

from netwatch.capture_reader import (  # noqa: E402
    DEFAULT_MAX_FILE_BYTES,
    DEFAULT_MAX_PACKETS,
    CaptureError,
    RawFrame,
    inspect_capture,
    iter_frames,
)
from netwatch.models import CaptureStats, PacketRecord  # noqa: E402

log = logging.getLogger(__name__)

MAX_DNS_NAME_LEN = 255
_PROTO_NAMES = {6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMPv6"}


class ParseStatus(Enum):
    """Outcome of parsing a single frame."""

    OK = "ok"
    NON_IP = "non_ip"
    MALFORMED = "malformed"


@dataclass(slots=True)
class ParseResult:
    """Result of parsing one frame."""

    status: ParseStatus
    record: PacketRecord | None = None
    reason: str = ""


def sanitize_dns_name(raw: Any) -> str | None:
    """Decode a DNS name to printable ASCII, strip the root dot, cap length.

    Non-printable bytes are replaced with ``?`` so the value is safe to print in
    a terminal or embed in HTML (HTML escaping is still applied by the reporter).
    """
    if raw is None:
        return None
    text = raw.decode("ascii", errors="replace") if isinstance(raw, bytes) else str(raw)
    text = "".join(ch if 32 < ord(ch) < 127 else "?" for ch in text)
    text = text.rstrip(".")
    if not text:
        return None
    return text[:MAX_DNS_NAME_LEN]


def _frame_length(pkt: Any) -> int:
    """Best-effort on-wire length without rebuilding malformed packets."""
    wirelen = getattr(pkt, "wirelen", None)
    if isinstance(wirelen, int) and wirelen > 0:
        return wirelen
    try:
        return len(pkt.original) if getattr(pkt, "original", None) else len(bytes(pkt))
    except Exception:  # noqa: BLE001 - malformed packets may fail to rebuild
        return 0


def _extract_dns(pkt: Any) -> tuple[str | None, int | None, bool | None, int | None]:
    """Return ``(qname, qtype, is_response, rcode)`` or all ``None``."""
    if not pkt.haslayer(DNS):
        return None, None, None, None
    dns = pkt.getlayer(DNS)
    qd = dns.qd
    # Scapy >= 2.6 stores questions in a list; older versions use a single packet.
    question: Any = (qd[0] if qd else None) if isinstance(qd, list) else qd
    qname = sanitize_dns_name(getattr(question, "qname", None)) if question is not None else None
    qtype = getattr(question, "qtype", None) if question is not None else None
    is_response = bool(dns.qr) if dns.qr is not None else None
    rcode = int(dns.rcode) if dns.rcode is not None else None
    return qname, (int(qtype) if qtype is not None else None), is_response, rcode


def parse_packet(frame: RawFrame) -> ParseResult:
    """Extract metadata from one frame. Never raises."""
    try:
        return _parse_packet(frame)
    except Exception as exc:  # noqa: BLE001 - untrusted input; contain everything
        log.debug("Frame %d could not be parsed: %s", frame.index, exc)
        return ParseResult(ParseStatus.MALFORMED, reason=f"dissector error: {type(exc).__name__}")


def _parse_packet(frame: RawFrame) -> ParseResult:
    pkt = frame.packet
    if pkt.haslayer(IP):
        ip = pkt.getlayer(IP)
        ip_version = 4
        proto_num = ip.proto
        ttl = ip.ttl
        if ip.ihl is not None and ip.ihl < 5:
            return ParseResult(ParseStatus.MALFORMED, reason="IPv4 header length < 20 bytes")
    elif pkt.haslayer(IPv6):
        ip = pkt.getlayer(IPv6)
        ip_version = 6
        proto_num = ip.nh
        ttl = ip.hlim
    else:
        return ParseResult(ParseStatus.NON_IP)

    src_ip, dst_ip = ip.src, ip.dst
    if not src_ip or not dst_ip or proto_num is None:
        return ParseResult(ParseStatus.MALFORMED, reason="missing IP address or protocol")

    protocol = _PROTO_NAMES.get(int(proto_num), f"IP-{int(proto_num)}")
    src_port = dst_port = tcp_flags = icmp_type = icmp_code = None

    if protocol == "TCP":
        tcp = ip.getlayer(TCP)
        if tcp is None or type(tcp) is not TCP:
            return ParseResult(ParseStatus.MALFORMED, reason="truncated TCP header")
        src_port, dst_port, tcp_flags = int(tcp.sport), int(tcp.dport), int(tcp.flags)
    elif protocol == "UDP":
        udp = ip.getlayer(UDP)
        if udp is None or type(udp) is not UDP:
            return ParseResult(ParseStatus.MALFORMED, reason="truncated UDP header")
        src_port, dst_port = int(udp.sport), int(udp.dport)
    elif protocol == "ICMP":
        icmp = ip.getlayer(ICMP)
        if icmp is None:
            return ParseResult(ParseStatus.MALFORMED, reason="truncated ICMP header")
        icmp_type, icmp_code = int(icmp.type), int(icmp.code)

    qname = qtype = is_resp = rcode = None
    if protocol in ("UDP", "TCP") and 53 in (src_port, dst_port):
        try:
            qname, qtype, is_resp, rcode = _extract_dns(pkt)
        except Exception:  # noqa: BLE001 - a broken DNS body must not drop the packet
            qname = qtype = is_resp = rcode = None

    record = PacketRecord(
        index=frame.index,
        timestamp=frame.timestamp,
        src_ip=str(src_ip),
        dst_ip=str(dst_ip),
        protocol=protocol,
        length=_frame_length(pkt),
        ip_version=ip_version,
        src_port=src_port,
        dst_port=dst_port,
        tcp_flags=tcp_flags,
        icmp_type=icmp_type,
        icmp_code=icmp_code,
        ttl=int(ttl) if ttl is not None else None,
        dns_query=qname,
        dns_qtype=qtype,
        dns_is_response=is_resp,
        dns_rcode=rcode,
    )
    return ParseResult(ParseStatus.OK, record=record)


def parse_frames(frames: Iterable[RawFrame], stats: CaptureStats) -> Iterator[PacketRecord]:
    """Parse a stream of frames, updating ``stats`` counters as a side effect."""
    for frame in frames:
        stats.total_frames += 1
        result = parse_packet(frame)
        if result.status is ParseStatus.NON_IP:
            stats.skipped_non_ip += 1
            continue
        if result.status is ParseStatus.MALFORMED or result.record is None:
            stats.malformed_packets += 1
            continue
        rec = result.record
        stats.parsed_packets += 1
        if stats.first_timestamp is None or rec.timestamp < stats.first_timestamp:
            stats.first_timestamp = rec.timestamp
        if stats.last_timestamp is None or rec.timestamp > stats.last_timestamp:
            stats.last_timestamp = rec.timestamp
        yield rec


def parse_capture(
    path: str,
    max_packets: int = DEFAULT_MAX_PACKETS,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> tuple[list[PacketRecord], CaptureStats]:
    """Read and parse an entire capture file into metadata records.

    Raises:
        CaptureError: if the file is not a readable PCAP/PCAPNG capture.
    """
    info = inspect_capture(path, max_file_bytes=max_file_bytes)
    stats = CaptureStats(file_path=str(info.path), file_format=info.file_format, file_size=info.size)
    records = list(parse_frames(iter_frames(info.path, max_packets, max_file_bytes), stats))
    stats.truncated = stats.total_frames >= max_packets
    return records, stats


__all__ = [
    "CaptureError",
    "ParseResult",
    "ParseStatus",
    "parse_capture",
    "parse_frames",
    "parse_packet",
    "sanitize_dns_name",
]
