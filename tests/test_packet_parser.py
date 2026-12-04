"""Metadata extraction, including malformed and unusual packets."""

from __future__ import annotations

import dataclasses
from typing import Any

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw

from netwatch.capture_reader import RawFrame
from netwatch.models import CaptureStats, PacketRecord
from netwatch.packet_parser import ParseStatus, parse_frames, parse_packet, sanitize_dns_name
from tests.conftest import T0, frame


def _rebuilt(pkt: Any) -> Any:
    """Serialise and re-dissect, as happens when reading from a file."""
    return Ether(bytes(pkt))


def test_tcp_fields() -> None:
    pkt = _rebuilt(Ether() / IP(src="10.1.1.1", dst="10.1.1.2", ttl=55) / TCP(sport=1234, dport=443, flags="SA"))
    res = parse_packet(frame(pkt, index=3, ts=T0 + 1.5))
    assert res.status is ParseStatus.OK
    r = res.record
    assert r is not None
    assert (r.src_ip, r.dst_ip, r.protocol) == ("10.1.1.1", "10.1.1.2", "TCP")
    assert (r.src_port, r.dst_port, r.ttl, r.index) == (1234, 443, 55, 3)
    assert r.tcp_flags == 0x12 and r.is_syn_ack and not r.is_syn
    assert r.timestamp == T0 + 1.5
    assert r.length == 54


def test_udp_and_icmp() -> None:
    u = parse_packet(frame(_rebuilt(Ether() / IP(src="1.1.1.1", dst="2.2.2.2") / UDP(sport=5000, dport=123))))
    assert u.record is not None and u.record.protocol == "UDP" and u.record.dst_port == 123
    assert u.record.tcp_flags is None
    i = parse_packet(frame(_rebuilt(Ether() / IP(src="1.1.1.1", dst="2.2.2.2") / ICMP(type=8, code=0))))
    assert i.record is not None and i.record.protocol == "ICMP"
    assert (i.record.icmp_type, i.record.icmp_code, i.record.src_port) == (8, 0, None)


def test_dns_query_and_response() -> None:
    q = (
        Ether()
        / IP(src="10.0.0.5", dst="10.0.0.1")
        / UDP(sport=5353, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="www.example.com", qtype="AAAA"))
    )
    r = parse_packet(frame(_rebuilt(q))).record
    assert r is not None
    assert r.dns_query == "www.example.com" and r.dns_qtype == 28 and r.dns_is_response is False
    resp = (
        Ether()
        / IP(src="10.0.0.1", dst="10.0.0.5")
        / UDP(sport=53, dport=5353)
        / DNS(qr=1, rcode=3, qd=DNSQR(qname="nope.example"))
    )
    r2 = parse_packet(frame(_rebuilt(resp))).record
    assert r2 is not None and r2.dns_is_response is True and r2.dns_rcode == 3


def test_ipv6_tcp() -> None:
    pkt = _rebuilt(Ether() / IPv6(src="2001:db8::1", dst="2001:db8::2", hlim=10) / TCP(sport=1, dport=22))
    r = parse_packet(frame(pkt)).record
    assert r is not None and r.ip_version == 6 and r.protocol == "TCP" and r.ttl == 10


def test_non_ip_is_skipped() -> None:
    assert parse_packet(frame(Ether() / ARP())).status is ParseStatus.NON_IP


def test_truncated_tcp_and_udp_headers_are_malformed() -> None:
    tcp = _rebuilt(Ether() / IP(src="1.1.1.1", dst="2.2.2.2", proto=6) / Raw(b"\x00\x01\x02"))
    udp = _rebuilt(Ether() / IP(src="1.1.1.1", dst="2.2.2.2", proto=17) / Raw(b"\x00"))
    assert parse_packet(frame(tcp)).status is ParseStatus.MALFORMED
    assert parse_packet(frame(udp)).status is ParseStatus.MALFORMED


def test_truncated_ip_header() -> None:
    pkt = Ether(bytes(Ether() / Raw(b"\x45\x00\x00")))
    assert parse_packet(frame(pkt)).status in (ParseStatus.MALFORMED, ParseStatus.NON_IP)


def test_dissector_exception_is_contained() -> None:
    class Exploding:
        time = 0.0

        def haslayer(self, _layer: Any) -> bool:
            raise RuntimeError("boom")

    res = parse_packet(RawFrame(index=0, packet=Exploding(), timestamp=0.0))
    assert res.status is ParseStatus.MALFORMED
    assert "RuntimeError" in res.reason


def test_corrupt_dns_body_keeps_packet() -> None:
    pkt = _rebuilt(Ether() / IP(src="1.1.1.1", dst="2.2.2.2") / UDP(sport=1000, dport=53) / Raw(b"\xff" * 5))
    res = parse_packet(frame(pkt))
    assert res.status is ParseStatus.OK
    assert res.record is not None and res.record.dns_query is None


def test_parse_frames_counts(tmp_path: Any) -> None:
    frames = [
        frame(_rebuilt(Ether() / IP(src="1.1.1.1", dst="2.2.2.2") / TCP()), 0, T0 + 2),
        frame(Ether() / ARP(), 1, T0 + 1),
        frame(_rebuilt(Ether() / IP(src="1.1.1.1", dst="2.2.2.2", proto=6) / Raw(b"\x00")), 2, T0),
        frame(_rebuilt(Ether() / IP(src="1.1.1.1", dst="2.2.2.2") / UDP()), 3, T0 + 0.5),
    ]
    stats = CaptureStats()
    recs = list(parse_frames(frames, stats))
    assert len(recs) == 2
    assert (stats.total_frames, stats.parsed_packets, stats.skipped_non_ip, stats.malformed_packets) == (4, 2, 1, 1)
    assert stats.first_timestamp == T0 + 0.5 and stats.last_timestamp == T0 + 2


def test_sanitize_dns_name() -> None:
    assert sanitize_dns_name(b"example.com.") == "example.com"
    assert sanitize_dns_name(b"a\x00b\x1b[31m.test.") == "a?b?[31m.test"
    assert sanitize_dns_name(b"") is None and sanitize_dns_name(None) is None
    assert len(sanitize_dns_name(b"a" * 1000) or "") == 255


def test_records_hold_no_payload() -> None:
    names = {f.name for f in dataclasses.fields(PacketRecord)}
    assert not names & {"payload", "load", "raw", "data"}
    pkt = _rebuilt(Ether() / IP(src="1.1.1.1", dst="2.2.2.2") / TCP() / Raw(b"SECRET-PASSWORD"))
    r = parse_packet(frame(pkt)).record
    assert r is not None
    assert "SECRET" not in repr(r)
