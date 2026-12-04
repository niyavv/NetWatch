# Flow model

## Flow identity

A flow is a **bidirectional** conversation keyed by the 5-tuple
`(protocol, ip_a, port_a, ip_b, port_b)`. Both directions map to the same flow.
ICMP and other port-less protocols use port `0`, so all ICMP between two hosts is
one flow per idle period.

The **initiator** (reported as the flow source) is the sender of the first packet
seen, except when that first packet is a SYN-ACK – a SYN-ACK always comes from
the responder, so the receiver is made the initiator.

## Flow boundaries

A flow is closed and a new flow with the same 5-tuple begins when:

* no packet is seen for `idle_timeout` seconds (default **120 s**), or
* the TCP flow was already closed (RST seen, or FIN from both sides) and a new
  initial SYN arrives (source-port reuse).

## TCP session states

| State | Meaning |
|---|---|
| `complete` | handshake seen, FIN seen from both sides |
| `established` | handshake seen, no close (capture ended or flow idled out while open) |
| `reset` | handshake seen, then RST |
| `rejected` | SYN answered with RST, no SYN-ACK (closed port) |
| `incomplete` | SYN(s) with no SYN-ACK and no RST (filtered, dropped, or reply not captured) |
| `midstream` | no SYN seen – the capture started after the connection opened |

**Incomplete sessions are never discarded.** They are exactly what scan and SYN
detection need. `incomplete` vs `rejected` also tells an analyst whether a firewall
silently dropped probes or a host actively refused them.

## Per-flow metrics

`packets_fwd/rev`, `bytes_fwd/rev` (on-wire frame lengths), `duration`,
`avg_packet_size`, SYN / SYN-ACK / FIN / RST counts, flags of the first packet.

## Per-host and capture-wide metrics

* Per source IP: packets and bytes sent, unique destination IPs and ports, SYNs
  sent, SYN-ACKs received, DNS queries, flows initiated.
* Capture: packets and bytes per protocol, top sources and destinations, top
  service ports (counted per flow, so replies to ephemeral client ports count
  toward the service port), most frequent source→destination pairs, TCP state
  distribution, and a byte/packet timeline (1 s buckets, widened automatically so
  long captures stay ≤ 600 buckets).

## Limitations

* No IP fragment reassembly; non-first fragments have no transport header and
  are counted as malformed.
* No TCP stream reassembly or sequence-number analysis (not needed for
  metadata-first detection).
* Tunnelled traffic (GRE, VXLAN, IPsec) is analysed at the outer header only.
* Port-based protocol identification (DNS on 53) – DNS on non-standard ports
  is not parsed.
