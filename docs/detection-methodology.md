# Detection methodology

NetWatch is a **metadata-first, heuristic** analyser. Each rule turns measurable
properties of the traffic into a finding with two clearly separated parts:

| Part | What it contains | Example |
|---|---|---|
| `observed_facts` | Statements that are true of the capture | "10.0.0.66 initiated 300 TCP flows to 300 distinct ports on 10.0.0.20 within 9.0 s" |
| `inference` | A hedged interpretation, with common benign explanations | "Consistent with port scanning … vulnerability scanners and inventory tools produce the same shape" |

No rule claims an attack is confirmed. A test (`test_no_finding_claims_a_confirmed_attack`)
fails the build if finding text uses words such as *confirmed*, *proves* or *compromised*.

## Pipeline

1. **Read** – `capture_reader` checks the magic number, file-size limit and
   streams frames with Scapy's `PcapReader`. It never opens a socket.
2. **Parse** – `packet_parser` keeps header metadata only. Payload bytes are
   dropped; the only application-layer value kept is the DNS question name
   (sanitised to printable ASCII, max 255 characters).
3. **Aggregate** – `flow_analyzer` builds bidirectional flows, per-host
   statistics and capture-wide summaries (see [flow-model.md](flow-model.md)).
4. **Detect** – `detection_engine` runs the six rules below.
5. **Report** – `reporter` / `visualizer` produce terminal, JSON, HTML and PNG output.

## Severity and confidence

* **Severity** (`INFO` … `CRITICAL`) answers *"how much attention does this deserve
  if it is real?"* Each rule has a configurable base `severity` and an
  `escalated_severity` used when the measurement passes a second, higher threshold.
  No default rule emits `CRITICAL`: heuristics alone should not page anyone at
  3 a.m. You can raise severities in the config if your environment warrants it.
* **Confidence** (`LOW`, `MEDIUM`, `HIGH`) answers *"how well do the observed
  facts fit the pattern?"* High confidence for a port scan means many ports *and*
  most of them refused; it still does not mean the scan was malicious.

## Rules

### NW-001 Potential port scan / host sweep
* **Vertical:** distinct destination ports from one source to one host inside a
  sliding window (`window_seconds`, default 60 s). Fires at `min_unique_ports`
  (20); escalates at `high_unique_ports` (100).
* **Horizontal:** distinct hosts contacted on one port inside the window
  (`min_unique_hosts` 30, escalation 200).
* Counted from **flows**, not packets, using the flow initiator. This is what
  stops a busy server's replies to many client ephemeral ports from looking like
  a scan.
* TCP flows with no SYN (`midstream`) are counted only when their first packet
  carries no ACK – the signature of NULL/FIN/Xmas probes.
* Confidence is HIGH when at least 70 % of probed ports never completed a
  handshake and the port count is at least twice the threshold.

### NW-002 Connection / packet burst
New flows (default > 100 per 10 s) or packets (> 5000 per 10 s) from one source,
using an O(n) sliding window. Escalates at `escalation_factor` × threshold.

### NW-003 SYN-heavy pattern
* **Per source:** at least `min_syn_count` (50) initial SYNs (SYN set, ACK clear)
  and a SYN-ACK/SYN ratio ≤ `max_syn_ack_ratio` (0.25).
* **Per destination:** the same, aggregated over ≥ 2 sources (single-source cases
  are already reported per source).
* The inference always lists benign causes: down or firewalled services,
  retransmissions and, importantly, **captures that miss return traffic**.

### NW-004 Sensitive or uncommon destination ports
A watch list (`ports`, 21 entries by default: Telnet, SMB, RDP, VNC, databases,
4444, 31337 …). Only flows that *got a reply* are reported by default
(`include_unanswered = false`), so a scan does not produce one NW-004 finding per
probed port – NW-001/NW-003 already cover that. `elevated_ports` (Telnet, 4444,
IRC, 31337) escalate when a session was actually established. `allowed_sources`
and `allowed_destinations` suppress known-good pairs.

### NW-005 DNS anomaly
Per querying host:

| Check | Default |
|---|---|
| Query rate | > 200 queries per 60 s |
| Long names / labels | name ≥ 100 chars or a label ≥ 50 chars |
| High-entropy first label | label ≥ 16 chars with Shannon entropy ≥ 3.8 bits/char |
| Unique subdomains of one base domain | ≥ 100 (base = last two labels) |
| TXT queries | ≥ 50 |
| NXDOMAIN ratio (responses to the host) | ≥ 50 % over ≥ 20 responses |

Up to five example names are included as evidence; set
`include_query_examples = false` to keep all names out of reports.

### NW-006 Traffic volume
Bytes sent per source in total, in any `window_seconds` window, and per flow.
Defaults are deliberately high (100 MB/min, 1 GB total, 500 MB per flow) to avoid
flagging normal backups and updates. `examples/lab-rules.toml` lowers them so the
small synthetic sample demonstrates the rule.

## Tuning for your network

1. Run with defaults on a capture you believe is normal and look at what fires.
2. Add known scanners, jump hosts and backup servers to allow-lists.
3. Raise thresholds that fire on known-good behaviour; lower ones that matter to you.
4. Keep the config in version control next to your captures.
