# NetWatch

**Offline network traffic analysis and heuristic anomaly detection for PCAP / PCAPNG files.**

NetWatch reads capture files, extracts header metadata, rebuilds flows and runs
six configurable detection rules for port scans, connection bursts, SYN-heavy
patterns, sensitive ports, DNS anomalies and volume spikes. It writes terminal,
JSON and self-contained HTML reports with Matplotlib charts.

> **NetWatch is defensive and offline.** It never captures live traffic, sends,
> replays or injects packets, or scans anything. Its findings are **heuristic
> leads for an analyst**. They describe patterns worth a look and **do not prove
> that an attack occurred**.

---

## Contents

- [Threat detection methodology](#threat-detection-methodology)
- [Architecture](#architecture)
- [Installation](#installation)
- [Usage](#usage)
- [Example analysis output](#example-analysis-output)
- [Sample detection report (JSON)](#sample-detection-report-json)
- [Charts](#charts)
- [Configuration](#configuration)
- [Limitations](#limitations)
- [False-positive considerations](#false-positive-considerations)
- [Development](#development)
- [Future improvements](#future-improvements)

## Threat detection methodology

Every finding keeps **observed facts** (measurable, true of the capture) apart from the
**inference** (a hedged interpretation that lists common benign causes). Each finding has
a rule ID, severity, confidence, source and destination, protocol and ports, a time window,
structured evidence, an explanation and a recommended defensive action.

| Rule | Detects | Key default thresholds |
|---|---|---|
| **NW-001** Port scan / host sweep | One source → many ports on one host (vertical) or one port on many hosts (horizontal) | ≥ 20 ports or ≥ 30 hosts in 60 s |
| **NW-002** Connection / packet burst | Many new flows or packets from one source | > 100 flows or > 5000 packets in 10 s |
| **NW-003** SYN-heavy pattern | Many SYNs with few SYN-ACKs, per source or per target | ≥ 50 SYNs, SYN-ACK/SYN ≤ 0.25 |
| **NW-004** Sensitive / uncommon ports | Answered flows to a watch list (Telnet, SMB, RDP, DBs, 4444 …) | 21-port list, allow-lists |
| **NW-005** DNS anomaly | Query rate, long or high-entropy names, many subdomains, TXT volume, NXDOMAIN ratio | see docs |
| **NW-006** Traffic volume | Bytes per source (total and windowed) and per flow | 100 MB/min, 1 GB, 500 MB |

Details, including how confidence is set: [`docs/detection-methodology.md`](docs/detection-methodology.md).
How flows and incomplete TCP sessions are handled: [`docs/flow-model.md`](docs/flow-model.md).
Security model: [`docs/security.md`](docs/security.md).

## Architecture

```mermaid
flowchart LR
    A[(PCAP / PCAPNG)] --> B[capture_reader<br/>magic check, size limit,<br/>streaming PcapReader]
    B --> C[packet_parser<br/>metadata only:<br/>IPs, ports, flags, DNS qname]
    C -->|PacketRecord| D[flow_analyzer<br/>bidirectional flows,<br/>TCP states, host stats,<br/>summary & timeline]
    R[rules<br/>TOML / YAML thresholds] --> E
    D -->|AnalysisContext| E[detection_engine<br/>NW-001 … NW-006]
    E -->|Finding list| P[pipeline<br/>AnalysisReport]
    D --> P
    P --> F[reporter<br/>terminal · JSON · HTML]
    P --> G[visualizer<br/>Matplotlib PNG charts]
    G --> F
    H[cli] --> P
```

```text
netwatch/
├── src/netwatch/
│   ├── cli.py               # argparse CLI, exit codes
│   ├── capture_reader.py    # safe offline reading of PCAP/PCAPNG
│   ├── packet_parser.py     # Scapy packet -> PacketRecord (no payload)
│   ├── flow_analyzer.py     # flows, TCP states, host stats, summaries
│   ├── detection_engine.py  # NW-001 … NW-006
│   ├── rules.py             # rule catalog + TOML/YAML config
│   ├── models.py            # dataclasses: PacketRecord, Flow, Finding, Severity …
│   ├── pipeline.py          # file -> AnalysisReport
│   ├── reporter.py          # terminal / JSON / HTML
│   ├── visualizer.py        # Matplotlib charts
│   └── samples.py           # deterministic synthetic traffic generator
├── tests/                   # pytest suite (synthetic fixtures only)
├── examples/                # sample.pcap, benign.pcap, example configs
├── docs/                    # methodology, flow model, security, images
├── pyproject.toml
├── LICENSE                  # MIT
└── .github/workflows/ci.yml
```

## Installation

Requires Python 3.11+.

```bash
git clone <your-fork-url> netwatch && cd netwatch
python -m venv .venv && source .venv/bin/activate
pip install -e .            # runtime: scapy, matplotlib
pip install -e ".[yaml]"    # + YAML config support
pip install -e ".[dev]"     # + pytest, ruff, mypy
```

No root privileges are needed: NetWatch only reads files.

## Usage

```bash
# Terminal report
netwatch analyze examples/sample.pcap

# JSON to stdout (pipe-friendly)
netwatch analyze examples/sample.pcap --format json > report.json

# Self-contained HTML report (written to ./netwatch-results/ unless --output is given)
netwatch analyze examples/sample.pcap --format html

# Everything (JSON + HTML + text + PNG charts) into a directory
netwatch analyze examples/sample.pcap --output results/

# Custom thresholds, only MEDIUM and up, non-zero exit if anything is HIGH+
netwatch analyze capture.pcapng --config examples/netwatch.toml --min-severity MEDIUM --fail-on HIGH

# Show rules and the thresholds that would apply
netwatch rules
netwatch rules --config examples/netwatch.toml --json

# Create deterministic synthetic captures (nothing is sent on the network)
netwatch generate-sample examples/sample.pcap
netwatch generate-sample /tmp/demo.pcapng
netwatch generate-sample examples/benign.pcap --benign
```

| Option | Meaning |
|---|---|
| `-f, --format` | `terminal`, `json`, `html`, `text`, comma-separated |
| `-o, --output DIR` | write reports + `charts/*.png` to DIR (default formats json,html,text) |
| `-c, --config FILE` | `.toml`, `.yaml` or `.yml` rule configuration |
| `--min-severity` | hide findings below this level |
| `--fail-on` | exit 1 if any finding is at or above this level |
| `--no-charts`, `--no-color`, `-v` | skip charts, plain text, show evidence |

**Exit codes:** `0` analysis completed (no finding ≥ `--fail-on`) · `1` finding ≥ `--fail-on` ·
`2` usage/config error · `3` unreadable or non-PCAP capture · `4` report could not be written · `130` interrupted.

## Example analysis output

Real output from `netwatch analyze examples/sample.pcap --config examples/lab-rules.toml`
(truncated after the first finding; the synthetic sample contains a port scan, a
host sweep, tunnelling-like and DGA-like DNS, a distributed SYN burst, Telnet and
port-4444 sessions, a bulk upload, malformed frames and benign background traffic):

```text
========================================================================
NetWatch 1.0.0 - offline traffic analysis report
========================================================================
NetWatch findings are heuristic. They describe observed traffic patterns that may warrant investigation; they do not prove that an attack occurred.

OBSERVED TRAFFIC
  File            : examples/sample.pcap (pcap, 4.0 MiB)
  Time span       : 2026-01-01 00:00:00.000Z -> 2026-01-01 00:01:59.657Z (119.66 s)
  Frames          : 4919 read, 4914 IP packets analysed, 3 non-IP skipped, 2 malformed
  Volume          : 3.9 MiB in 1279 flows
  Protocols (pkts): TCP 4400, UDP 504, ICMP 10
  TCP flow states : incomplete 661, rejected 298, complete 65, reset 2
  Top sources     : 192.168.1.90 (2147), 192.168.1.66 (362), 192.168.1.20 (300), 192.168.1.1 (257), 198.51.100.22 (245)
  Top dst ports   : 443 (2753), 80 (968), 53 (506), 445 (60), 4444 (11), 23 (10), 22 (3), 1 (2)

FINDINGS (15)
  CRITICAL: 0  HIGH: 1  MEDIUM: 4  LOW: 10  INFO: 0

   1. [HIGH] NW-001 Potential port scan (vertical)  (confidence: HIGH)
     192.168.1.66 -> 192.168.1.20  [TCP ports 1,2,3,4,5,6,7,8,9,10...]
     2026-01-01 00:00:20.000Z -> 2026-01-01 00:00:28.970Z
     Observed:
       - 192.168.1.66 initiated 300 TCP flows to 300 distinct ports on 192.168.1.20 within 9.0 s (window limit 60 s, threshold 20 ports).
       - 300 of 300 flows (100%) received a reply (SYN-ACK or RST).
       - Ports that completed a SYN/SYN-ACK exchange: 22, 80
     Inference : The pattern is consistent with port scanning or service discovery against 192.168.1.20. This is heuristic: vulnerability scanners, asset inventory tools, monitoring agents and some peer-to-peer or VoIP software produce the same shape. It does not show that any exploitation took place.
     Action    : Check whether 192.168.1.66 is an authorised scanner or management host. If not, review its other activity, confirm which of the reported open ports on 192.168.1.20 should be reachable from that source, and tighten firewall rules for the rest.
```

All 15 findings on the sample:

```text
 1. [HIGH]   NW-001 Potential port scan (vertical)                       192.168.1.66
 2. [MEDIUM] NW-005 DNS anomaly: long or high-entropy query names        192.168.1.77
 3. [MEDIUM] NW-001 Potential host sweep (horizontal)                    192.168.1.66
 4. [MEDIUM] NW-004 Traffic to watched port 23 (Telnet)                  192.168.1.11
 5. [MEDIUM] NW-004 Traffic to watched port 4444                         192.168.1.50
 6. [LOW]    NW-002 Connection burst                                     192.168.1.66
 7. [LOW]    NW-003 SYN-heavy pattern from source                        192.168.1.66
 8. [LOW]    NW-005 DNS anomaly: many unique subdomains of exfil-demo.test
 9. [LOW]    NW-005 DNS anomaly: high TXT query count                    192.168.1.77
10. [LOW]    NW-005 DNS anomaly: long or high-entropy query names        192.168.1.78
11. [LOW]    NW-005 DNS anomaly: high NXDOMAIN ratio                     192.168.1.78
12. [LOW]    NW-003 SYN-heavy pattern toward destination                 40 sources -> 192.168.1.30
13-15. [LOW] NW-006 Traffic volume: source total / windowed spike / large flow   192.168.1.90
```

The three NW-006 findings appear only with `examples/lab-rules.toml`. At default
thresholds the 3 MB upload is (correctly) not flagged. `examples/benign.pcap`, five
minutes of synthetic web, DNS and ICMP traffic, produces **zero findings** at
default thresholds.

Full generated reports are in [`docs/sample-report/`](docs/sample-report/)
(`sample.report.html`, `.json`, `.txt`).

## Sample detection report (JSON)

The JSON report has `observed` (capture facts and summaries), `findings_summary`
and `findings`. One finding, verbatim:

```json
{
  "rule_id": "NW-003",
  "rule_name": "SYN-heavy pattern from source",
  "severity": "LOW",
  "confidence": "MEDIUM",
  "source": "192.168.1.66",
  "destination": "61 hosts",
  "protocol": "TCP",
  "ports": [445, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  "time_start": 1767225620.0,
  "time_end": 1767225642.95,
  "observed_facts": [
    "192.168.1.66 sent 360 TCP SYN packets and received 2 SYN-ACKs (ratio 0.01; threshold <= 0.25).",
    "SYNs went to 61 destination(s) and 301 destination port(s)."
  ],
  "evidence": {
    "syn_sent": 360,
    "syn_ack_received": 2,
    "syn_ack_ratio": 0.0056,
    "unique_destinations": 61,
    "unique_dst_ports": 301,
    "top_destinations": {"192.168.1.20": 300, "192.168.1.100": 1, "192.168.1.101": 1}
  },
  "inference": "Many connection attempts were not accepted (no SYN-ACK). This is consistent with scanning or a SYN flood, but it is also what a client sees when a server is down, a firewall silently drops traffic, or the capture point misses return traffic (asymmetric routing). A SYN-heavy pattern alone is not evidence of an attack.",
  "explanation": "In healthy TCP traffic most SYNs are answered by a SYN-ACK. A low answer ratio means connections are failing or being probed.",
  "recommended_action": "Verify that the capture includes both directions of traffic. Then check whether the destinations 192.168.1.66 targeted are reachable and expected; if the attempts are unexpected, investigate the source host."
}
```

## Charts

Generated by `netwatch analyze examples/sample.pcap --output results/ --config examples/lab-rules.toml`:

| | |
|---|---|
| ![Protocol distribution](docs/images/protocol_distribution.png) | ![Top source IPs](docs/images/top_sources.png) |
| ![Top destination ports](docs/images/top_dst_ports.png) | ![Traffic volume over time](docs/images/traffic_volume.png) |
| ![Findings by severity](docs/images/findings_by_severity.png) | |

The HTML report embeds the same charts as base64 PNGs, alongside tables, so no
chart relies on colour alone.

## Configuration

Thresholds can be overridden in TOML or YAML. Only the keys you set change;
unknown keys are rejected so a typo cannot silently disable a rule.

```toml
[general]
min_severity = "LOW"

[rules.port_scan]
min_unique_ports = 30
window_seconds = 120

[rules.unusual_ports]
allowed_sources = ["10.0.0.5"]       # approved jump host

[rules.dns_anomaly]
include_query_examples = false       # keep DNS names out of reports
```

[`examples/netwatch.toml`](examples/netwatch.toml) lists every setting with its default.
[`examples/netwatch.yaml`](examples/netwatch.yaml) shows the YAML form.

## Limitations

- **Heuristic, threshold-based.** No baselining or machine learning. Thresholds suit
  a "typical" LAN and need tuning per environment.
- **Visibility depends on the capture.** A SPAN port that sees one direction only
  makes every connection look unanswered (NW-003). Encrypted payloads are not inspected,
  by design.
- **IPv4 and IPv6** headers, TCP, UDP, ICMP and DNS over port 53 are parsed. There is no
  IP-fragment or TCP-stream reassembly. Tunnels are analysed at the outer header. DNS on
  other ports (DoH, DoT, mDNS) is not decoded.
- **Base-domain grouping** uses the last two labels (no Public Suffix List), so
  `foo.co.uk` and `bar.co.uk` share a base.
- **Memory:** the parsed records of a capture are held in memory (about 500 bytes per
  packet, measured with `tracemalloc` on the sample). Use `max_packets` for very large files, or split them with `editcap`.
- **Scapy speed:** about 9,000 packets/s was measured on the sample (single core, cloud VM).
  That is fine for incident-sized captures and slow for multi-GB files.
- **Timestamps** are taken from the capture file. Captures with clock jumps can distort
  windowed rules.

## False-positive considerations

| Rule | Common benign causes | Mitigation |
|---|---|---|
| NW-001 | Vulnerability scanners, asset inventory, monitoring, P2P/VoIP | Allow-list the scanner host, raise `min_unique_ports` |
| NW-002 | Proxies, crawlers, load balancers, resolvers, busy clients | Raise `max_new_flows`, read alongside NW-001 |
| NW-003 | One-directional capture, down/firewalled service, retransmission storms | Confirm two-way visibility first |
| NW-004 | Legitimate admin (RDP/SSH/Telnet), databases, file shares | `allowed_sources` / `allowed_destinations`, replace `ports` |
| NW-005 | CDNs, AV cloud lookups, DNSBL/anti-spam, telemetry, search-domain expansion | Raise entropy and subdomain thresholds, allow-list resolvers |
| NW-006 | Backups, OS updates, video, sync clients | Leave defaults high, set per-environment limits |

False-positive tests in the suite cover a busy server answering many client
ports (not a scan), answered SYNs (no SYN alert), spread-out connections (no
burst), benign DNS names (no DNS alert), common ports (no NW-004), and a 5-minute
benign capture with zero findings.

## Development

```bash
pip install -e ".[dev]"
pytest --cov=netwatch          # 101 tests, synthetic fixtures only, no network
ruff check src tests && ruff format --check src tests
mypy                           # strict mode
```

CI (`.github/workflows/ci.yml`) runs Ruff and Mypy, then pytest on Python 3.11,
3.12 and 3.13, plus a CLI smoke test.

## Future improvements

- Per-host baselining (learn normal rates, alert on deviation) as an alternative to static thresholds
- Public Suffix List for base-domain grouping. JA3/JA4 and TLS SNI metadata.
- Streaming flow analysis with bounded memory for multi-GB captures. Optional `dpkt`/`pyshark` backend for speed.
- Correlation of findings into incidents (for example, a scan followed by a session to an open port)
- Sigma-style rule files and SARIF / ECS JSON output for SIEM ingestion
- Zeek `conn.log` / NetFlow / IPFIX input
- An interactive HTML report with filtering and drill-down per host

## License

MIT. See [LICENSE](LICENSE).
