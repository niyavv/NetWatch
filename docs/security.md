# Security model

NetWatch is a **defensive, offline** tool.

## What NetWatch never does

* It never captures live traffic, opens a raw socket, sends, replays or injects
  packets. The code imports only Scapy's file reader/writer and layer classes;
  `send`, `sendp`, `sr`, `sniff` and friends are never called.
* It never scans or probes hosts.
* It never transmits captured data anywhere. Reports are written to local files
  or stdout only, and the HTML report loads no external resources (a
  `Content-Security-Policy` meta tag blocks them).

The synthetic sample generator builds packets in memory and writes them to a file.
It uses only RFC 1918, RFC 5737 (documentation) addresses and `.test` / `.example`
domains.

## Handling untrusted capture files

* The magic number is checked before Scapy parses anything; non-capture files are
  rejected with exit code 3.
* `max_file_bytes` (2 GiB) and `max_packets` (5 M) bound resource use.
* Frames are streamed, not loaded all at once.
* Any exception while dissecting a frame is contained: the frame is counted as
  malformed and analysis continues. A corrupt trailing record ends reading
  cleanly instead of aborting.
* DNS names are reduced to printable ASCII and capped at 255 characters, which
  neutralises terminal escape sequences. All capture-derived strings are
  HTML-escaped in reports.

## Data minimisation

* Payload bytes are discarded at parse time; `PacketRecord` has no payload field.
* The only application data retained is the DNS question name. Set
  `rules.dns_anomaly.include_query_examples = false` to keep names out of reports
  entirely (counts are still reported).
* Reports contain IP addresses and ports – treat them as sensitive network
  metadata and store them accordingly.

## Scapy itself

Scapy's dissectors are large and parse adversarial input. Run NetWatch on
untrusted captures as an unprivileged user (no root or `CAP_NET_RAW` is needed),
ideally in a container or VM, and keep Scapy up to date.
