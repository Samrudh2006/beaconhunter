# Method

This note documents exactly how a score is produced, so any number in the
README can be traced to a formula and a measurement.

## 1. Capture to flows

`pcap.iter_records` reads classic pcap (either endianness, microsecond or
nanosecond timestamps) and pcapng (interface blocks with `if_tsresol`).
`packet.parse` decodes Ethernet with up to two VLAN tags, Linux SLL/SLL2, raw
IP, IPv4 (options honoured, non-first fragments skipped) and IPv6 (hop-by-hop,
routing and destination option headers walked; non-first fragments skipped).

Damaged input is reported rather than guessed at: a file that is not a capture
raises `PcapError` and the CLI exits 2; a truncated tail, a pcapng block that
declares more bytes than it carries, or a link type nothing can parse produces
a warning in `capture_warnings` and exit 3 when nothing at all was readable.
`tests/test_robustness.py` builds those files by hand.

`flows.FlowTable` keys flows on the unordered five-tuple. The client side is
the SYN sender, else the SYN-ACK receiver, else the endpoint with the
well-known port, else the first packet's source. For each flow we keep:

- `client_ts` / `server_ts`: timestamps per direction (capped at 20 000)
- `client_sizes` / `server_sizes`: transport payload length per packet
- byte counters per direction, TCP flag counts, and the first 8 KiB of the
  client payload for TLS/DNS parsing

## 2. Beacon score

Given the client's event times `t_1 … t_n`:

```
d_i   = t_{i+1} - t_i            (gaps < 20 ms discarded)
m     = median(d_i)              (candidate interval)
beat  = round(d_i / m)           (how many intervals a gap spans)
on-beat  = |d_i - beat*m| <= 0.2 * beat * m
beat_fraction = |on-beat| / n
jitter = median(|d_i - m| for on-beat single gaps) / m
cv     = 1.4826 * MAD(d_i) / m
regularity = 0.40*beat_fraction + 0.35*(1 - min(1, jitter/0.35)) + 0.25*(1 - min(1, cv))
```

Volume rewards evidence rather than one lucky gap:

```
span   = t_n - t_1
coverage = min(1, n / (span/m + 1))
volume   = min(1, n/10) * min(1, span / max(60, 8m))
```

Payload consistency is the fraction of non-empty client payloads within 25 %
of their median. Rarity is `1 / (1 + ln(1 + flows_to_destination - 1))`, so a
destination the host contacts once scores 1.0 and a busy CDN scores near 0.

```
score = 100 * (0.38*regularity + 0.17*volume + 0.12*payload + 0.13*rarity + 0.20*anomaly)
```

Penalties and discounts, applied after the sum:

| condition | effect |
|---|---|
| fewer than 8 events | × 0.35 |
| coverage < 0.3 | × 0.75 |
| interval > 1 h | × 0.55 |
| destination on ≥ 5 ports | score capped at 42 |
| SNI in Tranco top-10 k / top-100 k / rest | × 0.55 / × 0.685 / × 0.84 |
| destination ASN is a hyperscaler telemetry network | × 0.62 |

Tiers: high ≥ 75, medium ≥ 60, low ≥ 45. The CLI default flag threshold is 55,
which is where the README's precision/recall pair was measured.

**What is excluded, and why it is counted.** A finding whose client offered `h2`
in its ALPN is dropped before it becomes a beacon and counted in
`exclusions.browser_stack` in the capture result. The reason is measured rather
than assumed: on the real benign captures, browser clients polling ad and
analytics endpoints on a fixed interval were 12 of the 25 false positives, and
none of the 9 true positives in the corpus offers `h2`. What it costs is a C2
that itself negotiates HTTP/2, which this corpus contains none of; if one
appears, the exclusion is where to look, and the count in the output says how
much it is doing on any capture you point it at.

**The blind spot, in one sentence.** A C2 hosted on a CDN or a consumer ISP is
indistinguishable from ordinary traffic by every signal this detector uses, and
`scripts/destination_class_audit.py` measures why: the CDNs' own published ranges
cover 1 of 13 false positives and 0 of 9 true positives, and PeeringDB's network
types do not separate them at all, so that class is where this detector will
always be weakest.

**Reconnect beacons.** Flows that share `(client, server, port, proto)` are
also scored on their start times, so a RAT that opens a new TCP connection for
every check-in is detected even though each individual flow is short.

## 3. Session score

For TCP flows with at least 10 packets:

| signal | points |
|---|---:|
| port 443 carries a non-TLS protocol (no TLS record from either side) | 30 |
| TLS ClientHello without SNI | 20 |
| JA3 on the abuse.ch blocklist | 25 |
| non-standard port | 15 |
| HTTP request whose Host header is an IP literal, not a name | 15 |
| client addressed the server by IP literal (an IP-literal Host, or a ClientHello with no SNI) and sent at least half the session's bytes over ≥ 20 packets | 20 |
| destination contacted ≤ 2 times by this host | 15 |
| duration ≥ 120 s and ≥ 200 packets | 15 |
| ≥ 500 packets | 10 |
| server sends > 2× what the client sends | 5 |
| median client payload ≤ 300 bytes over ≥ 20 packets | 5 |
| destination contacted on ≥ 5 ports | −25 |

Sessions are flagged at 50, one row per endpoint (the strongest flow to it), so
a host that opens a dozen short connections to one address is one finding.

The two IP-literal facts come from `http.py`, which recognises a request behind
a length prefix: up to eight leading NUL bytes are skipped, then the request
line and headers are parsed and the Host header is checked for an address
literal. A ClientHello with no SNI says the same thing for TLS. The direction
half of the second fact is what separates an implant from a download host: a
host that fetches a file by address sends a few request bytes and receives
megabytes, while a check-in or an upload session sends at least as much as it
receives. Without that test two bare-IP download hosts in the corpus are
flagged; with it they are not.

The two detectors are reported separately because they measure different
behaviours.

## 4. DNS tunnel score

Per `(client, registered domain)`, for domains with at least 8 queries:

```
unique_ratio  = unique QNAMEs / queries
name_length   = clamp((mean label length - 12) / 28)
entropy       = clamp((mean label entropy - 3.0) / 1.5)
rate          = clamp(queries per minute / 20)
record_types  = clamp(TXT/NULL/CNAME share / 0.5)
qname_length  = clamp((max QNAME length - 40) / 60)

score = 100 * (0.22*unique_ratio + 0.22*name_length + 0.20*entropy
             + 0.14*rate + 0.10*record_types + 0.12*qname_length)
```

Domains with fewer than 15 queries are multiplied by 0.6. Registered domains
use a compact multi-label suffix list (`co.uk`, `com.au`, …) rather than the
full Public Suffix List.

## 5. TLS

`tls.parse_client_hello` reassembles handshake bytes across TLS records (a
post-quantum Chrome ClientHello is routinely >1.5 kB), then reads version,
cipher suites, extension types, supported groups and EC point formats,
dropping GREASE values. JA3 is the MD5 of the comma-joined decimal lists, the
same construction as salesforce/ja3.

**JA4** is computed from the same hello and follows the FoxIO specification:

```
prefix = transport(1) + version(2) + sni("d"/"i") + cipher_count(2)
         + extension_count(2) + alpn(first+last character, or "00")
ja4    = prefix + "_" + sha256(sorted cipher hex, 12 chars)
         + "_" + sha256(sorted extension hex minus SNI and ALPN,
                        then "_", then signature algorithms in order, 12 chars)
```

The version is the highest value in `supported_versions` when that extension is
present, otherwise the record version. ALPN uses the first and last
alphanumeric characters of the first value, falling back to the first and last
characters of its hex form when either end is not alphanumeric, exactly as the
specification's table requires. GREASE values are dropped everywhere. The
worked examples in the specification are the test vectors in
`tests/test_ja4.py`, so the definition is checked against an outside source.

**JA3S** is the server's half: the MD5 of `version,cipher,extension-list` from
`tls.parse_server_hello`, with GREASE dropped. One server configuration gives
one value, whatever the client sent.

## 6. QUIC

`quic.parse_header` reads the QUIC long header from a UDP payload: header form
and fixed bit, version, the type bits (which mean different packet types in
version 2 than in version 1), destination and source connection IDs, and for an
Initial packet the token length and the length field. A flow is called QUIC
only when the version is one this reader knows (negotiation, v1, v2 or a
`0xff0000xx` draft) and the connection ID lengths are plausible; an unknown
version is not guessed at, because a random UDP payload can start with a byte
that looks like a long header and calling NTP traffic QUIC would be worse than
saying nothing.

The handshake inside an Initial packet is encrypted with keys derived from the
connection ID and a version-specific salt, so no ClientHello is read out of it
and no TLS fingerprint is claimed. The flow is still scored for periodicity,
and `quic.unparsed_udp` counts UDP flows to a QUIC port that did not parse, so a
capture where QUIC support fell short says so.

## 7. Evaluation

`evaluate.py` reads `data/manifest.json`, analyses every capture, and compares
flagged findings against the publisher's labels. An endpoint counts as
detected when a flagged finding's server IP and port match the label. Benign
captures contribute false positives only. The threshold sweep in
`results/eval.json` is produced by re-scoring the same findings, not by
re-running the detector.

The run scores with two intel tables and records both in `results/eval.json`
under `intel`: the path, the sha256 and the row count of the Tranco popularity
list and the iptoasn table. It stops with an error when either is missing,
because scoring without them silently changes what the numbers mean: the SNI
and telemetry discounts stop running, Microsoft and AWS telemetry is flagged,
and the same code reports 18 false positives instead of 3 (8 with the
popularity list alone, 18 with neither table). `--no-intel` is the explicit way
to score without them.

### Held-out check

The threshold was chosen while looking at every capture, so the published pair
is optimistic. `scripts/holdout.py` measures by how much: for each capture it
chooses the threshold that maximises F1 on the other captures and then scores
the held-out one with it, over all folds. It reads the candidate scores in
`results/eval.json` rather than re-analysing anything, and it fails if its
reproduction of the published row drifts. Rows there are endpoint-level; the session
detector keeps one row per endpoint, so its finding and endpoint counts agree.

### Cost

`scripts/bench.py` times every capture with the same call the CLI makes, single
threaded, and records the totals and peak RSS in `results/bench.json`. The
numbers in the README come from that file.

### README check

`scripts/check_readme.py` reads the README as text and compares each claimed
number against `results/eval.json`, `results/holdout.json`,
`results/bench.json` and `results/quic.json`, failing CI on any drift. It is a
deliberate pair of eyes, not a Markdown parser: a rewritten paragraph fails
loudly and gets a check added.
