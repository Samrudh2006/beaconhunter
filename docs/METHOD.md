# Method

This note documents exactly how a score is produced, so any number in the
README can be traced to a formula and a measurement.

## 1. Capture to flows

`pcap.iter_records` reads classic pcap (either endianness, microsecond or
nanosecond timestamps) and pcapng (interface blocks with `if_tsresol`).
`packet.parse` decodes Ethernet with up to two VLAN tags, Linux SLL/SLL2, raw
IP, IPv4 (options honoured, non-first fragments skipped) and IPv6 (hop-by-hop,
routing and destination option headers walked; non-first fragments skipped).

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
| destination contacted ≤ 2 times by this host | 15 |
| duration ≥ 120 s and ≥ 200 packets | 15 |
| ≥ 500 packets | 10 |
| server sends > 2× what the client sends | 5 |
| median client payload ≤ 300 bytes over ≥ 20 packets | 5 |
| destination contacted on ≥ 5 ports | −25 |

Sessions are flagged at 50. The two detectors are reported separately because
they measure different behaviours.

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

## 6. Evaluation

`evaluate.py` reads `data/manifest.json`, analyses every capture, and compares
flagged findings against the publisher's labels. An endpoint counts as
detected when a flagged finding's server IP and port match the label. Benign
captures contribute false positives only. The threshold sweep in
`results/eval.json` is produced by re-scoring the same findings, not by
re-running the detector.
