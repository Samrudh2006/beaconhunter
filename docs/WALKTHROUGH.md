# You are on shift: one beacon, start to finish

Not a manual. One shift, one capture, the commands in the order you would run
them. Run it once with the sample pcap beside you and you have done the job.

The capture: `examples/sample-beacon.pcap`, handed to you with "netflow flagged
this host talking to the same address every minute, all night."

Every command and every line of output below is real output from this repository.

## 1. Score the capture

```bash
beaconhunter analyze examples/sample-beacon.pcap
```

```text
sample-beacon.pcap  (23m, 0.0 MB, 144 packets, 24 flows, 10.0.0.5)
  beacons
  score  client          server           port method    events interval  jitter tier   context
   70.1  10.0.0.5        203.0.113.9       443 reconnect     24     60.0    0.0% medium
```

144 packets, 24 flows, one host, one destination, one line out. The line is a
claim: 24 connections to `203.0.113.9:443`, sixty seconds apart, with 0.0% jitter.

Jitter is the number to look at. Real software does not fire at exactly sixty
seconds - a scheduler drifts, a person closes a laptop, a network stalls. 0.0% is
the signature of a timer that was told to sleep sixty seconds and does, which is
what an implant's sleep cycle looks like and also what a badly written monitoring
agent looks like. That ambiguity is the entire job.

Note what the score is not: it is not a verdict. 70.1 is a measurement of
regularity, and the next command exists to let you check the arithmetic.

## 2. Ask why it scored what it scored

```bash
beaconhunter explain --json-path run.json
```

```text
beacon 70.1: 10.0.0.5 -> 203.0.113.9:443
What was seen: 24 event(s) over 1380 s, median gap 60.0s, jitter 0.0% of the interval.
  - 24 events over 23 min, median gap 60.0s
  - 100% of gaps land on a multiple of the median
  - jitter 0.0% of the interval
  - client payload sizes are near-constant
Why it scored 70.1: the engine weights five components, and this is what each one gave (100 x weight x value):
  regularity 1.00 x 0.38 = 38.0; volume 1.00 x 0.17 = 17.0; payload 1.00 x 0.12 = 12.0; rarity 0.24 x 0.13 = 3.1; anomaly 0.00 x 0.20 = 0.0
70.1 is 15.1 above the 55.0 line, so it is reported as a finding.
What would make this benign: a benign service the host legitimately polls on a fixed interval - a monitoring agent, a licence check, a package mirror. The popularity discount in the score is what would move it below the line.
What to do next: Pull the process table from the host and find what owns these connections. Block the destination at the edge if nothing on the host explains it, and look for the same interval to any other address - a beacon that lost one server usually tries another.
```

Read the component line, because it tells you which part of the evidence you can
argue with. `regularity` is at its maximum - this is as regular as regular gets.
`rarity` gave only 3.1 of a possible 13, because the destination is not rare in
this corpus. `anomaly` gave zero.

So the score is being carried by how regular it is, not by anything about *where*
it is talking. That is worth knowing before you decide: a regular connection to a
CDN would still score here, and the popularity discount is the mechanism that is
supposed to pull those below the line. When a finding scores high on regularity
alone, the question is never "is it regular" - you already know that - it is "what
on the host does this".

## 3. The part you have to do on the host

No packet capture can tell you which process owns a socket. Everything up to here
has narrowed the question to one sentence:

> On `10.0.0.5`, something opens a TLS connection to `203.0.113.9:443` every sixty
> seconds and sends a near-constant payload.

Go find it:

```bash
# on the host
ss -tanp | grep 203.0.113.9        # which pid owns the connection
ps -o pid,ppid,cmd -p <pid>        # what that pid is, and who started it
```

Then the three questions, in this order:

1. **Does anything you recognise own it?** A monitoring agent, a licence check, a
   package mirror, a backup tool. If yes, the finding is real and benign, and the
   right fix is a suppression entry with that process named - not a muted rule.
2. **Is the destination explained by the host's purpose?** A build box talking to a
   package mirror is fine. A receptionist's laptop talking to a bare IP on 443 every
   minute is not.
3. **Is the payload near-constant?** The engine already said it is. A real protocol
   with a session, a cookie and a growing counter has varying payload sizes; a fixed
   ping and a fixed reply do not.

## 4. When it is not one host

One beacon is the training case. The shift is the estate.

```bash
beaconhunter analyze captures/*.pcap --json estate.json --markdown estate.md
beaconhunter aggregate --results sensor-a.json sensor-b.json --out estate.json
```

`aggregate` merges findings from several sensors into one ranked view, which is how
you notice that the same destination is beaconed to from three hosts that have
nothing else in common. One host polling a weird address is a misconfiguration;
three hosts polling the same weird address is a campaign, and the destination is
the pivot.

## 5. The trap: 0.0% jitter is not proof

The most regular beacon on a network is often the least interesting thing on it,
because the tools that are supposed to be regular are very good at it. Two habits
that keep you honest:

- **Never escalate on regularity alone.** Escalate on the process, the destination
  or the payload, and use regularity to explain why you looked.
- **Never close a finding because the destination is famous.** A popular domain is
  a popularity discount in the score, not a clean bill of health - an implant
  beaconing to a CDN edge is the case that discount is worst at.

`docs/METHOD.md` has how each component is computed and where the 55.0 line comes
from; `comparison/` has the same captures run through RITA, so you can see what the
other tool reports on the same evidence before you trust either.

## What you should be able to do now

- Read an `analyze` line and know which number carries the claim (jitter, not score).
- Use `explain` to see which component produced the score, and argue with that
  component specifically.
- Turn a finding into the one question that needs the host, and answer it with `ss`
  and `ps`.
- Tell one host's odd poll from several hosts' shared odd destination.
- Recognize that the regular beacon is often the boring one.
