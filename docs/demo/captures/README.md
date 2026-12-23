# Sample capture

`dns-tunnel-iodine.pcap` is a real packet capture, not a fixture written for
this page. It is the DNS-tunnel example published by Elastic in
[elastic/examples](https://github.com/elastic/examples/tree/master/Security%20Analytics/dns_tunnel_detection)
(Apache License 2.0), downloaded unmodified.

- sha256 `91fd221e07107507c8327a9d9487cd7f7531a1fd87cf543b1a76160ff0609b7b`
- 77,524 bytes, 438 packets, 24.5 s
- the same capture as the `elastic-dns-tunnel-iodine` row of the measured
  corpus, so its result here is the DNS row of the README's detector table

The console's **Load sample capture** button fetches this file and runs it
through the engine in a Web Worker, so the finding comes from the same code the
evaluation uses. Reproduce it without a browser:

    python3 -m beaconhunter analyze docs/demo/captures/dns-tunnel-iodine.pcap

The other files in this directory are the pre-analysed JSON for the corpus
captures; this one is the capture itself, kept small enough to ship with the
site.
