"""The server fingerprint table has to show the JA4S the engine computes.

JA4S landed in the engine and in the committed results, and for one pass it was in the data
and in nobody's view: the console's server table listed JA3S, version, cipher, flows and the
servers seen, and the new column did not exist. A fingerprint a reader cannot see is a
capability the page does not have, so these tests hold the column, the data behind it and the
two edges the note has to keep saying out loud.
"""

import json
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCE = os.path.join(ROOT, "beaconhunter", "web", "app.js")
BUILT = os.path.join(ROOT, "docs", "demo", "app.js")
CAPTURES = os.path.join(ROOT, "docs", "demo", "captures")

# t<version><extension count><ALPN>_<cipher>_<extension hash>: two chars each for the version
# and the count, the ALPN code, four hex for the cipher and twelve for the hash.
SHAPE = re.compile(r"^[tqd][0-9a-z]{6}_[0-9a-f]{4}_[0-9a-f]{12}$")


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


class ServerFingerprintTable(unittest.TestCase):
    def test_the_table_renders_a_ja4s_column_from_the_data(self):
        for path in (SOURCE, BUILT):
            text = read(path)
            self.assertIn('data-label="JA4S"', text,
                          "%s does not render a JA4S cell" % os.path.relpath(path, ROOT))
            self.assertIn("j.ja4s", text,
                          "%s renders the column but not from the capture's ja4s" %
                          os.path.relpath(path, ROOT))

    def test_the_note_keeps_saying_what_ja4s_does_not_cover(self):
        text = read(SOURCE)
        self.assertIn("not shaped as RFC 7301", text,
                      "the note stopped saying how a malformed ALPN is read")
        self.assertIn("QUIC and DTLS is not computed", text,
                      "the note stopped saying JA4S covers TLS over TCP only")

    def test_every_capture_with_server_fingerprints_carries_a_well_formed_ja4s(self):
        checked = 0
        for name in sorted(os.listdir(CAPTURES)):
            if not name.endswith(".json"):
                continue
            with open(os.path.join(CAPTURES, name), encoding="utf-8") as fh:
                data = json.load(fh)
            for entry in data.get("ja3s") or []:
                checked += 1
                value = entry.get("ja4s")
                self.assertTrue(value, "%s: a server fingerprint carries no ja4s" % name)
                self.assertRegex(value, SHAPE,
                                 "%s: %r is not a JA4S fingerprint" % (name, value))
        self.assertGreater(checked, 100,
                           "only %d server fingerprints were examined, so this proved little"
                           % checked)


if __name__ == "__main__":
    unittest.main()
