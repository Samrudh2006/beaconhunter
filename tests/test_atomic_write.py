"""A killed write leaves the previous page, and the guard says so when it does not.

The fault this comes from is measured, not imagined: a gate run on this box was
interrupted mid-write and docs/index.html came back as 0 bytes, and the next run went red
on a figure guard with a content diagnosis. So there are two things to hold: the write
path never exposes a partial file, and a page that is already partial is named as partial.
"""

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import atomic_io  # noqa: E402
import check_page_complete  # noqa: E402
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from temp_root import mkcase  # noqa: E402

# A child that writes `text` the plain way, pausing between the truncate and the fill so a
# parent can kill it in the window. That window is the whole point: open(path, "w") empties
# the file before it puts anything in it.
PLAIN_CHILD = """
import sys, time
path, text = sys.argv[1], sys.argv[2]
with open(path, "w", encoding="utf-8") as fh:
    fh.write(text[:10])
    fh.flush()
    time.sleep(5)
    fh.write(text[10:])
"""

# The atomic child is killed inside the write itself, not after it: fsync is the moment
# between the temp file holding the new text and the move onto the target, and slowing it
# down puts the kill there deterministically.
ATOMIC_CHILD = """
import os, sys, time
sys.path.insert(0, %r)
import atomic_io
path, text = sys.argv[1], sys.argv[2]
real = os.fsync
def slow(fd):
    real(fd)
    time.sleep(5)
os.fsync = slow
atomic_io.write_text(path, text)
""" % (os.path.join(ROOT, "scripts"),)


def killed_write(child_source, path):
    proc = subprocess.Popen([sys.executable, "-c", child_source, path, "x" * 40000])
    time.sleep(0.5)
    proc.send_signal(signal.SIGKILL)
    proc.wait()
    with open(path, "rb") as handle:
        return handle.read()


class AtomicWriteTest(unittest.TestCase):
    def test_replaces_content(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "page.html")
            atomic_io.write_text(path, "<html>old</html>")
            atomic_io.write_text(path, "<html>new</html>")
            with open(path, encoding="utf-8") as handle:
                self.assertEqual(handle.read(), "<html>new</html>")

    def test_keeps_the_mode(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "page.html")
            atomic_io.write_text(path, "a")
            os.chmod(path, 0o640)
            atomic_io.write_text(path, "b")
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o640)

    def test_a_new_file_gets_the_mode_a_plain_open_would_have_made(self):
        # mkstemp makes the temporary 0600 and os.replace keeps its mode, so without a
        # chmod before the move every file this writes would narrow to owner-only. The
        # other direction is just as wrong: a literal 0644 ignores a restrictive umask
        # and hands back a file the process asked to keep private as world-readable.
        for umask in (0o022, 0o077, 0o002):
            with tempfile.TemporaryDirectory() as folder:
                path = os.path.join(folder, "new.html")
                previous = os.umask(umask)
                try:
                    atomic_io.write_text(path, "x")
                finally:
                    os.umask(previous)
                self.assertEqual(os.stat(path).st_mode & 0o777, 0o666 & ~umask,
                                 "umask %s" % oct(umask))

    def test_a_rewrite_keeps_the_target_mode_under_any_umask(self):
        for umask in (0o022, 0o077, 0o002):
            with tempfile.TemporaryDirectory() as folder:
                path = os.path.join(folder, "page.html")
                with open(path, "w", encoding="utf-8") as handle:
                    handle.write("before")
                os.chmod(path, 0o640)
                previous = os.umask(umask)
                try:
                    atomic_io.write_text(path, "after")
                finally:
                    os.umask(previous)
                self.assertEqual(os.stat(path).st_mode & 0o777, 0o640,
                                 "umask %s" % oct(umask))

    def test_a_failed_replace_leaves_the_old_file_and_no_temp(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "page.html")
            atomic_io.write_text(path, "the page that was there")
            with mock.patch("os.replace", side_effect=OSError("disk full")):
                with self.assertRaises(OSError):
                    atomic_io.write_text(path, "the page that was not")
            with open(path, encoding="utf-8") as handle:
                self.assertEqual(handle.read(), "the page that was there")
            self.assertEqual([n for n in os.listdir(folder) if n.startswith(".atomic-")], [])

    def test_a_killed_plain_write_leaves_nothing_and_a_killed_atomic_write_leaves_the_page(self):
        with tempfile.TemporaryDirectory() as folder:
            plain = os.path.join(folder, "plain.html")
            with open(plain, "w", encoding="utf-8") as handle:
                handle.write("<html>the page that was there</html>")
            partial = killed_write(PLAIN_CHILD, plain)
            # A prefix, and a short one: whatever the kill lands on, the plain path leaves
            # the page holding some leading piece of the new text and none of the old.
            self.assertTrue(partial and (b"x" * 40000).startswith(partial) and len(partial) < 40000,
                            partial)
            atomic = os.path.join(folder, "atomic.html")
            with open(atomic, "w", encoding="utf-8") as handle:
                handle.write("<html>the page that was there</html>")
            self.assertEqual(killed_write(ATOMIC_CHILD, atomic),
                             b"<html>the page that was there</html>")


class PageCompleteTest(unittest.TestCase):
    def root_with(self, page_bytes, writer_source="import atomic_io\natomic_io.write_text(p, t)\n"):
        folder = mkcase()
        os.makedirs(os.path.join(folder, "docs"))
        with open(os.path.join(folder, "docs", "index.html"), "wb") as handle:
            handle.write(page_bytes)
        with open(os.path.join(folder, "scripts.py"), "w", encoding="utf-8") as handle:
            handle.write(writer_source)
        return folder

    def test_an_empty_page_is_named_as_truncated(self):
        folder = self.root_with(b"")
        with mock.patch.object(check_page_complete, "WRITERS", ["scripts.py"]):
            found = check_page_complete.problems(folder)
        self.assertTrue(any("is 0 bytes" in line for line in found), found)

    def test_a_page_without_its_closing_tag_is_named(self):
        folder = self.root_with(b"<html><body>" + b"x" * 600)
        with mock.patch.object(check_page_complete, "WRITERS", ["scripts.py"]):
            found = check_page_complete.problems(folder)
        self.assertTrue(any("does not end with </html>" in line for line in found), found)

    def test_a_whole_page_passes(self):
        folder = self.root_with(b"<html><body>" + b"x" * 600 + b"</body></html>\n")
        with mock.patch.object(check_page_complete, "WRITERS", ["scripts.py"]):
            self.assertEqual(check_page_complete.problems(folder), [])

    def test_a_writer_that_does_not_use_atomic_io_is_named(self):
        folder = self.root_with(b"<html></html>", writer_source="open(p, 'w').write(t)\n")
        with mock.patch.object(check_page_complete, "WRITERS", ["scripts.py"]):
            found = check_page_complete.problems(folder)
        self.assertTrue(any("without atomic_io.write_text" in line for line in found), found)

    def test_every_named_writer_is_in_the_repository(self):
        missing = [n for n in check_page_complete.WRITERS
                   if not os.path.exists(os.path.join(ROOT, n))]
        self.assertEqual(missing, [])


if __name__ == "__main__":
    unittest.main()
