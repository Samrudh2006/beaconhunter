#!/usr/bin/env python3
"""Name the commit the served site corresponds to, and the bytes a reader is served.

A reader of the published page has no clone and no tool. What they need is two facts they can
check with curl and a hash: which commit these bytes came from, and what those bytes hash to.

    <meta name="build" content="<full sha>">
    docs/build.json   {"commit": ..., "short": ..., "built": ..., "built_from": ...,
                       "html_sha256": ..., "pages": {path: sha256}}

Two rules decide the sha, and both were learned the hard way.

The named commit is the newest one that changed a file the site publishes - not HEAD, and not
the deploy run. That has one consequence worth stating: a commit that changes published content
cannot name itself, so it is followed by a stamp commit that names it. The stamp commit touches
only the stamp's own files, which are excluded from "published", so it does not move the answer -
the pair settles instead of chasing itself. The stamp's own files are excluded from "published": the pages that carry the
meta tag and build.json itself. Without that exclusion the stamp commit is always the newest
published commit and the stamp can only ever name itself.

The hash is over the bytes exactly as served, read as bytes. A normalised hash (line endings,
whitespace) gives a reader a false negative, and a check that fails on correct content teaches
people to stop checking.

Each hash is also resolved to a blob that is in the history, not only compared with the working
tree. A tree comparison answers "does the file on disk hash to this", and a stamp written over
an edit that was never committed hashes those bytes and matches it: the record then describes a
page no commit contains, and a reader who fetches that commit cannot reproduce the hash. So the
digest has to be the blob of the named commit, or of a later commit reachable from HEAD whose
only change to that page since the named commit is the stamp. It is the second case in practice,
because the label is inside the page's own bytes: a page that bakes its label in cannot contain
the label of the commit that contains it. The record's own file is exempt, since it is the thing
that would have to hash itself.

SOURCE_DATE_EPOCH dates a build, never a measurement. This file is a build artefact, so it
reads the epoch - but an epoch earlier than the repository's first commit is an environment
leak rather than a date, so it is printed, named against that first commit, refused, and the
newest published commit's own time is used instead. Whichever path produced the date is printed
beside it, so a reader can tell a build time from a measurement time.

    python3 scripts/stamp_build.py            # write the stamp
    python3 scripts/stamp_build.py --check    # verify it, as a reader would
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import re
import subprocess
import sys
import time

import atomic_io
import stage  # noqa: E402  (sibling module: points the index at what was written)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGES = ["docs/index.html", "docs/facts.html", "docs/demo/index.html"]
BUILD_JSON = "docs/build.json"
TAG = re.compile(r'<meta name="build" content="([^"]*)">')
# The same stamp, where a reader can see it. A meta tag is metadata: a page whose build line
# lives only there passes every check and shows nobody which build they are reading, which is
# what a reader check found when it went looking for the sha in the rendered text.
LINE = re.compile(r'<code data-build>([^<]*)</code>')
# The landing page is the one a reader arrives on, so the one that has to show the build in text
# rather than only in a meta tag. The other pages carry the tag and are checked for it.
LINE_REQUIRED = ("docs/index.html",)
# The stamp's own files. Excluded from "published", or the stamp names itself.
STAMP_FILES = set(PAGES) | {BUILD_JSON}


def git(*args: str) -> str:
    out = subprocess.run(["git", "-C", ROOT] + list(args), capture_output=True, text=True)
    return out.stdout.strip() if out.returncode == 0 else ""


def is_shallow() -> bool:
    return git("rev-parse", "--is-shallow-repository") == "true"


def published_paths() -> list:
    """Every tracked file the site publishes, minus the stamp's own files."""
    tracked = git("ls-files", "docs", "results").splitlines()
    return [path for path in tracked if path not in STAMP_FILES]


def published_commit() -> tuple:
    """(sha, subject) of the newest commit that changed a published file."""
    paths = ["docs", "results"] + [":!" + path for path in sorted(STAMP_FILES)]
    out = git("log", "-1", "--format=%H%x09%s", "--", *paths)
    if not out:
        return "", ""
    sha, _, subject = out.partition("\t")
    return sha, subject


def first_commit_time() -> int:
    root = git("rev-list", "--max-parents=0", "HEAD").split()
    if not root:
        return 0
    stamp = git("show", "-s", "--format=%ct", root[-1])
    return int(stamp) if stamp.isdigit() else 0


def built_date(commit: str) -> tuple:
    """(date, source) - and the source is printed, so a reader knows what kind of time it is."""
    epoch = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    first = first_commit_time()
    if epoch.isdigit():
        value = int(epoch)
        if first and value < first:
            print("SOURCE_DATE_EPOCH %d is earlier than the first commit (%s); it is an "
                  "environment leak, not a build date, so it is refused"
                  % (value, time.strftime("%Y-%m-%d", time.gmtime(first))), file=sys.stderr)
        else:
            return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(value)), "SOURCE_DATE_EPOCH"
    when = git("show", "-s", "--format=%ct", commit) if commit else ""
    if when.isdigit():
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(when))), "the published commit"
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(os.path.getmtime(os.path.join(ROOT, PAGES[0])))), "the page's mtime"


def sha256_of(path: str) -> str:
    with open(os.path.join(ROOT, path), "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def blob_sha256(path: str, commit: str) -> str:
    """The hash of `path` as committed at `commit`, or "" when that commit has no such file."""
    out = subprocess.run(["git", "-C", ROOT, "cat-file", "blob", "%s:%s" % (commit, path)],
                         capture_output=True)
    return hashlib.sha256(out.stdout).hexdigest() if out.returncode == 0 else ""


def digest_commit(path: str, digest: str, named: str) -> tuple:
    """(commit, examined) - the first commit at or after `named` whose blob hashes to `digest`.

    "" for the commit when none does, which is what a record of uncommitted bytes looks like.
    The chain is the named commit and then, in order, the commits after it that touched the
    path: the stamp commit is one of them, and nothing else should be.
    """
    chain = [named] + git("log", "--reverse", "--format=%H", "%s..HEAD" % named,
                          "--", path).split()
    for commit in chain:
        if blob_sha256(path, commit) == digest:
            return commit, len(chain)
    return "", len(chain)


def expected() -> dict:
    commit, subject = published_commit()
    date, source = built_date(commit)
    return {
        "commit": commit,
        "short": commit[:7],
        "subject": subject,
        "built": date,
        "built_from": source,
        "pages": {path: sha256_of(path) for path in PAGES},
        "html_sha256": sha256_of(PAGES[0]),
    }


def main(argv: list[str]) -> int:
    if shutil.which("git") is None:
        # git is the instrument this guard reads the repository with. Without it the guard
        # has not looked, so it cannot decide: 3, with the reason named, rather than a
        # traceback the aggregate would have to guess at.
        print("cannot decide: git is not on PATH, so this guard cannot look")
        return 3
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", help="verify instead of writing")
    args = parser.parse_args(argv)
    want = expected()
    if not want["commit"]:
        print("cannot decide: no git, or nothing published to name; the stamp is not checked here.")
        return 3
    problems = []
    resolved: dict = {}
    for path in PAGES:
        full = os.path.join(ROOT, path)
        if not os.path.exists(full):
            continue
        text = open(full, encoding="utf-8").read()
        found = TAG.search(text)
        line = LINE.search(text)
        if args.check:
            if not found:
                problems.append("%s carries no build stamp" % path)
            elif not line and path in LINE_REQUIRED:
                problems.append("%s carries no build line a reader can see, only the meta tag"
                                % path)
            elif line and want["commit"] and not want["commit"].startswith(line.group(1)) \
                    and not is_shallow():
                problems.append("%s shows build %s, the newest published commit is %s"
                                % (path, line.group(1), want["commit"][:7]))
            elif found.group(1) != want["commit"] and not is_shallow():
                problems.append("%s names %s, the newest published commit is %s"
                                % (path, found.group(1)[:12], want["commit"][:12]))
            continue
        tag = '<meta name="build" content="%s">' % want["commit"]
        text = TAG.sub(tag, text, count=1) if found else text.replace("</head>", tag + "\n</head>", 1)
        if line:
            text = LINE.sub('<code data-build>%s</code>' % want["commit"][:7], text, count=1)
        atomic_io.write_text(full, text)
        stage.refresh(full)
        # The hash is of the bytes after the tag is written: that is what a reader is served.
        want["pages"][path] = sha256_of(path)
    if PAGES and want["html_sha256"]:
        want["html_sha256"] = want["pages"][PAGES[0]]
    target = os.path.join(ROOT, BUILD_JSON)
    shallow = is_shallow()
    if args.check:
        if not os.path.exists(target):
            problems.append("%s is not there" % BUILD_JSON)
        else:
            have = json.load(open(target, encoding="utf-8"))
            # A shallow clone cannot answer "which commit is the newest published one": its
            # boundary commit carries every file as newly added, so the answer is always HEAD
            # and a correct stamp reads as stale. The hashes do not need history, so they are
            # still checked, and the commit fields are named as unchecked rather than passed.
            keys = ("pages", "html_sha256") if shallow else (
                "commit", "short", "built", "built_from", "html_sha256", "pages")
            for key in keys:
                if have.get(key) != want[key]:
                    problems.append("%s %s is %r, the tree says %r"
                                    % (BUILD_JSON, key, have.get(key), want[key]))
            # The label has to be true, not only the hashes. Every comparison above compares the
            # record with the working tree, so a stamp that runs before the commit that carries
            # the change names one commit while hashing another's bytes: each comparison passes
            # and the page renders a commit it is not. ioctrace shipped exactly that.
            #
            # These pages cannot be compared blob-for-blob with the commit they name, because the
            # label is inside their own bytes: a page that bakes its label in cannot contain the
            # label of the commit that contains it. So the comparison is the difference instead.
            # Between the named commit and HEAD, every changed line in a listed page has to be a
            # stamp line. Anything else means a page changed after the record was written, and the
            # label is describing bytes it never saw.
            named = str(have.get("commit") or "")
            if not shallow and named:
                ancestor = subprocess.run(["git", "-C", ROOT, "merge-base", "--is-ancestor",
                                           named, "HEAD"], capture_output=True)
                if ancestor.returncode != 0:
                    problems.append("%s names %s, which is not an ancestor of HEAD: the record is "
                                    "from another history" % (BUILD_JSON, named[:7]))
                else:
                    # Each digest has to be a blob this history contains. The comparisons above
                    # are against the working tree, and a stamp written over an uncommitted edit
                    # matches it while no commit holds those bytes.
                    for path, digest in sorted((have.get("pages") or {}).items()):
                        if os.path.basename(path) == os.path.basename(BUILD_JSON):
                            continue  # the record's own file: it cannot hash itself
                        commit, examined = digest_commit(path, str(digest), named)
                        if commit:
                            resolved[path] = commit
                            continue
                        problems.append(
                            "%s records %s as %s, and no blob at or after %s in this history "
                            "hashes to it (%d commit(s) examined): the record describes bytes "
                            "that are in no commit"
                            % (BUILD_JSON, path, str(digest)[:12], named[:7], examined))
                    for path in sorted((have.get("pages") or {})):
                        # If the record's digest is the blob at HEAD, the record describes exactly
                        # these bytes and nothing can have changed after it: the diff below has
                        # nothing to add, and for a generated page - whose content moves when a
                        # result file is added, without moving the published commit - it would
                        # otherwise refuse a record that is true.
                        if blob_sha256(path, "HEAD") == str((have.get("pages") or {})[path]):
                            continue
                        if os.path.basename(path) == os.path.basename(BUILD_JSON):
                            continue
                        diff = subprocess.run(["git", "-C", ROOT, "diff", "-U0", named, "HEAD",
                                               "--", path], capture_output=True, text=True)
                        changed = [line for line in diff.stdout.splitlines()
                                   if line[:1] in ("+", "-") and not line.startswith(("+++", "---"))]
                        # A changed line is a stamp line only if what is left after the stamp is
                        # removed is the same on both sides. Asking whether the line mentions
                        # "build" is not enough: the footer line carries the label and a date, and
                        # a date that moved would pass as a stamp change.
                        def stripped(line: str) -> str:
                            line = re.sub(r'<meta name="build" content="[^"]*">', "", line)
                            line = re.sub(r'<code data-build>[^<]*</code>', "", line)
                            line = re.sub(r'content="res-[0-9a-f]*"', 'content="res-"', line)
                            return line[1:].strip() if line[:1] in ("+", "-") else line.strip()
                        removed = [stripped(l) for l in changed if l.startswith("-")]
                        added = [stripped(l) for l in changed if l.startswith("+")]
                        # A line that is nothing but the stamp leaves nothing behind, so it is
                        # a stamp line whether it replaced an old one or was added on its own:
                        # a meta tag inserted on a fresh line is exactly that, and treating it
                        # as content refused a correct stamp the first time this ran against a
                        # page whose stamp line had to be created rather than rewritten.
                        not_stamp = [line for line in added if line and line not in removed]
                        dropped = [line for line in removed if line and line not in added]
                        if not_stamp:
                            problems.append("%s names %s, and %s changed after it in a way that is "
                                            "not the stamp (%r): the record describes bytes from "
                                            "another commit" % (BUILD_JSON, named[:7], path,
                                                                not_stamp[0][:70]))
                        elif dropped:
                            # The same test the other way: a line of content removed after the
                            # record was written is a change too, and only checking additions
                            # would let a page lose a paragraph and still name this commit.
                            problems.append("%s names %s, and %s lost a line after it that is "
                                            "not the stamp (%r): the record describes bytes from "
                                            "another commit" % (BUILD_JSON, named[:7], path,
                                                                dropped[0][:70]))
        for problem in problems:
            print("STALE: " + problem)
        if shallow:
            print("%d page(s) and %s examined, %d problem(s); the commit cannot be checked in a "
                  "shallow clone, so only the hashes were" % (len(PAGES), BUILD_JSON, len(problems)))
        else:
            print("%d page(s) and %s examined, %d problem(s); the newest published commit is %s"
                  % (len(PAGES), BUILD_JSON, len(problems), want["short"]))
            hashed = [path for path in (have.get("pages") or {})
                      if os.path.basename(path) != os.path.basename(BUILD_JSON)]
            if hashed:
                where = ", ".join(sorted({commit[:7] for commit in resolved.values()}))
                print("%d of %d page digest(s) resolve to a blob in this history%s"
                      % (len(resolved), len(hashed), (": at " + where) if where else ""))
        return 1 if problems else 0
    atomic_io.write_text(target, json.dumps(want, indent=1, sort_keys=True) + "\n")
    stage.refresh(target)
    print("%d page(s) stamped with build %s (%s), built %s from %s"
          % (len(PAGES), want["short"], want["subject"][:48], want["built"], want["built_from"]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
