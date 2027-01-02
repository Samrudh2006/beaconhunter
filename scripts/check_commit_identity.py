"""Every commit on this repository carries his identity and nothing else.

The rule is his: author *and* committer are Venkata Satya Samrudh Dwivedula
<samrudhdwivedula12@gmail.com>, with no agent, bot or tool name in either field.
It was broken twice by accident - once by a clone with no identity configured,
once by a co-author trailer - and both times it was caught by reading the commit
back rather than by anything in the repository.

This is that reading, in three places: a test that runs on every `python -m
unittest`, a CI step that runs on every push, and a pre-commit hook for a clone
that has `git config core.hooksPath .githooks`.

    python scripts/check_commit_identity.py                  # every commit in the history
    python scripts/check_commit_identity.py --limit 500      # a longer history
    python scripts/check_commit_identity.py --staged-identity # what a commit would use now
"""
from __future__ import annotations

import argparse
import os
import shutil
import re
import subprocess
import sys
from typing import Optional, List, Tuple

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

NAME = "Venkata Satya Samrudh Dwivedula"
EMAIL = "samrudhdwivedula12@gmail.com"

# Other names that are still him, each valid only with EMAIL below - the name check
# is separate from the email check, and the email check is unconditional, so a
# commit that uses one of these with any other address still fails.
#   Samrudh2006  the GitHub handle, which the web editor writes as the author name
#   Samrudh      his first name alone; seven commits on 25 Dec between 01:27 and
#                02:08 used it as the committer, in the same hours the sandbox was
#                committing under an identity nobody had set. It is his name and his
#                address, so it passes; it is here rather than widened further,
#                because the next variant after a first name is somebody else.
ALSO_HIS_NAMES = ("Samrudh2006", "Samrudh")

# GitHub's own web-flow identity, which is the committer on every pull-request
# merge made in the browser. It is the forge recording a merge, not a person or
# a tool taking credit for the work, and rewriting merge history to remove it
# would be a worse change than allowing it. Allowed as a committer only: an
# author line with this identity is still refused.
MERGE_COMMITTER = ("GitHub", "noreply@github.com")

# Names that mean something other than him wrote the commit. A word-boundary
# match, so "agent" in a subject line is fine and "Instinct Agent" is not.
FORBIDDEN_NAME = re.compile(r"\b(instinct|agent|claude|copilot|openai|anthropic|bot|gpt|llm)\b", re.I)


def identity_problems(name: str, email: str, role: str, ref: str = "") -> List[str]:
    """Everything wrong with one identity, as sentences a person can act on."""
    problems = []
    where = (" (%s)" % ref) if ref else ""
    if role == "committer" and (name.strip(), email.strip().lower()) == MERGE_COMMITTER:
        return problems
    if email.strip().lower() != EMAIL:
        problems.append(
            "%s email%s is %r, and every commit on this repository must be %s"
            % (role, where, email, EMAIL)
        )
    if FORBIDDEN_NAME.search(name or ""):
        problems.append(
            "%s name%s is %r, which names an agent or a bot; it must be %r"
            % (role, where, name, NAME)
        )
    if (name or "").strip() not in (NAME,) + ALSO_HIS_NAMES and not FORBIDDEN_NAME.search(name or ""):
        problems.append(
            "%s name%s is %r, and every commit on this repository must be %r or %s"
            % (role, where, name, NAME, " or ".join(repr(n) for n in ALSO_HIS_NAMES))
        )
    return problems


def shallow_clone(root: str = ROOT) -> bool:
    """Whether this clone has a truncated history.

    A guard that reads history has to know when it cannot see it. On 2026-12-31 four lanes
    found a checkout at the default depth running this kind of check: it read one commit and
    printed a green line, which is a true number and a false claim.
    """
    out = subprocess.run(["git", "-C", root, "rev-parse", "--is-shallow-repository"],
                         capture_output=True, text=True)
    return out.stdout.strip() == "true"


def history(limit: Optional[int] = None) -> List[Tuple[str, str, str, str, str]]:
    """(ref, author name, author email, committer name, committer email) per commit.

    Every commit, not the last N. A window is the wrong shape for this check: the
    commits that matter most in a long session are exactly the ones a window
    leaves behind, and a repository that has been quiet for a while can carry a
    bad commit from months ago that no window will ever read again.
    """
    command = ["git", "-C", ROOT, "log", "--format=%h%x00%an%x00%ae%x00%cn%x00%ce"]
    if limit is not None:
        command[4:4] = ["-n", str(limit)]
    out = subprocess.run(
        command,
        capture_output=True,
        text=True,
    )
    if out.returncode != 0:
        return []
    commits = []
    for line in out.stdout.splitlines():
        parts = line.split("\x00")
        if len(parts) == 5:
            commits.append(tuple(parts))
    return commits


def check_history(limit: Optional[int] = None) -> List[str]:
    problems: List[str] = []
    commits = history(limit)
    if not commits:
        return problems
    for ref, an, ae, cn, ce in commits:
        problems += identity_problems(an, ae, "author", ref)
        problems += identity_problems(cn, ce, "committer", ref)
    return problems


# A trailer that credits somebody else, in a commit message or a tag message. The commit
# identity is not the only place a second name gets written: one commit here was clean in both
# fields and still carried "Co-Authored-By: Claude <noreply@anthropic.com>" in its body, and a
# tag is a separate object with its own tagger and its own message.
CO_AUTHOR = re.compile(r"^\s*Co-Authored-By:", re.I | re.M)


def annotated_tags(root: str = ROOT) -> List[Tuple[str, str, str, str]]:
    """(name, tagger name, tagger email, message) for every annotated tag.

    A lightweight tag records no tagger at all, so there is no identity to check and it is
    skipped; an annotated tag has one, and nothing else in this repository reads it.
    """
    out = subprocess.run(
        ["git", "-C", root, "for-each-ref",
         "--format=%(refname:short)%00%(objecttype)%00%(taggername)%00%(taggeremail)%00%(contents)",
         "refs/tags"],
        capture_output=True, text=True)
    if out.returncode != 0:
        return []
    tags = []
    for line in out.stdout.splitlines():
        parts = line.split("\x00")
        if len(parts) == 5 and parts[1] == "tag":
            tags.append((parts[0], parts[2], parts[3], parts[4]))
    return tags


def tag_problems(root: str = ROOT) -> List[str]:
    problems: List[str] = []
    for name, tagger_name, tagger_email, message in annotated_tags(root):
        problems += identity_problems(tagger_name, tagger_email, "tagger", name)
        if CO_AUTHOR.search(message):
            problems.append("tag %s carries a Co-Authored-By trailer: a tag is not covered by the "
                            "commit check, and its message is as public as the commit's" % name)
    return problems


def trailer_problems(root: str = ROOT) -> List[str]:
    out = subprocess.run(["git", "-C", root, "log", "--format=%h%x01%B%x02"],
                         capture_output=True, text=True)
    if out.returncode != 0:
        return []
    problems: List[str] = []
    for record in out.stdout.split("\x02"):
        record = record.strip("\n")
        if not record or "\x01" not in record:
            continue
        ref, _, body = record.partition("\x01")
        if CO_AUTHOR.search(body):
            problems.append("commit %s carries a Co-Authored-By trailer; no commit here credits "
                            "anybody but him" % ref.strip())
    return problems


def staged_identity() -> List[str]:
    """What the next commit would record, before it is made.

    A clone where git cannot resolve an identity at all is the case that produced
    the first bad commit, so it is a problem rather than a reason to skip: git
    falls back to whatever the environment offers, and that fallback is what put
    a tool name on the author line. CI therefore sets the identity before it runs
    this, instead of this passing because nothing could be read.
    """
    problems = []
    for role, var in (("author", "GIT_AUTHOR_IDENT"), ("committer", "GIT_COMMITTER_IDENT")):
        out = subprocess.run(["git", "-C", ROOT, "var", var], capture_output=True, text=True)
        if out.returncode != 0:
            problems.append(
                "%s identity: git cannot resolve one in this clone, so a commit here would "
                "record whatever the environment falls back to. Set user.name and user.email "
                "to %s <%s>." % (role, NAME, EMAIL))
            continue
        # "Name <email> 1700000000 +0000"
        text = out.stdout.strip()
        match = re.match(r"^(.*?)\s*<([^>]*)>", text)
        if not match:
            continue
        problems += identity_problems(match.group(1), match.group(2), role, "about to be committed")
    return problems


def main(argv=None) -> int:
    if shutil.which("git") is None:
        # git is the instrument this guard reads the repository with. Without it the guard
        # has not looked, so it cannot decide: 3, with the reason named, rather than a
        # traceback the aggregate would have to guess at.
        print("cannot decide: git is not on PATH, so this guard cannot look")
        return 3
    parser = argparse.ArgumentParser(description="fail when a commit is not his")
    parser.add_argument("--limit", type=int, default=None,
                        help="only this many commits; the default is every commit in the history")
    parser.add_argument("--staged-identity", action="store_true")
    args = parser.parse_args(argv)

    if not args.staged_identity and shallow_clone():
        # No %d here: --limit defaults to None, and formatting None with %d raises before the
        # refusal is ever printed, so the guard crashed instead of refusing. A crash is not a
        # verdict, and a refusal nobody can read is not one either.
        print("REFUSED: this clone is shallow, so the commits it carries are not the history "
              "this check reads. A shallow clone answers with the commits it has and reads "
              "green while seeing one. Fetch the full history - actions/checkout with "
              "fetch-depth: 0, or git fetch --unshallow - and run again.", file=sys.stderr)
        return 3
    problems = staged_identity() if args.staged_identity else (
        check_history(args.limit) + tag_problems() + trailer_problems())
    if problems:
        for problem in problems:
            print("FAIL: %s" % problem, file=sys.stderr)
        if args.staged_identity:
            print("\nSet it before committing:\n  git config user.name \"%s\"\n  git config user.email %s"
                  % (NAME, EMAIL), file=sys.stderr)
        return 1
    if args.staged_identity:
        print("identity ok: %s <%s>" % (NAME, EMAIL))
    else:
        commits = history(args.limit)
        where = ("all %d commits" % len(commits)) if args.limit is None else \
                ("the last %d commits" % min(args.limit, len(commits)))
        print("every one of %s is %s <%s> as author and committer, %d annotated tag(s) carry "
              "his tagger identity, and no message carries a Co-Authored-By trailer"
              % (where, NAME, EMAIL, len(annotated_tags())))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
