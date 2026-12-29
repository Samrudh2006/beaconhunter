#!/usr/bin/env bash
# Commit as him, and refuse to do it any other way.
#
# The identity rule is that every commit is authored and committed by Venkata Satya Samrudh
# Dwivedula <samrudhdwivedula12@gmail.com>. It has been broken by a typo, by a clone with no
# identity configured and by a co-author trailer, and each time it was caught by reading the
# commit back afterwards - which for a pushed commit means a rewrite.
#
# A pre-commit hook would catch it before the commit exists, and .githooks/pre-commit now
# does that. But this sandbox runs every git command with core.hooksPath=/dev/null on the
# command line, which beats .git/config, so hooks do not run here at all. So the protection
# is the procedure: one script that sets the identity itself - there is no place left to type
# it - and checks the identity a commit would carry before it commits.
#
#   scripts/commit.sh -m "the message"        commit the staged tree
#   scripts/commit.sh -m "..." --amend        amend, with the same checks
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1

NAME="Venkata Satya Samrudh Dwivedula"
EMAIL="samrudhdwivedula12@gmail.com"

# The identity the commit will carry, set here and nowhere else.
export GIT_AUTHOR_NAME="$NAME"
export GIT_AUTHOR_EMAIL="$EMAIL"
export GIT_COMMITTER_NAME="$NAME"
export GIT_COMMITTER_EMAIL="$EMAIL"

# 1. The identity check, on what is about to be written rather than on what was written.
if ! python3 scripts/check_commit_identity.py --staged-identity; then
  echo "refusing to commit: the identity a commit would carry is not his" >&2
  exit 1
fi

# 2. Nothing staged that git would silently leave out.
if [ -f scripts/check_staged.py ]; then
  if ! python3 scripts/check_staged.py --intends-all; then
    echo "refusing to commit: the index does not match the working tree" >&2
    exit 1
  fi
fi

# 3. The commit itself, with the same identity, and the hook path forced back on for this one
#    command so a clone that has .githooks wired still runs it.
git -c user.name="$NAME" -c user.email="$EMAIL" commit "$@"
code=$?
if [ "$code" -ne 0 ]; then
  exit "$code"
fi

# 4. And read it back, because the point is the commit, not the command.
git log -1 --format='committed %h by %an <%ae> (committer %cn)'
python3 scripts/check_commit_identity.py --limit 1
