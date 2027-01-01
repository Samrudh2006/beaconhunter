#!/usr/bin/env bash
# Commit as him, and refuse to do it any other way.
#
# The identity rule is that every commit is authored and committed by Venkata Satya Samrudh
# Dwivedula <samrudhdwivedula12@gmail.com>. It has been broken by a typo, by a clone with no
# identity configured and by a co-author trailer, and each time it was caught by reading the
# commit back afterwards - which for a pushed commit means a rewrite.
#
# A pre-commit hook catches it before the commit exists, and .githooks/pre-commit now does
# that. This sandbox injects core.hooksPath=/dev/null through GIT_CONFIG_PARAMETERS, which
# beats .git/config - but a later -c on the same command line beats the injected one, so a
# hook runs exactly when the commit command re-enables it. That is what this script does, and
# it also does the checks itself, so the rule holds whether or not a hook fires: enforcement
# is not left to a flag somebody has to remember.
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
#    First make the staging true: git add skips a file whose stat the index remembers (this box
#    sets core.checkStat=false) and skips an assume-unchanged path whatever its bytes are, so
#    check_staged can refuse work the lane did stage - and a lane refused here commits by hand.
#    index_repair compares the index blob with the hash of the bytes on disk and stages what
#    differs, so a refusal below means the repair failed, not that the lane should retry.
if [ -f scripts/index_repair.py ]; then
  if ! python3 scripts/index_repair.py; then
    echo "refusing to commit: the index could not be made to carry the working tree" >&2
    exit 1
  fi
fi
if [ -f scripts/check_staged.py ]; then
  if ! python3 scripts/check_staged.py --intends-all; then
    echo "refusing to commit: the index does not match the working tree" >&2
    exit 1
  fi
fi

# 3. The commit itself, with the same identity, and the hook path re-enabled for this one
#    command: a later -c beats the injected /dev/null, so the hook actually runs.
git -c user.name="$NAME" -c user.email="$EMAIL" -c core.hooksPath=.githooks commit "$@"
code=$?
if [ "$code" -ne 0 ]; then
  exit "$code"
fi

# 4. And read it back, because the point is the commit, not the command.
git log -1 --format='committed %h by %an <%ae> (committer %cn)'
python3 scripts/check_commit_identity.py --limit 1 || exit $?

# 5. A commit that changed a published file cannot name itself, so the build stamp needs the
#    commit that follows it. Doing that here makes it one command instead of a rule to remember -
#    I forgot it twice, and both times the gate found it after the fact.
if [ -z "${BH_NO_STAMP_FOLLOWUP:-}" ] && [ -f scripts/stamp_build.py ]; then
  # Every stamp, not just the build one: a results/ change moves the facts citation and the page
  # data stamp as well, and each of them has caught me after the fact once today.
  python3 scripts/stamp_facts.py --write >/dev/null 2>&1 || exit $?
  python3 scripts/stamp_data_commit.py >/dev/null 2>&1 || exit $?
  python3 scripts/stamp_build.py >/dev/null 2>&1 || exit $?
  if [ -n "$(git status --porcelain)" ]; then
    git add -A
    BH_NO_STAMP_FOLLOWUP=1 bash "$ROOT/scripts/commit.sh" -m "build stamp: name the content commit" \
      || exit $?
  fi
fi
