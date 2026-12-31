#!/usr/bin/env bash
# Run the gate so it can be started, watched and finished across separate calls.
#
# The problem this solves: check_all.py takes about a minute on a quiet box and more
# when the machine is busy, so a caller with a hundred-second budget kills it - and a
# gate killed by a timeout reports nothing. Worse, the natural workaround is to pipe it
# through tail and read the pipe's status, which turns a red gate green. A gate people
# skip is not a gate.
#
# So the gate runs as a background process whose output goes to a log, the return code
# is captured on the next line of the wrapper, and a state file lets a second call
# resume where the first stopped. check_all.py records each guard as it passes and
# skips those on --resume; the first non-zero stops it, because that is the answer.
#
# What this does NOT promise, measured rather than assumed: that the gate outlives the
# call that started it. In this sandbox a run started here and polled in the next call
# survived that boundary once - the state file went from 9 guards green to 19 - and then
# died without writing an exit code. Other lanes measured the kill outright. So the
# reliable use is start and --wait inside one call, which is what every green reported
# from this repository did; a gate that cannot finish in one call wants sharding, not
# detachment. --resume still earns its place for a run killed mid-sweep by a timeout.
#
#   scripts/gate.sh                start the gate, or report the run already going
#   scripts/gate.sh --status       exit with the gate's code (2 while it is still running)
#   scripts/gate.sh --wait 90      poll for up to 90s, then report
#   scripts/gate.sh --restart      kill any run, clear the state, start fresh
#   scripts/gate.sh --regen        regenerate every stamp, then start the gate
#   scripts/gate.sh --log          print the log path and its last 20 lines
#   GATE="python3 scripts/check_figures.py" scripts/gate.sh   run a single gate this way
#
# Exit codes: 0 green, the gate's own code when it failed, 2 when it has not finished.
# 2 is deliberately not 0: an unfinished run is not a pass.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# Per repository: two checkouts on one box must not share a run, a log or a state
# file, or one clone's green reads as another's.
RUN_DIR="${GATE_DIR:-${TMPDIR:-/tmp}/bh-gate-$(printf '%s' "$ROOT" | cksum | cut -d' ' -f1)}"
LOG="$RUN_DIR/gate.log"
STATE="$RUN_DIR/state"
CODE="$RUN_DIR/exit"
PIDFILE="$RUN_DIR/pid"
GATE="${GATE:-python3 scripts/check_all.py --state $STATE --resume}"

mkdir -p "$RUN_DIR"

alive() {
  [ -f "$PIDFILE" ] || return 1
  local pid started now
  read -r pid started < "$PIDFILE" || return 1
  [ -n "$pid" ] || return 1
  kill -0 "$pid" 2>/dev/null || return 1
  # A bare pid is not an identity: pids are reused, and a stale pid file that happens to
  # name some unrelated live process reads as "still running" forever. The kernel's start
  # time for the process pins it - the same pid with a different start time is a different
  # process.
  # A finished process can sit as a zombie until its parent reaps it, and a zombie still
  # answers kill -0 and still carries its start time. It is not running, and a wrapper
  # that called it running would refuse every later start.
  local state
  state="$(awk '{print $3}' "/proc/$pid/stat" 2>/dev/null)"
  [ "$state" = "Z" ] && return 1
  now="$(awk '{print $22}' "/proc/$pid/stat" 2>/dev/null)"
  [ -n "$now" ] && [ "$now" = "$started" ]
}

status() {
  # The exit file is the truth, not the pid: a finished process can still answer kill -0
  # while it is a zombie, and a wrapper that reported "running" for a finished gate would
  # be as wrong as one that reported a pass it never saw.
  if [ -f "$CODE" ]; then
    local code
    code="$(cat "$CODE")"
    echo "finished: exit $code, log $LOG"
    echo "  $(grep -E '^(all guards pass|[0-9]+ guard\(s\) failed|stopped at the first)' "$LOG" 2>/dev/null | tail -n 1)"
    return "$code"
  fi
  if alive; then
    echo "running: pid $(cut -d' ' -f1 "$PIDFILE"), log $LOG"
    echo "  $(tail -n 1 "$LOG" 2>/dev/null)"
    return 2
  fi
  echo "no gate has run here yet, or the last run was killed before it wrote a code: $RUN_DIR"
  return 2
}

start() {
  # A finished run left its code behind; that is a result, not a reason to refuse a new
  # run. Only a live process blocks a start.
  if [ -f "$CODE" ] && ! alive; then
    rm -f "$CODE" "$PIDFILE"
  fi
  if alive; then
    echo "already running: pid $(cut -d' ' -f1 "$PIDFILE")"
    return 2
  fi
  : > "$LOG"
  rm -f "$CODE"
  cd "$ROOT" || return 1
  # The gate runs in its own shell so its status is the shell's status: no pipe on the
  # gate itself, ever, and the log is where the output goes. setsid puts it in its own
  # session, so a caller that cleans up its process group on return does not kill the
  # gate halfway through and leave a red-looking silence. The pid is recorded in this
  # shell, not from inside a subshell, so killing it later kills the gate.
  if command -v setsid >/dev/null 2>&1; then
    setsid bash -c "$GATE > '$LOG' 2>&1; echo \$? > '$CODE'" < /dev/null > /dev/null 2>&1 &
  else
    bash -c "$GATE > '$LOG' 2>&1; echo \$? > '$CODE'" < /dev/null > /dev/null 2>&1 &
  fi
  echo "$! $(awk '{print $22}' "/proc/$!/stat" 2>/dev/null)" > "$PIDFILE"
  echo "started: pid $(cut -d' ' -f1 "$PIDFILE"), log $LOG"
  return 2
}

# Every generator whose output a guard checks, in the order that settles: figures first,
# then the stamps that name them, then the pages built from both, then the counts. A patch
# that changes page bytes invalidates a stamp that names those bytes, so applying a patch
# and regenerating the stamps is one operation - and it lives here, because it is
# repo-local knowledge another lane cannot have.
regen() {
  cd "$ROOT" || return 1
  local step code
  for step in \
    "scripts/render_figures.py" \
    "scripts/stamp_facts.py --write" \
    "scripts/render_llms.py" \
    "scripts/render_declared_section.py --write" \
    "scripts/build_static.py" \
    "scripts/stamp_data_commit.py" \
    "scripts/stamp_build.py" \
    "scripts/check_test_count.py --write"; do
    echo "regen: python3 $step"
    # Bare, no pipe: the step's own status is the status, and the first non-zero stops.
    python3 $step
    code=$?
    if [ "$code" -ne 0 ]; then
      echo "regen stopped: python3 $step exited $code" >&2
      return "$code"
    fi
  done
  echo "regen: every stamp regenerated"
  return 0
}

case "${1:---start}" in
  --status)
    status
    ;;
  --log)
    echo "$LOG"
    tail -n 20 "$LOG" 2>/dev/null
    ;;
  --wait)
    limit="${2:-60}"
    waited=0
    while [ ! -f "$CODE" ] && alive && [ "$waited" -lt "$limit" ]; do
      sleep 2
      waited=$((waited + 2))
    done
    status
    ;;
  --restart)
    if alive; then
      kill "$(cut -d' ' -f1 "$PIDFILE")" 2>/dev/null
      sleep 1
    fi
    rm -f "$STATE" "$CODE" "$PIDFILE" "$LOG"
    start
    ;;
  --start)
    start
    ;;
  --regen)
    regen
    regen_code=$?
    if [ "$regen_code" -ne 0 ]; then
      echo "the gate was not started: regeneration failed" >&2
      exit "$regen_code"
    fi
    start
    ;;
  *)
    echo "usage: scripts/gate.sh [--start|--status|--wait SECONDS|--restart|--log]" >&2
    exit 64
    ;;
esac
