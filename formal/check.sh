#!/bin/sh
# Checks the model of the record with TLC: Record.cfg must find nothing, each planted fault and
# the code before the key states had their checksum must give two slashable messages, each fault
# planted in the mark a first screen that says something untrue, and reach.cfg must reach a key
# that signs again after an update.
#
#   sh formal/check.sh
#
# Needs Java 11 or later. TLC 1.7.4 is fetched once and checked against its sha256; set
# TLA2TOOLS to use a copy of your own, and WORKERS to use fewer cores than all.
set -eu
cd "$(dirname "$0")"

JAR=${TLA2TOOLS:-${TMPDIR:-/tmp}/tla2tools-1.7.4.jar}
SHA=936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88
if [ ! -f "$JAR" ]; then
    curl -fsSL -o "$JAR" https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar
fi
echo "$SHA  $JAR" | sha256sum -c - >/dev/null || { echo "$JAR: not the expected tla2tools.jar"; exit 1; }

WORKERS=${WORKERS:-$(nproc 2>/dev/null || echo 1)}
LOG=${TMPDIR:-/tmp}/tlc-record.log
failed=0

# check CONFIG EXPECTED: TLC's output must hold the line EXPECTED.
check() {
    meta=${TMPDIR:-/tmp}/tlc-states-$$
    java -XX:+UseParallelGC -cp "$JAR" tlc2.TLC -deadlock -workers "$WORKERS" -cleanup \
        -metadir "$meta" -config "$1" Record >"$LOG" 2>&1 || true
    rm -rf "$meta"
    states=$(grep -E '^[0-9,]+ states generated' "$LOG" | tail -1 | sed 's/.* states generated, \([0-9,]*\) distinct.*/\1/')
    if grep -q "$2" "$LOG"; then
        echo "ok   $1: $2 ($states distinct states)"
    else
        echo "FAIL $1: expected \"$2\""
        tail -30 "$LOG"
        failed=1
    fi
}

check Record.cfg "Model checking completed. No error has been found."
for fault in target_below no_source sign_first one_copy first_copy unchecked_sign unchecked_states; do
    check "fault-$fault.cfg" "Invariant Safe is violated"
done
for fault in mark_at_start no_mark; do
    check "fault-$fault.cfg" "Invariant WarnsTrue is violated"
done
for fault in mark_after mark_on_states; do
    check "fault-$fault.cfg" "Invariant WarnsCut is violated"
done
check reach.cfg "Invariant NotReached is violated"

if [ "$failed" -ne 0 ]; then
    exit 1
fi
echo "ALL PASSED"
