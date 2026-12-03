#!/bin/bash
# Runs the whole lab with a timestamped transcript and automatic state dumps
# on failure, so a bad run can be debugged from one file.
set -uo pipefail

cd "$(dirname "$0")" || exit 1

mkdir -p logs out
RUNLOG="logs/runlog-$(date +%Y%m%d-%H%M%S).log"
touch "$RUNLOG"
ln -sfn "$(basename "$RUNLOG")" logs/runlog.latest.log

# Everything printed from here goes to both the terminal and the transcript.
exec > >(tee -a "$RUNLOG") 2>&1

stamp() { printf '[%s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }

dump_state() {
    stamp "=== container state ==="
    docker compose ps -a 2>&1 || true
    stamp "=== dc logs (tail 300) ==="
    docker compose logs --tail=300 dc 2>&1 || true
    stamp "=== attacker artifacts ==="
    ls -l out 2>&1 || true
    for f in out/spns.txt out/kerberoast.txt out/cracked.txt; do
        if [ -f "$f" ]; then
            stamp "--- $f (first 400 bytes) ---"
            head -c 400 "$f"
            printf '\n'
        fi
    done
}

on_exit() {
    rc=$?
    trap - EXIT
    if [ "$rc" -ne 0 ]; then
        stamp "FAILED (exit $rc) - dumping state"
        dump_state
    fi
    stamp "Transcript: $RUNLOG"
    exit "$rc"
}
trap on_exit EXIT

stamp "Kerberoasting lab run started (UTC $(date -u '+%Y-%m-%d %H:%M:%S'))"
stamp "Transcript: $RUNLOG"

stamp "Building images..."
docker compose build || exit $?

stamp "Starting the domain controller..."
docker compose up -d dc || exit $?

stamp "Running the full attack chain..."
docker compose run --rm attacker all || exit $?

dump_state
stamp "Run completed successfully."
