#!/bin/bash
# Public reference export: identifiers and deployment pins normalized.
#
# file: isip_waf/tests/isip_waf_failure_test.sh
#
# revision history:
# 20261105 (NE): initial occupied-port failure-safety regression.
#
# Verify that WAFctl refuses to provision or start experiment-01
# when a different process owns an experimental listener.
# This test never starts or stops production services.
#
#------------------------------------------------------------------------------
# initialize private test state
#
set -euo pipefail
umask 077

ROOT="${HOME}/isip_waf"
STAGE="${ROOT}/staging/experiment-01"
WAFCTL="${ROOT}/scripts/isip_wafctl.sh"
STATE="${STAGE}/lifecycle/processes"
TEST_PID=""
TEMP_DIR=""
PASSED=0

#------------------------------------------------------------------------------
# print test results
#
pass() {
    printf '[PASS] %s\n' "$1"
    PASSED=$((PASSED + 1))
}

fail() {
    printf '[FAIL] %s\n' "$1" >&2
    exit 1
}

#------------------------------------------------------------------------------
# detect all experimental listeners
#
ports_busy() {
    ss -H -lnt \
        '( sport = :8084 or sport = :8445 or sport = :8926 or sport = :9093 )' \
        | grep -q .
}

#------------------------------------------------------------------------------
# clean up only the test's own socket process
#
cleanup() {
    local result=$?
    trap - EXIT INT TERM

    # Stop and reap only the child started by this script.
    #
    if [[ -n "$TEST_PID" ]]; then
        kill -TERM "$TEST_PID" 2>/dev/null || true
        wait "$TEST_PID" 2>/dev/null || true
    fi

    # Remove only this test's temporary files.
    #
    if [[ -n "$TEMP_DIR" && -d "$TEMP_DIR" ]]; then
        rm -f -- "$TEMP_DIR"/*.log
        rmdir -- "$TEMP_DIR" 2>/dev/null || true
    fi

    exit "$result"
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

#------------------------------------------------------------------------------
# require an initially stopped and clean experiment
#
[[ "$EUID" -ne 0 ]] || fail 'Do not run this test as root.'
[[ -f "$WAFCTL" && ! -L "$WAFCTL" ]] || fail 'WAFctl controller unavailable.'
[[ -d "$STAGE" && ! -L "$STAGE" ]] || fail 'Experimental staging directory unavailable.'
[[ ! -e "$STATE" && ! -L "$STATE" ]] || fail 'Existing lifecycle state; stop here.'
! ports_busy || fail 'An experimental port is occupied already; stop here.'

# Confirm that the controller reports an inactive deployment.
#
initial_status=$(bash "$WAFCTL" status experiment-01 2>&1) || fail 'Initial status failed.'
[[ "$initial_status" == *'Experiment stopped'* ]] || fail 'Experiment is not stopped.'
pass 'Experiment initially stopped.'

#------------------------------------------------------------------------------
# launch a controlled loopback-only port holder
#
TEMP_DIR=$(mktemp -d "${STAGE}/failure-test.XXXXXXXX")

python3 -u - > "${TEMP_DIR}/holder.log" 2>&1 <<'PY' &
import signal
import socket
import time

server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.bind(('127.0.0.1', 8084))
server.listen(1)
signal.signal(signal.SIGTERM, lambda _signum, _frame: exit(0))
print('ready', flush=True)
while True:
    time.sleep(1)
PY

TEST_PID=$!

# Wait briefly for this particular child and listener.
#
for ((i = 0; i < 30; i++)); do
    if ! kill -0 "$TEST_PID" 2>/dev/null; then
        cat "${TEMP_DIR}/holder.log" >&2
        fail 'Test port holder exited before becoming ready.'
    fi
    if grep -qx ready "${TEMP_DIR}/holder.log" &&
       ss -H -lnt '( sport = :8084 )' | grep -q '127.0.0.1:'; then
        break
    fi
    sleep 0.1
done

grep -qx ready "${TEMP_DIR}/holder.log" || fail 'Test port holder did not become ready.'
ss -H -lnt '( sport = :8084 )' | grep -q '127.0.0.1:' || fail 'Test listener not present.'
pass 'Independent test process occupies loopback port 8084.'

#------------------------------------------------------------------------------
# check provision refuses the occupied port
#
if bash "$WAFCTL" provision experiment-01 > "${TEMP_DIR}/provision.log" 2>&1; then
    fail 'Provision unexpectedly succeeded with an occupied port.'
fi

grep -Eiq 'occupied|busy|in use' "${TEMP_DIR}/provision.log" || {
    cat "${TEMP_DIR}/provision.log" >&2
    fail 'Provision failed for an unexpected reason.'
}
pass 'Provision refuses an occupied experimental port.'

#------------------------------------------------------------------------------
# check start refuses without launching anything
#
if bash "$WAFCTL" start experiment-01 > "${TEMP_DIR}/start.log" 2>&1; then
    fail 'Start unexpectedly succeeded with an occupied port.'
fi

grep -Eiq 'occupied|busy|in use' "${TEMP_DIR}/start.log" || {
    cat "${TEMP_DIR}/start.log" >&2
    fail 'Start failed for an unexpected reason.'
}
pass 'Start refuses an occupied experimental port.'

# Confirm the unrelated port holder was not terminated.
#
kill -0 "$TEST_PID" 2>/dev/null || fail 'Test port holder was terminated.'
ss -H -lnt '( sport = :8084 )' | grep -q '127.0.0.1:' || fail 'Test listener was removed.'
pass 'WAFctl did not terminate the unrelated listener.'

# Confirm WAFctl did not create lifecycle state.
#
[[ ! -e "$STATE" && ! -L "$STATE" ]] || fail 'Unexpected lifecycle state created.'
pass 'Rejected startup did not create lifecycle state.'

# Status should flag occupied ports without a corresponding state file.
#
if bash "$WAFCTL" status experiment-01 > "${TEMP_DIR}/status.log" 2>&1; then
    fail 'Status incorrectly reported a healthy stopped deployment.'
fi

grep -Eiq 'occupied|warning|warn' "${TEMP_DIR}/status.log" || {
    cat "${TEMP_DIR}/status.log" >&2
    fail 'Status did not explain the inconsistent state.'
}
pass 'Status detects an unmanaged experimental listener.'

#------------------------------------------------------------------------------
# release our own socket and validate the clean state
#
kill -TERM "$TEST_PID" 2>/dev/null || true
wait "$TEST_PID" 2>/dev/null || true
TEST_PID=""

! ports_busy || fail 'Experimental ports remained occupied after test cleanup.'
final_status=$(bash "$WAFCTL" status experiment-01 2>&1) || fail 'Final stopped-status check failed.'
[[ "$final_status" == *'Experiment stopped'* ]] || fail 'Final status was not stopped.'
pass 'Clean stopped state restored after removing test listener.'

#------------------------------------------------------------------------------
# report the regression result
#
printf '\nISIP WAFctl FAILURE-SAFETY SUMMARY\n'
printf '%s\n' '----------------------------------------'
printf 'Passed: %d\n' "$PASSED"
printf 'Failed: 0\n'
printf '[PASS] Occupied-port failure-safety checks passed.\n'

# end of file
