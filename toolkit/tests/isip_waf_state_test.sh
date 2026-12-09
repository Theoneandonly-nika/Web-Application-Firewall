#!/bin/bash
# Public reference export: identifiers and deployment pins normalized.
#
# file: isip_waf/tests/isip_waf_state_test.sh
#
# revision history:
# 20261105 (NE): initial lifecycle state corruption tests.
#
# Verify that WAFctl refuses malformed or mismatched lifecycle
# state without starting services or signaling processes.
#
# This test runs only against a clean, stopped experiment.
# It creates and removes its own controlled state records.
#
#------------------------------------------------------------------------------
# initialize test configuration
#
set -euo pipefail
umask 077

ROOT="${HOME}/isip_waf"
STAGE="${ROOT}/staging/experiment-01"
STATE="${STAGE}/lifecycle/processes"
WAFCTL="${ROOT}/scripts/isip_wafctl.sh"

OWN_STATE=0
EXPECTED_STATE=""
PASSED=0

#------------------------------------------------------------------------------
# report test results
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
# detect experimental listeners
#
ports_busy() {
    ss -H -lnt \
        '( sport = :8084 or sport = :8445 or sport = :8926 or sport = :9093 )' \
        | grep -q .
}

#------------------------------------------------------------------------------
# remove only the state record created by this test
#
clear_test_state() {

    local actual=""

    if [[ "$OWN_STATE" -eq 0 ]]; then
        return 0
    fi

    # Refuse unexpected file types and ownership.
    #
    if [[ ! -f "$STATE" || -L "$STATE" || ! -O "$STATE" ]]; then
        printf '[FAIL] Test state changed type or ownership.\n' >&2
        return 1
    fi

    # Do not remove a record changed by another operation.
    #
    actual=$(cat -- "$STATE") || return 1

    if [[ "$actual" != "$EXPECTED_STATE" ]]; then
        printf '[FAIL] Test state changed unexpectedly; retained.\n' >&2
        return 1
    fi

    rm -- "$STATE" || return 1

    OWN_STATE=0
    EXPECTED_STATE=""

    return 0
}

#------------------------------------------------------------------------------
# execute cleanup on exit
#
cleanup() {

    local result=$?

    trap - EXIT INT TERM

    if [[ "$OWN_STATE" -eq 1 ]]; then
        if ! clear_test_state; then
            result=1
        fi
    fi

    exit "$result"
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

#------------------------------------------------------------------------------
# require a clean stopped experiment
#
[[ "$EUID" -ne 0 ]] || fail 'Do not run as root.'

[[ -f "$WAFCTL" && ! -L "$WAFCTL" ]] ||
    fail 'WAFctl controller unavailable.'

[[ -d "${STAGE}/lifecycle" ]] ||
    fail 'Lifecycle runtime unavailable.'

[[ ! -e "$STATE" && ! -L "$STATE" ]] ||
    fail 'Existing lifecycle state; refusing test.'

! ports_busy ||
    fail 'Experimental ports are occupied.'

status=$(bash "$WAFCTL" status experiment-01 2>&1) ||
    fail 'Initial status check failed.'

[[ "$status" == *'Experiment stopped'* ]] ||
    fail 'Experiment is not stopped.'

#------------------------------------------------------------------------------
# create a controlled test state record
#
write_state() {

    local record="$1"

    # Refuse to overwrite any existing record.
    #
    [[ ! -e "$STATE" && ! -L "$STATE" ]] ||
        fail 'State file appeared before test write.'

    # Create using shell noclobber protection.
    #
    (set -C; printf '%s\n' "$record" > "$STATE") ||
        fail 'Could not create private test state.'

    EXPECTED_STATE="$record"
    OWN_STATE=1
}

#------------------------------------------------------------------------------
# assert that unsafe operations are rejected
#
assert_refusal() {

    local operation="$1"
    local output=""
    local result=0

    output=$(bash "$WAFCTL" "$operation" experiment-01 2>&1) ||
        result=$?

    if [[ "$result" -eq 0 ]]; then
        printf '%s\n' "$output"
        fail "Unsafe ${operation} unexpectedly succeeded."
    fi

    [[ "$OWN_STATE" -eq 1 ]] ||
        fail 'Test lost ownership of lifecycle state.'

    [[ -f "$STATE" && ! -L "$STATE" ]] ||
        fail 'Lifecycle state disappeared.'

    [[ "$(cat -- "$STATE")" == "$EXPECTED_STATE" ]] ||
        fail 'Lifecycle state was modified.'

    ! ports_busy ||
        fail 'Experimental listeners appeared.'

    pass "${operation} safely refused invalid state."
}

#------------------------------------------------------------------------------
# execute malformed state test
#
printf '\nISIP WAFctl STATE SAFETY REGRESSION\n'
printf '%s\n' '----------------------------------------'

write_state 'invalid-lifecycle-record'

assert_refusal status
assert_refusal stop
assert_refusal recover

clear_test_state ||
    fail 'Could not clear malformed test state.'

pass 'Malformed state removed without affecting services.'

#------------------------------------------------------------------------------
# execute syntactically valid but mismatched identity test
#
# PID 1 and birth time zero deliberately cannot represent
# the ordinary-user experimental Anubis and Nginx services.
#
write_state '1 0 1 0'

assert_refusal status
assert_refusal stop
assert_refusal recover

clear_test_state ||
    fail 'Could not clear mismatched test state.'

pass 'Mismatched state removed without affecting services.'

#------------------------------------------------------------------------------
# verify final stopped state
#
! ports_busy ||
    fail 'Experimental listeners remain.'

[[ ! -e "$STATE" && ! -L "$STATE" ]] ||
    fail 'Lifecycle state remains.'

status=$(bash "$WAFCTL" status experiment-01 2>&1) ||
    fail 'Final status check failed.'

[[ "$status" == *'Experiment stopped'* ]] ||
    fail 'Final state is not stopped.'

pass 'Experiment remains cleanly stopped.'

#------------------------------------------------------------------------------
# report regression results
#
printf '\nSTATE SAFETY SUMMARY\n'
printf '%s\n' '----------------------------------------'

printf 'Passed: %d\n' "$PASSED"
printf 'Failed: 0\n'

printf '[PASS] Lifecycle state safety verified.\n'

#
# end of file
