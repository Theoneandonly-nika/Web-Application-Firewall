#!/bin/bash
# Public reference export: identifiers and deployment pins normalized.
#
# file: isip_waf/tests/isip_waf_lifecycle_test.sh
#
# revision history:
# 20261105 (NE): initial automated lifecycle regression test.
#
# Verify repeatable lifecycle management through the central
# ISIP WAFctl command interface.
#
# This program tests the isolated experiment-01 deployment.
# It verifies provisioning, startup, duplicate-start rejection,
# shutdown, process status, and experimental listener cleanup.
#
# The test must run without root privileges. It refuses to start
# if experimental listeners or lifecycle state already exist.
#
#------------------------------------------------------------------------------
# initialize the test environment
#
set -euo pipefail

umask 077

ROOT="${HOME}/isip_waf"

STAGE="${ROOT}/staging/experiment-01"

WAFCTL="${ROOT}/scripts/isip_wafctl.sh"

ENVIRONMENT="experiment-01"

STATE_FILE="${STAGE}/lifecycle/processes"

TEMP_DIR=""

ACTIVE=0

PASSED=0

FAILED=0

#------------------------------------------------------------------------------
# report successful checks
#
pass() {

    printf '[PASS] %s\n' "$1"

    PASSED=$((PASSED + 1))
}

#------------------------------------------------------------------------------
# report failed checks
#
fail() {

    printf '[FAIL] %s\n' "$1" >&2

    FAILED=$((FAILED + 1))

    exit 1
}

#------------------------------------------------------------------------------
# inspect experimental listeners
#
listeners_present() {

    ss -H -lnt \
        '( sport = :8084 or sport = :8445 or sport = :8926 or sport = :9093 )' \
        | grep -q .
}

#------------------------------------------------------------------------------
# verify that the experiment is stopped
#
verify_stopped() {

    local output

    # Read the lifecycle manager's stopped state.
    #
    if ! output=$(bash "$WAFCTL" status "$ENVIRONMENT" 2>&1); then

        printf '%s\n' "$output"

        fail "Lifecycle status failed."
    fi

    # Require an explicit stopped-state report.
    #
    if [[ "$output" != *"Experiment stopped"* ]]; then

        printf '%s\n' "$output"

        fail "Experiment did not report stopped."
    fi

    # Require all experimental listeners to be absent.
    #
    if listeners_present; then

        fail "Experimental listeners remain active."
    fi

    # Require lifecycle process state to be absent.
    #
    if [[ -e "$STATE_FILE" || -L "$STATE_FILE" ]]; then

        fail "Lifecycle process state remains."
    fi

    pass "Experiment stopped and listeners cleared."
}

#------------------------------------------------------------------------------
# verify that the experiment is running
#
verify_running() {

    local output

    # Read the lifecycle manager's running state.
    #
    if ! output=$(bash "$WAFCTL" status "$ENVIRONMENT" 2>&1); then

        printf '%s\n' "$output"

        fail "Lifecycle running-status check failed."
    fi

    # Require a running-state report with process identities.
    #
    if [[ "$output" != *"Experiment running:"* ]]; then

        printf '%s\n' "$output"

        fail "Experiment did not report running."
    fi

    # Require both Nginx HTTP and HTTPS listeners.
    #
    if ! ss -H -lnt '( sport = :8084 )' | grep -q .; then

        fail "HTTP listener missing."
    fi

    if ! ss -H -lnt '( sport = :8445 )' | grep -q .; then

        fail "HTTPS listener missing."
    fi

    # Require the experimental Anubis listener.
    #
    if ! ss -H -lnt '( sport = :8926 )' | grep -q .; then

        fail "Anubis listener missing."
    fi

    pass "Experiment running with expected listeners."
}

#------------------------------------------------------------------------------
# perform controlled cleanup
#
cleanup() {

    local result=$?

    # Avoid recursive trap execution.
    #
    trap - EXIT INT TERM

    # Stop only an experiment successfully started by this test.
    #
    if [[ "$ACTIVE" -eq 1 ]]; then

        printf '[INFO] Cleaning up test-managed experiment.\n'

        if ! bash "$WAFCTL" stop "$ENVIRONMENT"; then

            printf '[WARN] Automatic stop failed; inspect manually.\n' >&2

            result=1
        fi
    fi

    # Delete this test's own temporary output directory.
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
# validate prerequisites
#
if [[ "$EUID" -eq 0 ]]; then

    fail "Lifecycle regression must not run as root."
fi

if [[ ! -f "$WAFCTL" || -L "$WAFCTL" ]]; then

    fail "Invalid WAFctl controller."
fi

if [[ ! -d "$STAGE" || -L "$STAGE" ]]; then

    fail "Invalid experimental staging directory."
fi

if [[ -e "$STATE_FILE" || -L "$STATE_FILE" ]]; then

    fail "Experiment has existing lifecycle state."
fi

if listeners_present; then

    fail "Experimental listeners are already occupied."
fi

# Create temporary output logs.
#
TEMP_DIR=$(mktemp -d "${STAGE}/lifecycle-test.XXXXXXXX")

#------------------------------------------------------------------------------
# display test heading
#
printf '\nISIP WAFctl LIFECYCLE REGRESSION TESTS\n'

printf '%s\n' '----------------------------------------'

#------------------------------------------------------------------------------
# validate repeated provisioning
#
if ! bash "$WAFCTL" provision "$ENVIRONMENT" \
    > "$TEMP_DIR/provision-1.log" 2>&1; then

    cat "$TEMP_DIR/provision-1.log"

    fail "Initial provisioning failed."
fi

pass "Initial provisioning."

if ! bash "$WAFCTL" provision "$ENVIRONMENT" \
    > "$TEMP_DIR/provision-2.log" 2>&1; then

    cat "$TEMP_DIR/provision-2.log"

    fail "Repeated provisioning failed."
fi

pass "Repeated provisioning."

# Ensure provisioning did not start the experiment.
#
verify_stopped

#------------------------------------------------------------------------------
# run two lifecycle cycles
#
for cycle in 1 2; do

    printf '\nLIFECYCLE CYCLE %s\n' "$cycle"

    printf '%s\n' '----------------------------------------'

    # Start the experimental deployment.
    #
    if ! bash "$WAFCTL" start "$ENVIRONMENT" \
        > "$TEMP_DIR/start-${cycle}.log" 2>&1; then

        cat "$TEMP_DIR/start-${cycle}.log"

        fail "Cycle ${cycle}: startup failed."
    fi

    # Mark the experiment as owned by this test.
    #
    ACTIVE=1

    pass "Cycle ${cycle}: startup."

    # Verify independent process and listener status.
    #
    verify_running

    # Require a duplicate start to be rejected.
    #
    if bash "$WAFCTL" start "$ENVIRONMENT" \
        > "$TEMP_DIR/duplicate-${cycle}.log" 2>&1; then

        fail "Cycle ${cycle}: duplicate start was accepted."
    fi

    pass "Cycle ${cycle}: duplicate start rejected."

    # Verify the rejected start did not disrupt the running system.
    #
    verify_running

    # Stop the deployment.
    #
    if ! bash "$WAFCTL" stop "$ENVIRONMENT" \
        > "$TEMP_DIR/stop-${cycle}.log" 2>&1; then

        cat "$TEMP_DIR/stop-${cycle}.log"

        fail "Cycle ${cycle}: shutdown failed."
    fi

    # The experiment has been stopped successfully.
    #
    ACTIVE=0

    pass "Cycle ${cycle}: shutdown."

    # Check complete listener and state cleanup.
    #
    verify_stopped
done

#------------------------------------------------------------------------------
# report final results
#
printf '\nTEST SUMMARY\n'

printf '%s\n' '----------------------------------------'

printf 'Passed: %d\n' "$PASSED"

printf 'Failed: %d\n' "$FAILED"

printf '[PASS] Lifecycle regression completed successfully.\n'

#
# end of file
