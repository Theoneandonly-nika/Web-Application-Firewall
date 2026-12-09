#!/bin/bash
# Public reference export: identifiers and deployment pins normalized.
#
# file: isip_waf/tests/isip_waf_crash_test.sh
#
# revision history:
# 20261105 (NE): harden process stat parsing in regression checks.
# 20261105 (NE): initial experimental Anubis crash-response test.
#
# Test WAFctl behavior when experimental Anubis exits unexpectedly.
# The test targets only experiment-01 and verifies saved process identities
# before signalling anything. It never touches production services.
#
#------------------------------------------------------------------------------
# initialize paths and state
#
set -euo pipefail
umask 077

ROOT="${HOME}/isip_waf"
STAGE="${ROOT}/staging/experiment-01"
CTL="${ROOT}/scripts/isip_wafctl.sh"
STATE="${STAGE}/lifecycle/processes"
NGINX_PID_FILE="${STAGE}/nginx-https-test.pid"
ANUBIS_PID=""
ANUBIS_BIRTH=""
NGINX_PID=""
NGINX_BIRTH=""
STATE_RECORD=""
MANAGED=0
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
# inspect local experimental listeners
#
ports_busy() {
    ss -H -lnt \
        '( sport = :8084 or sport = :8445 or sport = :8926 or sport = :9093 )' \
        | grep -q .
}

port_present() {
    ss -H -lnt "( sport = :$1 )" | grep -q '127.0.0.1:'
}

#------------------------------------------------------------------------------
# confirm recorded PID, start time, account and command line
#
process_matches() {
    local pid="$1"
    local birth="$2"
    local kind="$3"
    local line=""
    local remainder=""
    local command=""
    local owner=""
    local -a fields=()

    # Reject invalid process identities before opening procfs.
    #
    [[ "$pid" =~ ^[1-9][0-9]*$ && "$birth" =~ ^[0-9]+$ ]] || return 1

    # Read once. A process may disappear before its stat file opens.
    #
    if ! IFS= read -r line 2>/dev/null < "/proc/${pid}/stat"; then
        return 1
    fi

    # The comm field is parenthesized and can contain spaces.
    # The first field after the closing parenthesis is Linux field 3.
    #
    [[ "$line" == "$pid ("*") "* ]] || return 1
    remainder="${line##*) }"
    read -r -a fields <<< "$remainder"
    [[ "${#fields[@]}" -ge 20 ]] || return 1

    # A zombie or exiting process cannot be an active service.
    #
    [[ "${fields[0]}" != 'Z' && "${fields[0]}" != 'X' ]] || return 1
    [[ "${fields[19]}" =~ ^[0-9]+$ ]] || return 1
    [[ "${fields[19]}" == "$birth" ]] || return 1

    # Verify owner and the expected executable arguments.
    #
    owner=$(stat -c %u "/proc/${pid}" 2>/dev/null) || return 1
    [[ "$owner" == "$EUID" ]] || return 1
    command=$(tr '\0' ' ' < "/proc/${pid}/cmdline" 2>/dev/null) || return 1

    if [[ "$kind" == 'anubis' ]]; then
        [[ "$command" == '/usr/bin/anubis ' || "$command" == /usr/bin/anubis\ * ]]
    elif [[ "$kind" == 'nginx' ]]; then
        [[ "$command" == *nginx* && "$command" == *"${STAGE}/nginx-https-test.conf"* ]]
    else
        return 1
    fi
}

#------------------------------------------------------------------------------
# read the lifecycle manager's exact recorded process identities
#
read_record() {
    local extra=""
    [[ -f "$STATE" && ! -L "$STATE" && -O "$STATE" ]] || return 1
    STATE_RECORD=$(cat -- "$STATE") || return 1
    read -r ANUBIS_PID ANUBIS_BIRTH NGINX_PID NGINX_BIRTH extra <<< "$STATE_RECORD"
    [[ -z "$extra" && "$ANUBIS_PID" =~ ^[1-9][0-9]*$ &&
       "$NGINX_PID" =~ ^[1-9][0-9]*$ &&
       "$ANUBIS_BIRTH" =~ ^[0-9]+$ && "$NGINX_BIRTH" =~ ^[0-9]+$ ]]
}

#------------------------------------------------------------------------------
# safely release test-managed processes and state
#
cleanup() {
    local result=$?
    local i
    trap - EXIT INT TERM

    if [[ "$MANAGED" -eq 1 ]]; then
        # Signal only processes whose identities still match our record.
        #
        if process_matches "$NGINX_PID" "$NGINX_BIRTH" nginx; then
            kill -TERM "$NGINX_PID" 2>/dev/null || true
        fi
        if process_matches "$ANUBIS_PID" "$ANUBIS_BIRTH" anubis; then
            kill -TERM "$ANUBIS_PID" 2>/dev/null || true
        fi

        # Allow experimental listeners to close.
        #
        for ((i = 0; i < 50; i++)); do
            if ! ports_busy; then
                break
            fi
            sleep 0.2
        done

        # Remove state only if it still contains our exact saved record,
        # neither recorded process can still be identified, and all
        # experimental listeners are absent.
        #
        if [[ -f "$STATE" && ! -L "$STATE" && -O "$STATE" ]] &&
           [[ "$(cat -- "$STATE")" == "$STATE_RECORD" ]] &&
           ! process_matches "$NGINX_PID" "$NGINX_BIRTH" nginx &&
           ! process_matches "$ANUBIS_PID" "$ANUBIS_BIRTH" anubis &&
           ! ports_busy; then
            rm -- "$STATE"
            if [[ -f "$NGINX_PID_FILE" && ! -L "$NGINX_PID_FILE" &&
                  -O "$NGINX_PID_FILE" ]]; then
                if [[ ! -s "$NGINX_PID_FILE" ]] ||
                   [[ "$(cat -- "$NGINX_PID_FILE")" == "$NGINX_PID" ]]; then
                    rm -- "$NGINX_PID_FILE"
                fi
            fi
            printf '[PASS] Controlled experimental recovery cleanup verified.\n'
        else
            printf '[WARN] Recovery cleanup incomplete; inspect lifecycle state and experimental ports.\n' >&2
            result=1
        fi
    fi
    exit "$result"
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

#------------------------------------------------------------------------------
# refuse unsafe starting conditions
#
[[ "$EUID" -ne 0 ]] || fail 'Never run this test as root.'
[[ -f "$CTL" && ! -L "$CTL" ]] || fail 'WAFctl unavailable.'
[[ -d "$STAGE" && ! -L "$STAGE" && -O "$STAGE" ]] || fail 'Unsafe staging directory.'
[[ ! -e "$STATE" && ! -L "$STATE" ]] || fail 'Lifecycle state already exists.'
! ports_busy || fail 'An experimental port is already occupied.'

status=$(bash "$CTL" status experiment-01 2>&1) || fail 'Initial status check failed.'
[[ "$status" == *'Experiment stopped'* ]] || fail 'Experiment is not stopped.'
pass 'Experiment initially stopped.'

#------------------------------------------------------------------------------
# start and capture verified identities
#
bash "$CTL" start experiment-01 || fail 'Could not start experiment.'
read_record || fail 'Could not read lifecycle identities; inspect manually.'
MANAGED=1
process_matches "$ANUBIS_PID" "$ANUBIS_BIRTH" anubis || fail 'Anubis identity mismatch.'
process_matches "$NGINX_PID" "$NGINX_BIRTH" nginx || fail 'Nginx identity mismatch.'
pass 'Experiment started with verified service identities.'

#------------------------------------------------------------------------------
# simulate unexpected Anubis termination
#
kill -TERM "$ANUBIS_PID" || fail 'Could not terminate verified experimental Anubis.'
for ((i = 0; i < 50; i++)); do
    if ! port_present 8926; then
        break
    fi
    sleep 0.2
done
! port_present 8926 || fail 'Anubis listener remained active.'
pass 'Experimental Anubis listener disappeared.'

#------------------------------------------------------------------------------
# verify WAFctl detects the degraded deployment
#
if result=$(bash "$CTL" status experiment-01 2>&1); then
    printf '%s\n' "$result"
    fail 'WAFctl incorrectly reported a healthy deployment.'
fi
[[ "$result" == *'Anubis process identity mismatch'* ]] || {
    printf '%s\n' "$result"
    fail 'WAFctl failed status for an unexpected reason.'
}
pass 'WAFctl detects the missing Anubis process.'

# Verify the surviving Nginx process is still ours.
#
process_matches "$NGINX_PID" "$NGINX_BIRTH" nginx || fail 'Surviving Nginx identity changed.'
pass 'Surviving Nginx remains identifiable.'

# Verify conservative stop refuses a partially invalid state.
#
if result=$(bash "$CTL" stop experiment-01 2>&1); then
    printf '%s\n' "$result"
    fail 'Stop unexpectedly accepted a missing recorded process.'
fi
[[ "$result" == *'Anubis identity mismatch'* ]] || {
    printf '%s\n' "$result"
    fail 'Stop failed for an unexpected reason.'
}
pass 'WAFctl refuses to signal processes from inconsistent state.'

printf '\nISIP WAFctl CRASH-DETECTION SUMMARY\n'
printf '%s\n' '----------------------------------------'
printf 'Passed: %d\n' "$PASSED"
printf '[INFO] Recovery cleanup will run automatically on exit.\n'

# end of file
