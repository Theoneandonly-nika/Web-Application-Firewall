#!/bin/bash
# Public reference export: identifiers and deployment pins normalized.
#
# file: isip_waf/tests/isip_waf_recovery_test.sh
#
# revision history:
# 20261105 (NE): harden process stat parsing in regression checks.
# 20261105 (NE): initial automated experimental crash-recovery regression.
#
# Verify WAFctl recovery when either experimental Anubis or Nginx
# disappears unexpectedly. Exercise both failures independently.
# Verify recorded process identities before sending any test signal.
# Never modify production services or public listeners.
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
PID_FILE="${STAGE}/nginx-https-test.pid"
CONF="${STAGE}/nginx-https-test.conf"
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
# inspect experimental listeners
#
ports_busy() {
    ss -H -lnt \
        '( sport = :8084 or sport = :8445 or sport = :8926 or sport = :9093 )' \
        | grep -q .
}

#------------------------------------------------------------------------------
# identify only the exact recorded experimental processes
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
# parse the recorded lifecycle state without executing it
#
read_record() {
    local extra=""
    [[ -f "$STATE" && ! -L "$STATE" && -O "$STATE" ]] || return 1
    STATE_RECORD=$(cat -- "$STATE") || return 1
    read -r ANUBIS_PID ANUBIS_BIRTH NGINX_PID NGINX_BIRTH extra <<< "$STATE_RECORD"
    [[ -z "$extra" && "$ANUBIS_PID" =~ ^[1-9][0-9]*$ && \
       "$NGINX_PID" =~ ^[1-9][0-9]*$ && \
       "$ANUBIS_BIRTH" =~ ^[0-9]+$ && \
       "$NGINX_BIRTH" =~ ^[0-9]+$ ]]
}

#------------------------------------------------------------------------------
# attempt safe cleanup if a test exits before recovery finishes
#
cleanup() {
    local result=$?
    local i
    trap - EXIT INT TERM

    if [[ "$MANAGED" -eq 1 ]]; then
        printf '[INFO] Attempting controlled cleanup after interrupted test.\n'

        # Signal only processes still matching this test's saved record.
        #
        if process_matches "$NGINX_PID" "$NGINX_BIRTH" nginx; then
            kill -TERM "$NGINX_PID" 2>/dev/null || true
        fi
        if process_matches "$ANUBIS_PID" "$ANUBIS_BIRTH" anubis; then
            kill -TERM "$ANUBIS_PID" 2>/dev/null || true
        fi

        # Wait for the experimental listeners to close.
        #
        for ((i = 0; i < 50; i++)); do
            if ! ports_busy; then
                break
            fi
            sleep 0.2
        done

        # Never remove state if its contents changed or a recorded
        # service is still alive. Leave evidence for investigation.
        #
        if [[ -f "$STATE" && ! -L "$STATE" && -O "$STATE" ]] &&
           [[ "$(cat -- "$STATE")" == "$STATE_RECORD" ]] &&
           ! process_matches "$NGINX_PID" "$NGINX_BIRTH" nginx &&
           ! process_matches "$ANUBIS_PID" "$ANUBIS_BIRTH" anubis &&
           ! ports_busy; then
            rm -- "$STATE"
            if [[ -f "$PID_FILE" && ! -L "$PID_FILE" && -O "$PID_FILE" ]]; then
                if [[ ! -s "$PID_FILE" ]] ||
                   [[ "$(cat -- "$PID_FILE")" == "$NGINX_PID" ]]; then
                    rm -- "$PID_FILE"
                fi
            fi
            printf '[PASS] Interrupted-test cleanup verified.\n'
        else
            printf '[WARN] Cleanup incomplete; inspect experimental state and listeners.\n' >&2
            result=1
        fi
    fi
    exit "$result"
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

#------------------------------------------------------------------------------
# verify clean stopped state
#
verify_stopped() {
    local output=""
    output=$(bash "$CTL" status experiment-01 2>&1) || {
        printf '%s\n' "$output" >&2
        fail 'WAFctl status failed after recovery.'
    }
    [[ "$output" == *'Experiment stopped'* ]] || fail 'Experiment not reported stopped.'
    [[ ! -e "$STATE" && ! -L "$STATE" ]] || fail 'Lifecycle state remains after recovery.'
    ! ports_busy || fail 'Experimental listeners remain after recovery.'
}

#------------------------------------------------------------------------------
# refuse unsafe initial conditions
#
[[ "$EUID" -ne 0 ]] || fail 'Do not run as root.'
[[ -f "$CTL" && ! -L "$CTL" ]] || fail 'WAFctl controller missing.'
[[ -d "$STAGE" && ! -L "$STAGE" && -O "$STAGE" ]] || fail 'Unsafe stage directory.'
[[ ! -e "$STATE" && ! -L "$STATE" ]] || fail 'Existing lifecycle state; inspect first.'
! ports_busy || fail 'An experimental listener is already occupied.'
verify_stopped

printf '\nISIP WAFctl CRASH-RECOVERY REGRESSION\n'
printf '%s\n' '----------------------------------------'
pass 'Experiment initially stopped.'

#------------------------------------------------------------------------------
# test both directions of partial service failure
#
for crashed_service in anubis nginx; do
    printf '\nCRASH SCENARIO: %s\n' "$crashed_service"
    printf '%s\n' '----------------------------------------'

    # Start through the main controller.
    #
    bash "$CTL" start experiment-01 || fail 'Could not start experiment.'
    read_record || fail 'Cannot read recorded process identities.'
    MANAGED=1
    process_matches "$ANUBIS_PID" "$ANUBIS_BIRTH" anubis || fail 'Anubis identity mismatch.'
    process_matches "$NGINX_PID" "$NGINX_BIRTH" nginx || fail 'Nginx identity mismatch.'
    pass 'Started experiment with verified process identities.'

    # Simulate an unexpected exit of exactly one verified process.
    #
    if [[ "$crashed_service" == 'anubis' ]]; then
        kill -TERM "$ANUBIS_PID" || fail 'Could not signal experimental Anubis.'
        survivor_pid="$NGINX_PID"
        survivor_birth="$NGINX_BIRTH"
        survivor_kind='nginx'
    else
        kill -TERM "$NGINX_PID" || fail 'Could not signal experimental Nginx.'
        survivor_pid="$ANUBIS_PID"
        survivor_birth="$ANUBIS_BIRTH"
        survivor_kind='anubis'
    fi

    # Wait until the crashed process is no longer present.
    #
    for ((i = 0; i < 50; i++)); do
        if [[ "$crashed_service" == 'anubis' ]]; then
            process_matches "$ANUBIS_PID" "$ANUBIS_BIRTH" anubis || break
        else
            process_matches "$NGINX_PID" "$NGINX_BIRTH" nginx || break
        fi
        sleep 0.2
    done
    if [[ "$crashed_service" == 'anubis' ]]; then
        ! process_matches "$ANUBIS_PID" "$ANUBIS_BIRTH" anubis || fail 'Anubis did not exit.'
    else
        ! process_matches "$NGINX_PID" "$NGINX_BIRTH" nginx || fail 'Nginx did not exit.'
    fi
    process_matches "$survivor_pid" "$survivor_birth" "$survivor_kind" || fail 'Survivor disappeared unexpectedly.'
    pass 'Target process exited; other service survives.'

    # Require WAFctl to detect the unhealthy deployment.
    #
    if result=$(bash "$CTL" status experiment-01 2>&1); then
        printf '%s\n' "$result"
        fail 'WAFctl accepted an unhealthy deployment.'
    fi
    pass 'WAFctl reports degraded state.'

    # Recover through WAFctl, not by editing its state.
    #
    bash "$CTL" recover experiment-01 || fail 'WAFctl recovery failed.'
    MANAGED=0
    pass 'WAFctl recovered partially failed deployment.'

    # Confirm stopped state and idempotent recovery.
    #
    verify_stopped
    pass 'Recovery removed managed state and listeners.'
    bash "$CTL" recover experiment-01 || fail 'Repeated recovery failed.'
    verify_stopped
    pass 'Second recovery is a safe no-op.'
done

#------------------------------------------------------------------------------
# report final results
#
printf '\nISIP WAFctl CRASH-RECOVERY SUMMARY\n'
printf '%s\n' '----------------------------------------'
printf 'Passed: %d\n' "$PASSED"
printf 'Failed: 0\n'
printf '[PASS] Both crash-recovery scenarios passed.\n'

# end of file
