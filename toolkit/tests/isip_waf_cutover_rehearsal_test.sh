#!/bin/bash
# Public reference export: identifiers and deployment pins normalized.
#
# file: isip_waf/tests/isip_waf_cutover_rehearsal_test.sh
#
# revision history:
# 20261106 (NE): prevent duplicate stop after verified experimental shutdown.
# 20261106 (NE): initial experimental WAF activation/recovery rehearsal.
#
# Test Apache-only -> experimental WAF -> Apache-only using WAFctl.
#
# Preserve verified process ownership during activation and cleanup.
# Never modify public listeners, system services, or production configs.
#
# This test does NOT certify production cutover or Apache-only rollback.
#
#------------------------------------------------------------------------------

# Enable strict Bash execution and private file permissions.
#
set -euo pipefail
umask 077

# Resolve project locations independently of the working directory.
#
TEST_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd -- "${TEST_DIR}/.." && pwd)"

# Define controller and experimental configuration paths.
#
CTL="${ROOT}/scripts/isip_wafctl.sh"
STAGE="${ROOT}/staging/experiment-01"
STATE="${STAGE}/lifecycle/processes"

# Define the existing experimental HTTPS listener.
#
EXPERIMENT_PORT="8445"

# Select the test hostname.
#
HOST="${1:-research.example.test}"

# Track whether this test may need to clean up its own experiment.
#
START_ATTEMPTED=0

# Initialize request results and evidence location.
#
REHEARSAL=""
BEFORE=""
VIA_WAF=""
AFTER=""
STATUS=""
LISTENERS=""

#------------------------------------------------------------------------------
# Report a failure.
#

fail() {

    # Print the failure to standard error.
    #
    printf '[FAIL] %s\n' "$*" >&2

    # Allow the EXIT trap to perform controlled cleanup.
    #
    exit 1
}

#------------------------------------------------------------------------------
# Validate the test hostname and execution environment.
#

# Reject hostnames that could alter curl arguments.
#
[[ "$HOST" =~ ^[A-Za-z0-9][A-Za-z0-9.-]*$ ]] ||
    fail 'Invalid test hostname.'

# Never perform the experimental rehearsal as root.
#
[[ "$EUID" -ne 0 ]] ||
    fail 'Run as the non-root WAF project user.'

# Require an existing, non-symlinked controller.
#
[[ -f "$CTL" && ! -L "$CTL" ]] ||
    fail 'WAFctl controller is unavailable.'

# Require the owned experimental staging directory.
#
[[ -d "$STAGE" && ! -L "$STAGE" && -O "$STAGE" ]] ||
    fail 'Unsafe experiment staging directory.'

# Verify required command availability.
#
command -v curl >/dev/null ||
    fail 'curl is unavailable.'

command -v ss >/dev/null ||
    fail 'ss is unavailable.'

#------------------------------------------------------------------------------
# Issue a local HTTPS request and return its HTTP response status.
#
# Accept HTTP 1xx-4xx because redirects and challenges may be expected.
# Refuse transport failures and HTTP 5xx.
#
# Never save response bodies, cookies, or authentication credentials.
#

request_code() {

    # Identify the listener being tested.
    #
    local port="$1"

    # Initialize the response status.
    #
    local code=""

    # Connect to loopback while preserving the requested hostname.
    #
    # Certificate validation is deliberately disabled for this isolated
    # test, which uses experimental TLS credentials.
    #
    code=$(curl \
        --silent \
        --show-error \
        --insecure \
        --noproxy '*' \
        --connect-timeout 5 \
        --max-time 20 \
        --resolve "${HOST}:${port}:127.0.0.1" \
        --output /dev/null \
        --write-out '%{http_code}' \
        "https://${HOST}:${port}/") || return 1

    # Reject unexpected response codes.
    #
    [[ "$code" =~ ^[1-4][0-9][0-9]$ ]] ||
        return 1

    # Return the observed HTTP status.
    #
    printf '%s\n' "$code"
}

#------------------------------------------------------------------------------
# Restore the experiment to a stopped state when necessary.
#
# Never kill processes directly. Delegate to WAFctl's identity-safe
# lifecycle controller. Preserve a failure result when cleanup fails.
#

cleanup() {

    # Preserve the original exit status.
    #
    local result=$?

    # Initialize status output.
    #
    local output=""

    # Prevent recursive trap execution.
    #
    trap - EXIT INT TERM

    # Only attempt cleanup when this test attempted to start the WAF.
    #
    if [[ "$START_ATTEMPTED" -eq 1 ]]; then

        # Report cleanup activity.
        #
        printf '[INFO] Returning experimental WAF to stopped state.\n'

        # Inspect lifecycle state before requesting a stop.
        #
        # A missing state may indicate that WAFctl already completed
        # a stop. Never interpret that alone as proof of safety.
        #
        if [[ -e "$STATE" || -L "$STATE" ]]; then

            # Stop through the identity-checked controller.
            #
            if ! bash "$CTL" stop experiment-01; then

                # Preserve the failed cleanup condition.
                #
                printf '[FAIL] Controlled experimental stop failed.\n' >&2
                result=1
            fi
        fi

        # Independently verify the final stopped state.
        #
        if ! output=$(bash "$CTL" status experiment-01 2>&1); then

            # Retain failure if the controller cannot establish state.
            #
            printf '[FAIL] Cannot verify experimental state after cleanup.\n' >&2
            result=1

        elif [[ "$output" != *'Experiment stopped'* ]]; then

            # Refuse to report successful cleanup for a live experiment.
            #
            printf '[FAIL] Experiment remains active or degraded.\n' >&2
            result=1

        else

            # Report that the controller verified stopped state.
            #
            printf '[PASS] Experimental cleanup verified.\n'
        fi
    fi

    # Return the test's final result.
    #
    exit "$result"
}

#------------------------------------------------------------------------------
# Register cleanup before starting any experimental processes.
#

# Always perform ownership-aware cleanup on exit.
#
trap cleanup EXIT

# Translate user interruption into an unsuccessful test result.
#
trap 'exit 130' INT
trap 'exit 143' TERM

#------------------------------------------------------------------------------
# Verify that no experimental deployment is already active.
#

# Refuse to take ownership of another lifecycle's state.
#
[[ ! -e "$STATE" && ! -L "$STATE" ]] ||
    fail 'Experiment has lifecycle state; refusing ownership.'

# Inspect all four dedicated experimental listener ports.
#
LISTENERS=$(ss -H -lnt \
    '( sport = :8084 or sport = :8445 or sport = :8926 or sport = :9093 )') ||
    fail 'Cannot inspect experimental listener ports.'

# Refuse startup when any experimental listener is occupied.
#
[[ -z "$LISTENERS" ]] ||
    fail 'Experimental listeners are already occupied.'

# Confirm WAFctl agrees that the environment is stopped.
#
STATUS=$(bash "$CTL" status experiment-01 2>&1) ||
    fail 'Cannot confirm experimental stopped state.'

# Require a positive stopped-state report.
#
[[ "$STATUS" == *'Experiment stopped'* ]] ||
    fail 'Experiment is not stopped.'

#------------------------------------------------------------------------------
# Create a private evidence directory.
#

# Create a unique directory without reusing prior evidence.
#
REHEARSAL=$(mktemp -d \
    "${STAGE}/cutover-rehearsal.XXXXXXXX") ||
    fail 'Cannot create private rehearsal evidence directory.'

# Report the local evidence destination.
#
printf '[INFO] Evidence directory: %s\n' "$REHEARSAL"

# Report the requested test hostname.
#
printf '[INFO] Test host: %s\n' "$HOST"

#------------------------------------------------------------------------------
# Phase 1: Confirm the existing Apache-only HTTPS baseline.
#

# Send a request directly to the existing Apache HTTPS listener.
#
BEFORE=$(request_code 443) ||
    fail 'Direct Apache baseline request failed.'

# Report the baseline response.
#
printf '[PASS] Apache-only baseline returned HTTP %s.\n' "$BEFORE"

#------------------------------------------------------------------------------
# Phase 2: Activate the isolated experimental WAF.
#

# Record ownership of the attempted experimental startup before invoking it.
#
START_ATTEMPTED=1

# Start only experiment-01 through WAFctl.
#
bash "$CTL" start experiment-01 ||
    fail 'WAFctl experimental start failed.'

# Inspect the running deployment.
#
STATUS=$(bash "$CTL" status experiment-01 2>&1) ||
    fail 'Experimental status check failed.'

# Display the WAFctl lifecycle result.
#
printf '%s\n' "$STATUS"

# Require a verified running state.
#
[[ "$STATUS" == *'Experiment running'* ]] ||
    fail 'Experimental WAF not reported running.'

#------------------------------------------------------------------------------
# Phase 3: Verify HTTPS connectivity through the experimental WAF.
#

# Send a hostname-preserving HTTPS request to experimental Nginx.
#
VIA_WAF=$(request_code "$EXPERIMENT_PORT") ||
    fail 'Experimental HTTPS request failed or returned HTTP 5xx.'

# Report the resulting status.
#
printf '[PASS] Experimental WAF request returned HTTP %s.\n' "$VIA_WAF"

#------------------------------------------------------------------------------
# Phase 4: Shut down the isolated experimental WAF.
#

# Stop the experimental deployment through WAFctl.
#
bash "$CTL" stop experiment-01 ||
    fail 'Experimental stop command failed.'

# Verify the lifecycle was removed.
#
STATUS=$(bash "$CTL" status experiment-01 2>&1) ||
    fail 'Cannot inspect experiment after stop.'

# Require WAFctl to confirm stopped state.
#
[[ "$STATUS" == *'Experiment stopped'* ]] ||
    fail 'Experiment did not return to stopped state.'

# The experiment is fully stopped; no EXIT cleanup stop is necessary.
#
START_ATTEMPTED=0

# Report successful shutdown.
#
printf '[PASS] Experimental WAF stopped.\n'

#------------------------------------------------------------------------------
# Phase 5: Confirm Apache-only connectivity remains available.
#

# Verify direct Apache still answers after stopping the WAF.
#
AFTER=$(request_code 443) ||
    fail 'Apache-only recovery request failed.'

# Report the post-rehearsal response.
#
printf '[PASS] Apache-only recovery returned HTTP %s.\n' "$AFTER"

#------------------------------------------------------------------------------
# Save non-sensitive results.
#

# Write only the HTTP outcomes and certification boundaries.
#
{
    # Identify the rehearsal type.
    #
    printf 'test=experimental-waf-cutover-rehearsal\n'

    # Identify the requested hostname.
    #
    printf 'host=%s\n' "$HOST"

    # Record the baseline Apache HTTP response.
    #
    printf 'apache_before_http=%s\n' "$BEFORE"

    # Record the experimental WAF HTTP response.
    #
    printf 'waf_http=%s\n' "$VIA_WAF"

    # Record the Apache HTTP response after shutdown.
    #
    printf 'apache_after_http=%s\n' "$AFTER"

    # Record the absence of intentional production modifications.
    #
    printf 'production_modified=false\n'

    # Explicitly withhold production rollback certification.
    #
    printf 'production_rollback_certified=false\n'

} > "${REHEARSAL}/summary.txt"

#------------------------------------------------------------------------------
# Report the final rehearsal outcome.
#

# Report successful completion.
#
printf '[PASS] Experimental activation/stop and Apache reachability rehearsal completed.\n'

# Preserve the production certification boundary.
#
printf '[BLOCKED] Production cutover and Apache rollback are NOT certified by this test.\n'

# end of file
