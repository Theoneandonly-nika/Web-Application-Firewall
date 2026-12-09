#!/bin/bash
# Public reference export: identifiers and deployment pins normalized.
#
# file: isip_waf/tests/isip_waf_security_test.sh
#
# revision history:
# 20261105 (NE): initial automated Anubis security regression.
#
# Verify the ALLOW, DENY, and CHALLENGE behaviors of the
# experimental Nginx -> Anubis -> Apache firewall.
#
# Confirm legitimate Apache content, explicit bot denial,
# and proof-of-work challenge issuance through HTTPS.
#
# Inspect Anubis JSON events generated during this test.
# The test does not modify policies or production services.
#
#------------------------------------------------------------------------------
# initialize paths and configuration
#
set -euo pipefail
umask 077

ROOT="${HOME}/isip_waf"
STAGE="${ROOT}/staging/experiment-01"

WAFCTL="${ROOT}/scripts/isip_wafctl.sh"
CERT="${STAGE}/tls-test.crt"
ANUBIS_LOG="${STAGE}/lifecycle/anubis.log"

HOST="research.example.test"
ENVIRONMENT="experiment-01"

TEMP_DIR=""
LOG_OFFSET=0
STARTED=0
PASSED=0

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
# clean up the test environment
#
cleanup() {

    local result=$?

    # Prevent recursive cleanup.
    #
    trap - EXIT INT TERM

    # Stop only the experiment started successfully by this test.
    #
    if [[ "$STARTED" -eq 1 ]]; then

        printf '[INFO] Stopping test-managed experiment.\n'

        if ! bash "$WAFCTL" stop "$ENVIRONMENT"; then

            printf '[FAIL] Automatic shutdown failed; inspect state.\n' >&2

            result=1
        fi

        # Verify that no experimental listeners remain.
        #
        if listeners_present; then

            printf '[FAIL] Experimental listeners remain active.\n' >&2

            result=1

        else

            printf '[PASS] Experimental listeners cleared.\n'
        fi
    fi

    # Remove only this test's private temporary directory.
    #
    if [[ -n "$TEMP_DIR" && -d "$TEMP_DIR" ]]; then

        rm -f -- \
            "$TEMP_DIR/apache.body" \
            "$TEMP_DIR/allowed.body" \
            "$TEMP_DIR/denied.body" \
            "$TEMP_DIR/challenge.body"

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

    fail "Do not run this test as root."
fi

# Require the existing controller.
#
if [[ ! -f "$WAFCTL" || -L "$WAFCTL" ]]; then

    fail "WAFctl controller unavailable."
fi

# Require the private experimental certificate.
#
if [[ ! -f "$CERT" || -L "$CERT" || ! -r "$CERT" ]]; then

    fail "Experimental TLS certificate unavailable."
fi

# Require a valid staging directory.
#
if [[ ! -d "$STAGE" || -L "$STAGE" ]]; then

    fail "Experimental staging directory unavailable."
fi

# Refuse to run over an active experiment.
#
if listeners_present; then

    fail "Experimental listeners are occupied."
fi

# Require a clean stopped state.
#
if ! status=$(bash "$WAFCTL" status "$ENVIRONMENT" 2>&1); then

    printf '%s\n' "$status" >&2

    fail "Initial lifecycle status failed."
fi

# Confirm that WAFctl reports the experiment as stopped.
#
if [[ "$status" != *"Experiment stopped"* ]]; then

    fail "Experiment is not stopped."
fi

#------------------------------------------------------------------------------
# prepare temporary response files
#
TEMP_DIR=$(mktemp -d "${STAGE}/security-test.XXXXXXXX")

ALLOWED_BODY="${TEMP_DIR}/allowed.body"
APACHE_BODY="${TEMP_DIR}/apache.body"
DENIED_BODY="${TEMP_DIR}/denied.body"
CHALLENGE_BODY="${TEMP_DIR}/challenge.body"

# Use a unique browser User-Agent for log attribution.
#
TEST_ID="${TEMP_DIR##*/}"

CHALLENGE_UA="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/198.51.100.10 Safari/537.36 WAFctlSecurity/${TEST_ID}"

#------------------------------------------------------------------------------
# start the experimental deployment
#
printf '\nISIP WAFctl SECURITY REGRESSION TESTS\n'

printf '%s\n' '----------------------------------------'

if ! bash "$WAFCTL" start "$ENVIRONMENT"; then

    fail "Could not start experimental firewall."
fi

# Record successful ownership of this deployment.
#
STARTED=1

pass "Experimental firewall started."

# Confirm Anubis's log exists and is readable.
#
if [[ ! -f "$ANUBIS_LOG" || -L "$ANUBIS_LOG" ||
      ! -r "$ANUBIS_LOG" ]]; then

    fail "Anubis lifecycle log unavailable."
fi

# Record the current log length so old events cannot satisfy tests.
#
LOG_OFFSET=$(stat -c '%s' -- "$ANUBIS_LOG")

#------------------------------------------------------------------------------
# test ALLOW behavior
#
printf '\nALLOW TEST\n'

printf '%s\n' '----------------------------------------'

# Request an approved hostname through the experimental HTTPS WAF.
#
allowed_code=$(curl \
    --noproxy '*' \
    --silent \
    --show-error \
    --max-time 10 \
    --cacert "$CERT" \
    --resolve "${HOST}:8445:127.0.0.1" \
    --output "$ALLOWED_BODY" \
    --write-out '%{http_code}' \
    "https://${HOST}:8445/")

# Require a successful HTTP response.
#
if [[ "$allowed_code" != "200" ]]; then

    fail "Normal request returned HTTP ${allowed_code}."
fi

pass "Normal HTTPS request returned HTTP 200."

# Request the same page directly from Apache.
#
apache_code=$(curl \
    --noproxy '*' \
    --silent \
    --show-error \
    --max-time 10 \
    --resolve "${HOST}:443:127.0.0.1" \
    --output "$APACHE_BODY" \
    --write-out '%{http_code}' \
    "https://${HOST}/")

# Require the Apache backend to respond successfully.
#
if [[ "$apache_code" != "200" ]]; then

    fail "Apache backend returned HTTP ${apache_code}."
fi

# Verify that the firewall delivered the actual Apache content.
#
if ! cmp -s "$ALLOWED_BODY" "$APACHE_BODY"; then

    fail "Allowed response does not match Apache content."
fi

pass "Allowed request matches Apache backend content."

#------------------------------------------------------------------------------
# test DENY behavior
#
printf '\nDENY TEST\n'

printf '%s\n' '----------------------------------------'

# Remove Curl's default User-Agent header.
#
denied_code=$(curl \
    --noproxy '*' \
    --silent \
    --show-error \
    --max-time 10 \
    --cacert "$CERT" \
    --resolve "${HOST}:8445:127.0.0.1" \
    --header 'User-Agent:' \
    --output "$DENIED_BODY" \
    --write-out '%{http_code}' \
    "https://${HOST}:8445/")

# The configured DENY action intentionally returns HTTP 200.
#
if [[ "$denied_code" != "200" ]]; then

    fail "Denied request returned HTTP ${denied_code}."
fi

# Denial must not expose Apache's normal response.
#
if cmp -s "$DENIED_BODY" "$APACHE_BODY"; then

    fail "Denied request received Apache content."
fi

# Require a recognizable Anubis response.
#
if ! grep -Eiq \
    'anubis|access denied|request denied|blocked|oh noes' \
    "$DENIED_BODY"; then

    fail "Denied response lacks recognizable Anubis markers."
fi

pass "Missing User-Agent receives a non-Apache response."

#------------------------------------------------------------------------------
# test CHALLENGE behavior
#
printf '\nPROOF-OF-WORK CHALLENGE TEST\n'

printf '%s\n' '----------------------------------------'

# Send a browser-like request that matches the generic-browser rule.
#
challenge_code=$(curl \
    --noproxy '*' \
    --silent \
    --show-error \
    --max-time 10 \
    --cacert "$CERT" \
    --resolve "${HOST}:8445:127.0.0.1" \
    --user-agent "$CHALLENGE_UA" \
    --output "$CHALLENGE_BODY" \
    --write-out '%{http_code}' \
    "https://${HOST}:8445/")

# The configured CHALLENGE action also returns HTTP 200.
#
if [[ "$challenge_code" != "200" ]]; then

    fail "Challenge request returned HTTP ${challenge_code}."
fi

# A challenge must not be the normal Apache response.
#
if cmp -s "$CHALLENGE_BODY" "$APACHE_BODY"; then

    fail "Challenge request bypassed Anubis."
fi

# Require proof-of-work markers in the challenge response.
#
if ! grep -Eiq \
    'proof.of.work|proof_of_work' \
    "$CHALLENGE_BODY"; then

    fail "Response does not contain proof-of-work markers."
fi

# Require Anubis branding or challenge metadata.
#
if ! grep -Eiq \
    'anubis|challenge' \
    "$CHALLENGE_BODY"; then

    fail "Challenge response lacks Anubis markers."
fi

pass "Browser-like request receives a proof-of-work page."

#------------------------------------------------------------------------------
# verify structured Anubis decisions
#
printf '\nANUBIS DECISION LOG VALIDATION\n'

printf '%s\n' '----------------------------------------'

# Parse only the JSON records appended after our test began.
#
python3 - \
    "$ANUBIS_LOG" \
    "$LOG_OFFSET" \
    "$HOST" \
    "$CHALLENGE_UA" <<'PY'
#
# Import standard libraries.
#
import json
import sys
from pathlib import Path

#
# Read command-line settings.
#
log_path = Path(sys.argv[1])
offset = int(sys.argv[2])
hostname = sys.argv[3]
challenge_agent = sys.argv[4]

#
# Read only newly appended log records.
#
with log_path.open("rb") as stream:
    stream.seek(offset)
    new_data = stream.read().decode("utf-8", errors="replace")

#
# Collect structured Anubis events.
#
events = []

#
# Parse each JSON log line independently.
#
for line in new_data.splitlines():

    if not line.strip():
        continue

    try:
        event = json.loads(line)
    except json.JSONDecodeError:
        continue

    if isinstance(event, dict):
        events.append(event)

#
# Find the configured no-user-agent denial.
#
denials = [
    event
    for event in events
    if event.get("msg") == "explicit deny"
    and event.get("host") == hostname
    and event.get("method") == "GET"
    and event.get("path") == "/"
    and event.get("user_agent") == ""
    and isinstance(event.get("check_result"), dict)
    and event["check_result"].get("name") == "bot/no-user-agent"
    and event["check_result"].get("rule") == "DENY"
]

#
# Require a genuine configured denial decision.
#
if not denials:
    raise SystemExit(
        "[FAIL] Missing bot/no-user-agent DENY log event."
    )

#
# Report confirmed policy enforcement.
#
print("[PASS] Anubis recorded bot/no-user-agent → DENY.")

#
# Find challenge events attributable to this test.
#
challenges = [
    event
    for event in events
    if event.get("msg") == "new challenge issued"
    and event.get("host") == hostname
    and event.get("method") == "GET"
    and event.get("path") == "/"
    and event.get("user_agent") == challenge_agent
    and event.get("weight") == 10
]

#
# Require the expected challenge event and weight.
#
if not challenges:
    raise SystemExit(
        "[FAIL] Missing expected Anubis challenge event at weight 10."
    )

#
# Report challenge issuance.
#
print("[PASS] Anubis recorded CHALLENGE issuance at weight 10.")

#
# end of embedded Python
#
PY

#------------------------------------------------------------------------------
# report final regression results
#
printf '\nISIP WAFctl SECURITY TEST SUMMARY\n'

printf '%s\n' '----------------------------------------'

printf '[PASS] Legitimate traffic reaches Apache.\n'
printf '[PASS] Missing User-Agent triggers a recorded denial.\n'
printf '[PASS] Browser-like traffic triggers a recorded challenge.\n'
printf '[PASS] Apache content is withheld from denied and challenged requests.\n'

printf '[INFO] Normal lifecycle shutdown will run automatically.\n'

#
# end of file
