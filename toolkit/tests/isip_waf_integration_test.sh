#!/bin/bash
# Public reference export: identifiers and deployment pins normalized.
#
# file: isip_waf/tests/isip_waf_integration_test.sh
#
# revision history:
# 20261105 (NE): add Anubis no-user-agent denial verification.
# 20261105 (NE): verify Apache backend response equivalence.
# 20261105 (NE): add approved and rejected hostname tests.
# 20261105 (NE): initial localhost HTTP integration test.
#
# Test the experimental Nginx -> Anubis -> Apache HTTP path.
# Verify approved routing, Apache content, hostname isolation,
# and Anubis denial behavior for requests without a User-Agent.
#
# This script runs as an unprivileged user and does not modify
# production configurations or systemd services.
#
#------------------------------------------------------------------------------
# initialize paths and settings
#
set -euo pipefail
umask 077

STAGE="${HOME}/isip_waf/staging/experiment-01"

ANUBIS_ENV="${STAGE}/anubis.env"
ANUBIS_LOG="${STAGE}/anubis-integration.log"

NGINX_CONF="${STAGE}/nginx-http-test.conf"
NGINX_LOG="${STAGE}/nginx-http-test-error.log"

HOSTNAME="research.example.test"
UNKNOWN_HOST="unknown.invalid"

ANUBIS_PID=""
NGINX_PID=""
TEMP_DIR=""

#------------------------------------------------------------------------------
# identify experimental listeners
#
listeners_present() {

    ss -H -lnt \
        '( sport = :8084 or sport = :8926 or sport = :9093 )' \
        | grep -q .
}

#------------------------------------------------------------------------------
# stop experimental processes
#
cleanup() {

    local pid

    # Terminate only processes started by this test.
    #
    for pid in "$NGINX_PID" "$ANUBIS_PID"; do
        if [[ -n "$pid" ]]; then
            kill -TERM "$pid" 2>/dev/null || true
        fi
    done

    # Reap our direct child processes.
    #
    for pid in "$NGINX_PID" "$ANUBIS_PID"; do
        if [[ -n "$pid" ]]; then
            wait "$pid" 2>/dev/null || true
        fi
    done

    # Remove temporary response bodies.
    #
    if [[ -n "$TEMP_DIR" && -d "$TEMP_DIR" ]]; then
        rm -f -- \
            "$TEMP_DIR/proxy.body" \
            "$TEMP_DIR/apache.body" \
            "$TEMP_DIR/denied.body"

        rmdir -- "$TEMP_DIR" 2>/dev/null || true
    fi

    # Check that experimental listeners are gone.
    #
    if listeners_present; then
        echo "[WARN] An experimental listener remains active."
        echo "[WARN] Inspect its owner before taking action."
    else
        echo "[PASS] Experimental listener cleanup verified."
    fi
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

#------------------------------------------------------------------------------
# validate test inputs
#
for path in "$ANUBIS_ENV" "$NGINX_CONF"; do

    # Refuse missing, unreadable, or symbolic-link inputs.
    #
    if [[ ! -f "$path" || -L "$path" || ! -r "$path" ]]; then
        echo "[FAIL] Invalid test input: $path" >&2
        exit 1
    fi
done

# Refuse to use occupied experimental ports.
#
if listeners_present; then
    echo "[FAIL] Experimental ports are already occupied." >&2
    exit 1
fi

# Create temporary response files with private permissions.
#
TEMP_DIR=$(mktemp -d "${STAGE}/integration.XXXXXXXX")

PROXY_BODY="${TEMP_DIR}/proxy.body"
APACHE_BODY="${TEMP_DIR}/apache.body"
DENIED_BODY="${TEMP_DIR}/denied.body"

#------------------------------------------------------------------------------
# validate the HTTP-only Nginx configuration
#
if ! nginx -t \
    -p "$STAGE/" \
    -c "$NGINX_CONF" \
    -e "$NGINX_LOG"; then

    echo "[FAIL] Nginx configuration validation failed." >&2
    exit 1
fi

#------------------------------------------------------------------------------
# start experimental Anubis
#
(
    # Export the previously validated, trusted environment.
    #
    set -a
    source "$ANUBIS_ENV"
    set +a

    # Execute Anubis without root privileges.
    #
    exec /usr/bin/anubis

) > "$ANUBIS_LOG" 2>&1 &

ANUBIS_PID=$!

# Wait for Anubis to become available.
#
for ((i = 0; i < 20; i++)); do

    if ! kill -0 "$ANUBIS_PID" 2>/dev/null; then
        echo "[FAIL] Anubis exited during startup." >&2
        exit 1
    fi

    if ss -H -lnt '( sport = :8926 )' | grep -q .; then
        break
    fi

    sleep 0.5
done

# Confirm Anubis startup.
#
if ! kill -0 "$ANUBIS_PID" 2>/dev/null ||
   ! ss -H -lnt '( sport = :8926 )' | grep -q .; then

    echo "[FAIL] Anubis is not listening." >&2
    exit 1
fi

echo "[PASS] Experimental Anubis started."

#------------------------------------------------------------------------------
# start experimental Nginx
#
nginx \
    -p "$STAGE/" \
    -c "$NGINX_CONF" \
    -e "$NGINX_LOG" \
    -g 'daemon off;' &

NGINX_PID=$!

# Wait for Nginx to become available.
#
for ((i = 0; i < 20; i++)); do

    if ! kill -0 "$NGINX_PID" 2>/dev/null; then
        echo "[FAIL] Nginx exited during startup." >&2
        exit 1
    fi

    if ss -H -lnt '( sport = :8084 )' | grep -q .; then
        break
    fi

    sleep 0.5
done

# Confirm Nginx startup.
#
if ! kill -0 "$NGINX_PID" 2>/dev/null ||
   ! ss -H -lnt '( sport = :8084 )' | grep -q .; then

    echo "[FAIL] Nginx is not listening." >&2
    exit 1
fi

echo "[PASS] Experimental Nginx started."

#------------------------------------------------------------------------------
# test an approved hostname
#
if ! PROXY_CODE=$(curl \
    --noproxy '*' \
    --max-time 10 \
    --silent \
    --show-error \
    --output "$PROXY_BODY" \
    --write-out '%{http_code}' \
    --header "Host: $HOSTNAME" \
    http://127.0.0.1:8084/); then

    echo "[FAIL] Approved hostname request failed." >&2
    exit 1
fi

# Require a successful response.
#
if [[ "$PROXY_CODE" != "200" ]]; then
    echo "[FAIL] Approved hostname returned HTTP $PROXY_CODE." >&2
    exit 1
fi

echo "[PASS] Approved hostname returned HTTP 200."

#------------------------------------------------------------------------------
# verify the Apache backend
#
if ! APACHE_CODE=$(curl \
    --noproxy '*' \
    --max-time 10 \
    --silent \
    --show-error \
    --output "$APACHE_BODY" \
    --write-out '%{http_code}' \
    --resolve "${HOSTNAME}:443:127.0.0.1" \
    "https://${HOSTNAME}/"); then

    echo "[FAIL] Direct Apache request failed." >&2
    exit 1
fi

# Require Apache HTTP 200.
#
if [[ "$APACHE_CODE" != "200" ]]; then
    echo "[FAIL] Apache returned HTTP $APACHE_CODE." >&2
    exit 1
fi

echo "[PASS] Apache backend returned HTTP 200."

# Compare exact response bodies.
#
if cmp -s "$PROXY_BODY" "$APACHE_BODY"; then
    echo "[PASS] Firewall response matches Apache content."
else
    echo "[FAIL] Firewall response differs from Apache content." >&2
    exit 1
fi

#------------------------------------------------------------------------------
# test rejection of an unknown hostname
#
DENIED_HOST_CODE=""
DENIED_HOST_STATUS=0

# Nginx return 444 produces an empty HTTP response.
#
DENIED_HOST_CODE=$(curl \
    --noproxy '*' \
    --max-time 10 \
    --silent \
    --output /dev/null \
    --write-out '%{http_code}' \
    --header "Host: $UNKNOWN_HOST" \
    http://127.0.0.1:8084/) || DENIED_HOST_STATUS=$?

# Expect curl status 52 with no HTTP status.
#
if [[ "$DENIED_HOST_STATUS" -eq 52 &&
      "$DENIED_HOST_CODE" == "000" ]]; then

    echo "[PASS] Unknown hostname rejected."

else

    echo "[FAIL] Unknown-hostname rejection failed." >&2
    echo "[INFO] Curl status: $DENIED_HOST_STATUS" >&2
    echo "[INFO] HTTP status: $DENIED_HOST_CODE" >&2

    exit 1
fi

#------------------------------------------------------------------------------
# test Anubis denial of missing User-Agent
#
# The installed policy contains:
#
# name: no-user-agent
# action: DENY
# expression: userAgent == ""
#
# The -H 'User-Agent:' option removes Curl's default User-Agent.
#
if ! BOT_CODE=$(curl \
    --noproxy '*' \
    --max-time 10 \
    --silent \
    --show-error \
    --output "$DENIED_BODY" \
    --write-out '%{http_code}' \
    --header "Host: $HOSTNAME" \
    --header 'User-Agent:' \
    http://127.0.0.1:8084/); then

    echo "[FAIL] No-User-Agent request failed at transport level." >&2
    exit 1
fi

# The local policy deliberately maps DENY to HTTP 200.
#
if [[ "$BOT_CODE" != "200" ]]; then
    echo "[FAIL] Unexpected bot response: HTTP $BOT_CODE." >&2
    exit 1
fi

# A denied request must not receive the Apache response body.
#
if cmp -s "$DENIED_BODY" "$APACHE_BODY"; then
    echo "[FAIL] No-User-Agent request reached Apache content." >&2
    exit 1
fi

echo "[PASS] No-User-Agent response differs from Apache."

# Confirm the response appears to be an Anubis denial page.
# A different response alone does not prove that DENY was applied.
#
if grep -Eiq \
    'anubis|access denied|request denied|blocked|oh noes' \
    "$DENIED_BODY"; then

    echo "[PASS] No-User-Agent response contains an Anubis/denial marker."

else

    echo "[INCONCLUSIVE] Response differs but denial identity is unverified."
    echo "[INFO] Inspect the private Anubis integration log."
    exit 1
fi

#------------------------------------------------------------------------------
# report integration results
#
echo ""
echo "ISIP WAF HTTP SECURITY INTEGRATION"
echo "----------------------------------------"
echo "[PASS] Experimental Anubis startup"
echo "[PASS] Experimental Nginx startup"
echo "[PASS] Approved hostname routing"
echo "[PASS] Apache backend response equivalence"
echo "[PASS] Unknown hostname rejection"
echo "[PASS] No-User-Agent denial response indicators"
echo "[INFO] Experimental process cleanup now running."

#
# end of file
