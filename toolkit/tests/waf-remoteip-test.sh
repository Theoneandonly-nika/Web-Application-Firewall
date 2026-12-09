# Public reference export: identifiers and deployment pins normalized.

#!/bin/bash

#==============================================================================
#
# ISIP WAF - RemoteIP Runtime Test
#
# Purpose:
#   Test client-IP forwarding through the isolated WAF laboratory.
#
# Architecture:
#   Nginx :8083 -> Anubis :8925 -> Apache :18080
#
# Safety:
#   - No production configuration changes.
#   - No service restarts or reloads.
#   - No firewall or Fail2ban modifications.
#   - All HTTP requests target localhost.
#
#==============================================================================

set -u
set -o pipefail

NGINX_URL="http://127.0.0.1:8083/index.html"
ANUBIS_URL="http://127.0.0.1:8925/index.html"

NGINX_LOG="/var/tmp/waf-remoteip-test/nginx-access.log"
APACHE_LOG="/var/tmp/waf-remoteip-test/access.log"

USER_AGENT="Googlebot"

PASS=0
FAIL=0

TEMP_DIR=""

#------------------------------------------------------------------------------
# Reporting
#------------------------------------------------------------------------------

pass() {
    printf '[PASS] %s\n' "$1"
    PASS=$((PASS + 1))
}

fail() {
    printf '[FAIL] %s\n' "$1"
    FAIL=$((FAIL + 1))
}

section() {
    printf '\n===== %s =====\n' "$1"
}

#------------------------------------------------------------------------------
# Log utilities
#------------------------------------------------------------------------------

log_lines() {
    sudo wc -l "$1" | awk '{print $1}'
}

new_log_lines() {
    local file="$1"
    local before="$2"

    sudo tail -n +"$((before + 1))" "$file"
}

check_log_contains() {
    local contents="$1"
    local pattern="$2"
    local description="$3"

    if printf '%s\n' "$contents" | grep -Fq -- "$pattern"; then
        pass "$description"
    else
        fail "$description"
    fi
}

check_status() {
    local actual="$1"
    local description="$2"

    if [[ "$actual" == "200" ]]; then
        pass "$description: HTTP 200"
    else
        fail "$description: expected HTTP 200, got $actual"
    fi
}

#------------------------------------------------------------------------------
# Test 1: Direct Anubis header forwarding
#
# Demonstrates that Anubis forwards a simulated public client
# address to Apache when reached directly.
#
# This is NOT a spoofing-resistance test.
#------------------------------------------------------------------------------

test_anubis_forwarding() {
    section "TEST 1 - ANUBIS TO APACHE"

    local before
    local after
    local status
    local logs

    before=$(log_lines "$APACHE_LOG") || return 1

    status=$(curl --noproxy '*' -sS \
        --max-time 15 \
        -A "$USER_AGENT" \
        -H "X-Real-IP: 198.51.100.25" \
        -o "$TEMP_DIR/anubis-response.html" \
        -w '%{http_code}' \
        "$ANUBIS_URL") || status="CURL_ERROR"

    sleep 1

    after=$(log_lines "$APACHE_LOG") || return 1
    logs=$(new_log_lines "$APACHE_LOG" "$before") || return 1

    check_status "$status" "Anubis request"

    if (( after > before )); then
        pass "Apache received a request from Anubis"
    else
        fail "Apache received no request from Anubis"
    fi

    check_log_contains "$logs" \
        "client=198.51.100.25 peer=127.0.0.1 status=200" \
        "Apache interpreted simulated public client IP"
}

#------------------------------------------------------------------------------
# Test 2: Forged headers through Nginx
#
# The client deliberately supplies two fake public IPs.
# Nginx must overwrite them before proxying the request.
#------------------------------------------------------------------------------

test_spoofed_headers() {
    section "TEST 2 - FORGED CLIENT-IP HEADERS"

    local nginx_before
    local apache_before
    local nginx_after
    local apache_after
    local status
    local nginx_logs
    local apache_logs

    nginx_before=$(log_lines "$NGINX_LOG") || return 1
    apache_before=$(log_lines "$APACHE_LOG") || return 1

    status=$(curl --noproxy '*' -sS \
        --max-time 15 \
        -A "$USER_AGENT" \
        -H "X-Real-IP: 198.51.100.25" \
        -H "X-Forwarded-For: 203.0.113.77" \
        -o "$TEMP_DIR/forged-response.html" \
        -w '%{http_code}' \
        "$NGINX_URL") || status="CURL_ERROR"

    sleep 1

    nginx_after=$(log_lines "$NGINX_LOG") || return 1
    apache_after=$(log_lines "$APACHE_LOG") || return 1

    nginx_logs=$(new_log_lines "$NGINX_LOG" "$nginx_before") ||
        return 1

    apache_logs=$(new_log_lines "$APACHE_LOG" "$apache_before") ||
        return 1

    check_status "$status" "Nginx request"

    if (( nginx_after > nginx_before )); then
        pass "Nginx recorded the test request"
    else
        fail "Nginx did not record the test request"
    fi

    check_log_contains "$nginx_logs" \
        'incoming_x_real_ip="198.51.100.25"' \
        "Nginx detected supplied X-Real-IP"

    check_log_contains "$nginx_logs" \
        'incoming_xff="203.0.113.77"' \
        "Nginx detected supplied X-Forwarded-For"

    check_log_contains "$nginx_logs" \
        'forwarded_x_real_ip="127.0.0.1"' \
        "Nginx configured forwarding value is localhost"

    if (( apache_after > apache_before )); then
        pass "Apache received the proxied request"
    else
        fail "Apache received no proxied request"
    fi

    check_log_contains "$apache_logs" \
        "client=127.0.0.1 peer=127.0.0.1 status=200" \
        "Apache recorded localhost, not the forged public IP"

    if printf '%s\n' "$apache_logs" |
        grep -Eq 'client=(198\.51\.100\.25|203\.0\.113\.77)( |$)'; then
        fail "Forged public client IP appeared in Apache logs"
    else
        pass "Neither forged public client IP appeared in Apache logs"
    fi
}

#------------------------------------------------------------------------------
# Test 3: Normal request without forged headers
#------------------------------------------------------------------------------

test_normal_request() {
    section "TEST 3 - NORMAL PROXY REQUEST"

    local before
    local after
    local status
    local logs

    before=$(log_lines "$APACHE_LOG") || return 1

    status=$(curl --noproxy '*' -sS \
        --max-time 15 \
        -A "$USER_AGENT" \
        -o "$TEMP_DIR/normal-response.html" \
        -w '%{http_code}' \
        "$NGINX_URL") || status="CURL_ERROR"

    sleep 1

    after=$(log_lines "$APACHE_LOG") || return 1
    logs=$(new_log_lines "$APACHE_LOG" "$before") || return 1

    check_status "$status" "Normal proxy request"

    if (( after > before )); then
        pass "Normal request reached Apache"
    else
        fail "Normal request did not reach Apache"
    fi

    check_log_contains "$logs" \
        "client=127.0.0.1 peer=127.0.0.1 status=200" \
        "Apache recorded expected localhost address"
}

#------------------------------------------------------------------------------
# Preflight and cleanup
#------------------------------------------------------------------------------

preflight() {
    section "PREFLIGHT"

    if [[ "$(hostname -s)" != "example-host-3" ]]; then
        fail "Incorrect server: expected example-host-3"
        return 1
    fi

    pass "Running on example-host-3"

    if ! sudo -v; then
        fail "sudo authentication unavailable"
        return 1
    fi

    for tool in curl awk grep tail wc; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            fail "Required command missing: $tool"
            return 1
        fi
    done

    if ! sudo test -f "$NGINX_LOG" ||
       ! sudo test -f "$APACHE_LOG"; then
        fail "Laboratory access logs are missing"
        return 1
    fi

    pass "Required tools and laboratory logs available"

    TEMP_DIR=$(mktemp -d) || return 1

    return 0
}

cleanup() {
    if [[ -n "$TEMP_DIR" && -d "$TEMP_DIR" ]]; then
        rm -rf -- "$TEMP_DIR"
    fi
}

trap cleanup EXIT

#------------------------------------------------------------------------------
# Main
#------------------------------------------------------------------------------

main() {
    printf '%s\n' \
        "====================================================" \
        " ISIP WAF - REMOTEIP RUNTIME TEST" \
        "===================================================="

    printf 'Host: %s\n' "$(hostname)"
    printf 'Date: %s\n' "$(date '+%Y-%m-%d %H:%M:%S %Z')"

    if preflight; then
        test_anubis_forwarding ||
            fail "Anubis forwarding test could not complete"

        test_spoofed_headers ||
            fail "Forged-header test could not complete"

        test_normal_request ||
            fail "Normal proxy test could not complete"
    fi

    section "SUMMARY"

    printf 'Passed: %d\n' "$PASS"
    printf 'Failed: %d\n' "$FAIL"

    if (( FAIL == 0 )); then
        printf '\n[PASS] Laboratory runtime tests completed.\n'
        printf '%s\n' \
            "NOTE: Non-loopback spoofing and backend-bypass" \
            "security tests are still required."
        return 0
    fi

    printf '\n[FAIL] One or more runtime checks failed.\n'
    return 1
}

main "$@"
