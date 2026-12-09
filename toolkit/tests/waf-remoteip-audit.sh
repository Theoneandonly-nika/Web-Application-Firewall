# Public reference export: identifiers and deployment pins normalized.

#!/bin/bash

#==============================================================================
#
# ISIP WAF - RemoteIP Laboratory Audit
#
# Purpose:
#   Inspect the isolated Nginx -> Anubis -> Apache test environment.
#
# Notes:
#   - Does not modify service configurations.
#   - Does not restart or reload services.
#   - Does not change firewall rules.
#   - Does not send test HTTP requests.
#   - Reports existing log evidence without claiming it is fresh.
#
#==============================================================================

set -u
set -o pipefail

NGINX_CONF="/etc/nginx/waf-remoteip-test/nginx.conf"
APACHE_CONF="/var/tmp/waf-remoteip-test/httpd.conf"

NGINX_LOG="/var/tmp/waf-remoteip-test/nginx-access.log"
APACHE_LOG="/var/tmp/waf-remoteip-test/access.log"

ANUBIS_UNIT="maintainer4@example.test"

PASS=0
FAIL=0
WARN=0

#------------------------------------------------------------------------------
# Reporting helpers
#------------------------------------------------------------------------------

section() {
    printf '\n===== %s =====\n' "$1"
}

pass() {
    printf '[PASS] %s\n' "$1"
    PASS=$((PASS + 1))
}

fail() {
    printf '[FAIL] %s\n' "$1"
    FAIL=$((FAIL + 1))
}

warn() {
    printf '[WARN] %s\n' "$1"
    WARN=$((WARN + 1))
}

#------------------------------------------------------------------------------
# Configuration validation
#------------------------------------------------------------------------------

check_nginx_config() {
    if sudo nginx -t -c "$NGINX_CONF" >/dev/null 2>&1; then
        pass "Nginx configuration syntax"
    else
        fail "Nginx configuration syntax"
    fi
}

check_apache_config() {
    if sudo /usr/sbin/httpd -t -f "$APACHE_CONF" \
        >/dev/null 2>&1; then
        pass "Apache test configuration syntax"
    else
        fail "Apache test configuration syntax"
    fi
}

#------------------------------------------------------------------------------
# Service validation
#------------------------------------------------------------------------------

check_anubis() {
    if sudo systemctl is-active --quiet "$ANUBIS_UNIT"; then
        pass "Anubis RemoteIP test service active"
    else
        fail "Anubis RemoteIP test service inactive"
    fi
}

#------------------------------------------------------------------------------
# Listener validation
#
# Require exactly one listening socket for each expected port,
# bound to 127.0.0.1 rather than a public interface.
#------------------------------------------------------------------------------

check_listener() {
    local port="$1"
    local label="$2"
    local listeners
    local expected="127.0.0.1:${port}"

    if ! listeners=$(sudo ss -H -lnt \
        "( sport = :${port} )" 2>/dev/null); then
        fail "$label: unable to inspect listening sockets"
        return
    fi

    if [[ -z "$listeners" ]]; then
        fail "$label: port $port is not listening"
        return
    fi

    local count
    local address

    count=$(printf '%s\n' "$listeners" | wc -l)
    address=$(printf '%s\n' "$listeners" | awk 'NR==1 {print $4}')

    if [[ "$count" -eq 1 && "$address" == "$expected" ]]; then
        pass "$label: $expected (localhost only)"
    else
        fail "$label: unexpected listener binding on port $port"
        printf '%s\n' "$listeners"
    fi
}

#------------------------------------------------------------------------------
# Inspect configured forwarding-header behavior.
#
# This is a static configuration check, not proof of runtime
# spoofing resistance or an authenticated proxy trust boundary.
#------------------------------------------------------------------------------

check_header_configuration() {
    if ! sudo test -r "$NGINX_CONF"; then
        fail "Nginx configuration unavailable for inspection"
        return
    fi

    if sudo grep -Eq \
        '^[[:space:]]*proxy_set_header[[:space:]]+X-Real-IP[[:space:]]+\$remote_addr[[:space:]]*;' \
        "$NGINX_CONF"; then
        pass "Nginx config sets X-Real-IP from remote_addr"
    else
        fail "Nginx X-Real-IP override not found"
    fi

    if sudo grep -Eq \
        '^[[:space:]]*proxy_set_header[[:space:]]+X-Forwarded-For[[:space:]]+\$remote_addr[[:space:]]*;' \
        "$NGINX_CONF"; then
        pass "Nginx config sets X-Forwarded-For from remote_addr"
    else
        fail "Nginx X-Forwarded-For override not found"
    fi
}

#------------------------------------------------------------------------------
# Show existing evidence
#------------------------------------------------------------------------------

show_log() {
    local file="$1"
    local label="$2"

    section "$label"

    if sudo test -f "$file"; then
        sudo tail -n 3 "$file" || warn "Could not read $label"
    else
        warn "$label not found"
    fi
}

#------------------------------------------------------------------------------
# Main
#------------------------------------------------------------------------------

main() {
    printf '%s\n' \
        "====================================================" \
        " ISIP WAF - REMOTEIP LABORATORY AUDIT" \
        "===================================================="

    printf 'Host: %s\n' "$(hostname)"
    printf 'Date: %s\n' "$(date '+%Y-%m-%d %H:%M:%S %Z')"

    if [[ "$(hostname -s)" != "example-host-3" ]]; then
        fail "Unexpected host; audit requires example-host-3"
        return 1
    fi

    if ! sudo -v; then
        fail "sudo authentication unavailable"
        return 1
    fi

    section "CONFIGURATION"
    check_nginx_config
    check_apache_config

    section "SERVICES"
    check_anubis

    section "LISTENERS"
    check_listener 8083 "Nginx"
    check_listener 8925 "Anubis"
    check_listener 9092 "Anubis metrics"
    check_listener 18080 "Apache"

    section "FORWARDING HEADERS"
    check_header_configuration

    show_log "$NGINX_LOG" "RECENT NGINX ACCESS LOG"
    show_log "$APACHE_LOG" "RECENT APACHE ACCESS LOG"

    section "SUMMARY"

    printf 'Passed:   %d\n' "$PASS"
    printf 'Failed:   %d\n' "$FAIL"
    printf 'Warnings: %d\n' "$WARN"

    if [[ "$FAIL" -eq 0 ]]; then
        printf '\n[PASS] Laboratory audit checks completed.\n'
        printf '%s\n' \
            "NOTE: Runtime spoofing resistance and production" \
            "trust boundaries require additional tests."
        return 0
    fi

    printf '\n[FAIL] Laboratory audit detected problems.\n'
    return 1
}

main "$@"
