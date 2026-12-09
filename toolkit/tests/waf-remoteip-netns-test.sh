# Public reference export: identifiers and deployment pins normalized.

#!/bin/bash

#==============================================================================
# ISIP WAF - Isolated Network Namespace Client-IP Test
#
# Client -> Nginx -> Anubis -> Apache
#
# Temporary resources:
#   Namespace: waf-ip-test
#   Interfaces: waf-ip-host, waf-ip-client
#   Addresses: 198.51.100.25/30, 198.51.100.26/30
#   Nginx listener: 198.51.100.25:18083
#   One temporary firewalld rich rule
#
# No production service restarts or permanent firewall changes.
#==============================================================================

set -Eeuo pipefail

NS="waf-ip-test"
HOST_IF="waf-ip-host"
CLIENT_IF="waf-ip-client"

HOST_IP="198.51.100.25"
CLIENT_IP="198.51.100.26"

CONF="/var/tmp/waf-remoteip-test/netns-nginx.conf"
PID="/run/nginx-waf-remoteip-netns.pid"
APACHE_LOG="/var/tmp/waf-remoteip-test/access.log"

RULE='rule family="ipv4" source address="198.51.100.26/32" destination address="198.51.100.25/32" port port="18083" protocol="tcp" accept'

CREATED_NS=0
CREATED_VETH=0
ADDED_RULE=0
STARTED_NGINX=0
CREATED_CONF=0

cleanup() {
    local rc=$?
    trap - EXIT ERR INT TERM
    set +e

    echo
    echo "===== CLEANUP ====="

    if (( STARTED_NGINX )); then
        nginx -s quit -c "$CONF" >/dev/null 2>&1
        for ((i=0; i<20; i++)); do
            [[ ! -e "$PID" ]] && break
            sleep 0.1
        done
        echo "Stopped disposable Nginx"
    fi

    if (( ADDED_RULE )); then
        firewall-cmd --zone=public \
            --remove-rich-rule="$RULE" >/dev/null
        echo "Removed temporary firewall rule"
    fi

    if (( CREATED_NS )); then
        ip netns delete "$NS"
        echo "Removed namespace"
    fi

    if (( CREATED_VETH )); then
        ip link delete "$HOST_IF" 2>/dev/null || true
        echo "Removed virtual Ethernet"
    fi

    if (( CREATED_CONF )); then
        rm -f -- "$CONF"
    fi

    echo "Cleanup complete"
    exit "$rc"
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

die() {
    echo "[FAIL] $*" >&2
    exit 1
}

pass() {
    echo "[PASS] $*"
}

echo "=============================================="
echo " ISIP WAF - NON-LOOPBACK CLIENT-IP TEST"
echo "=============================================="

#------------------------------------------------------------------------------
# Preflight
#------------------------------------------------------------------------------

[[ $EUID -eq 0 ]] || die "Run with sudo"
[[ "$(hostname -s)" == "example-host-3" ]] ||
    die "Wrong server"

for tool in ip nginx curl firewall-cmd ss grep tail wc; do
    command -v "$tool" >/dev/null ||
        die "Missing command: $tool"
done

firewall-cmd --state | grep -qx running ||
    die "Firewalld must be running"

systemctl is-active --quiet \
    maintainer4@example.test ||
    die "Experimental Anubis is not active"

[[ -f "$APACHE_LOG" ]] ||
    die "Apache test log missing"

! ip netns list | grep -q "^${NS} " ||
    die "Namespace already exists"

! ip link show "$HOST_IF" >/dev/null 2>&1 ||
    die "Host veth already exists"

! ip link show "$CLIENT_IF" >/dev/null 2>&1 ||
    die "Client veth already exists"

[[ ! -e "$CONF" && ! -e "$PID" ]] ||
    die "Disposable Nginx files already exist"

! ip -4 route show table all |
    grep -q "198.51.100.24/30" ||
    die "Test subnet already has a route"

! ss -H -lnt '( sport = :18083 )' | grep -q . ||
    die "Test port 18083 already in use"

if firewall-cmd --zone=public \
    --query-rich-rule="$RULE" >/dev/null 2>&1; then
    die "Temporary firewall rule already exists"
fi

pass "Preflight completed"

#------------------------------------------------------------------------------
# Create temporary network namespace
#------------------------------------------------------------------------------

ip netns add "$NS"
CREATED_NS=1

ip link add "$HOST_IF" type veth peer name "$CLIENT_IF"
CREATED_VETH=1

ip link set "$CLIENT_IF" netns "$NS"

ip addr add "${HOST_IP}/30" dev "$HOST_IF"
ip link set "$HOST_IF" up

ip netns exec "$NS" \
    ip addr add "${CLIENT_IP}/30" dev "$CLIENT_IF"

ip netns exec "$NS" \
    ip link set "$CLIENT_IF" up

ip netns exec "$NS" \
    ip link set lo up

pass "Temporary namespace and virtual Ethernet created"

#------------------------------------------------------------------------------
# Create disposable Nginx configuration
#------------------------------------------------------------------------------

cat > "$CONF" <<EOF
user nginx;
worker_processes 1;

pid $PID;

error_log /var/tmp/waf-remoteip-test/netns-nginx-error.log warn;

events {
    worker_connections 256;
}

http {
    log_format wafnetns
        'peer=\$remote_addr '
        'supplied_real="\$http_x_real_ip" '
        'supplied_xff="\$http_x_forwarded_for" '
        'status=\$status';

    access_log /var/tmp/waf-remoteip-test/netns-nginx-access.log
               wafnetns;

    server {
        listen ${HOST_IP}:18083;
        server_name _;

        location / {
            proxy_pass http://127.0.0.1:8925;
            proxy_http_version 1.1;

            proxy_set_header Host \$host;
            proxy_set_header X-Real-IP \$remote_addr;
            proxy_set_header X-Forwarded-For \$remote_addr;
            proxy_set_header X-Forwarded-Proto \$scheme;

            proxy_connect_timeout 5s;
            proxy_read_timeout 15s;
        }
    }
}
EOF

CREATED_CONF=1

nginx -t -c "$CONF" ||
    die "Disposable Nginx configuration invalid"

nginx -c "$CONF"
STARTED_NGINX=1

pass "Temporary Nginx started"

#------------------------------------------------------------------------------
# Apply a narrow, temporary firewall exception
#------------------------------------------------------------------------------

firewall-cmd --zone=public \
    --add-rich-rule="$RULE" \
    --timeout=300 >/dev/null ||
    die "Could not install temporary firewall exception"

ADDED_RULE=1

pass "Temporary firewall exception added (5-minute expiry)"

#------------------------------------------------------------------------------
# Execute test from the simulated client
#------------------------------------------------------------------------------

BEFORE=$(wc -l < "$APACHE_LOG")

echo
echo "===== SENDING FORGED HEADERS ====="

STATUS=$(ip netns exec "$NS" \
    curl --noproxy '*' -sS \
    --max-time 12 \
    -A 'Googlebot' \
    -H 'X-Real-IP: 203.0.113.77' \
    -H 'X-Forwarded-For: 192.0.2.99' \
    -o /dev/null \
    -w '%{http_code}' \
    "http://${HOST_IP}:18083/index.html") ||
    die "Request failed or timed out"

[[ "$STATUS" == "200" ]] ||
    die "Expected HTTP 200; received $STATUS"

pass "Non-loopback request returned HTTP 200"

#------------------------------------------------------------------------------
# Verify actual downstream request and recorded client address
#------------------------------------------------------------------------------

AFTER=$(wc -l < "$APACHE_LOG")

(( AFTER > BEFORE )) ||
    die "Apache did not receive the proxied request"

NEW_LINES=$(tail -n +"$((BEFORE + 1))" "$APACHE_LOG")

echo
echo "===== NEW APACHE LOG ENTRIES ====="
printf '%s\n' "$NEW_LINES"

EXPECTED="client=${CLIENT_IP} peer=127.0.0.1 status=200"

printf '%s\n' "$NEW_LINES" |
    grep -Fxq "$EXPECTED" ||
    die "Apache did not record expected client IP"

pass "Apache recorded actual non-loopback client IP"

if printf '%s\n' "$NEW_LINES" |
    grep -Eq 'client=(203\.0\.113\.77|192\.0\.2\.99)( |$)'; then
    die "Forged client IP was accepted"
fi

pass "Forged public client IPs not recorded by Apache"

#------------------------------------------------------------------------------
# Verify Nginx observed the genuine TCP source
#------------------------------------------------------------------------------

NGINX_LOG="/var/tmp/waf-remoteip-test/netns-nginx-access.log"

tail -n 1 "$NGINX_LOG" |
    grep -Fq "peer=${CLIENT_IP} " ||
    die "Nginx did not record expected TCP peer"

pass "Nginx observed real simulated TCP source"

echo
echo "=============================================="
echo "[PASS] NON-LOOPBACK TEST COMPLETED"
echo "=============================================="
echo "Cleanup will now run automatically."
