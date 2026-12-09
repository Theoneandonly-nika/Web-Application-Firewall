#!/bin/bash
# Public reference export: identifiers and deployment pins normalized.
#
# file: tests/isip_waf_patch4_private.sh
#
# revision history:
# 20261113 (NE): Rehearse the rendered frontend with the installed Anubis unit.
#
set -eu -o pipefail

# Require the project root and an inactive dedicated unit.
unit=isip-waf-anubis.service
adapter=scripts/isip_waf_live_adapter.py
[[ $EUID -eq 0 && -f "$adapter" ]]
[[ $(systemctl show -p ActiveState --value "$unit") == inactive ]]

# Ask the kernel for two distinct loopback ports.
ports=$(python3 - <<'PORTS'
import socket

with socket.socket() as http, socket.socket() as https:
    http.bind(('127.0.0.1', 0))
    https.bind(('127.0.0.1', 0))
    print(http.getsockname()[1], https.getsockname()[1])
PORTS
)
read -r http_port https_port <<< "$ports"
printf 'Private HTTP port=%s HTTPS port=%s\\n' "$http_port" "$https_port"

# Keep all Nginx runtime paths private to this test.
work=$(mktemp -d /tmp/isip-waf-patch4.XXXXXX)
nginx_pid=
anubis_started=
cleanup() {
    result=$?
    trap - EXIT
    if [[ -n $nginx_pid ]]; then
        kill -TERM "$nginx_pid" 2>/dev/null || true
        wait "$nginx_pid" 2>/dev/null || true
    fi
    if [[ -n $anubis_started ]]; then
        if ((result)); then
            journalctl -u "$unit" -n 25 --no-pager >&2 || true
        fi
        systemctl stop "$unit" || result=1
        [[ $(systemctl show -p ActiveState --value "$unit") == inactive ]] || result=1
    fi
    rm -rf -- "$work"
    exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Render the production frontend, then substitute private listeners and paths.
python3 "$adapter" render-frontend > "$work/frontend.conf"
sha256sum "$work/frontend.conf"
sed -e "s/198\.51\.100\.11:443/127.0.0.1:${https_port}/g" \
    -e "s/198\.51\.100\.11:80/127.0.0.1:${http_port}/g" \
    -e "s|/run/isip-waf-nginx/nginx.pid|$work/nginx.pid|" \
    -e "s|/var/log/isip-waf/nginx-|$work/nginx-|g" \
    "$work/frontend.conf" > "$work/private.conf"
if grep -E '^[[:space:]]*listen[[:space:]]+' "$work/private.conf" |
    grep -vE "^[[:space:]]*listen[[:space:]]+127\.0\.0\.1:(${http_port}|${https_port})[[:space:];]"; then
    exit 1
fi
/usr/sbin/nginx -t -c "$work/private.conf"

# Exercise the dedicated Anubis service and the real frontend certificates.
anubis_started=yes
systemctl start "$unit"
/usr/sbin/nginx -c "$work/private.conf" -g 'daemon off;' &
nginx_pid=$!
for ((i=0; i<30; i++)); do
    kill -0 "$nginx_pid"
    if [[ -S /run/isip-waf-anubis/anubis.sock && -s "$work/nginx.pid" ]]; then
        break
    fi
    sleep 1
done

# Pin each request locally and leave redirects unfollowed.
curl_args=(-q --noproxy '*' --connect-timeout 3 --max-time 12 -sS -o /dev/null)
mapfile -t hosts < <(awk '$1=="server_name" {host=$2; sub(/;$/, "", host)} $1=="ssl_certificate" {print host}' "$work/frontend.conf")
[[ ${#hosts[@]} -eq 13 ]]
for host in "${hosts[@]}"; do
    redirect=$(curl "${curl_args[@]}" --resolve "$host:${http_port}:127.0.0.1" \
        -w '%{http_code} %{redirect_url}' "http://$host:${http_port}/")
    [[ $redirect == "308 https://$host/" ]]
    https=$(curl "${curl_args[@]}" --resolve "$host:${https_port}:127.0.0.1" \
        -w '%{http_code}' "https://$host:${https_port}/")
    printf '%s: HTTP 308, HTTPS %s\n' "$host" "$https"
done
unknown=$(curl "${curl_args[@]}" --resolve "unknown.invalid:${http_port}:127.0.0.1" \
    -w '%{http_code}' http://unknown.invalid:${http_port}/)
[[ $unknown == 404 ]]
printf '[PASS] All 13 HTTP redirects and unknown HTTP rejection verified\n'

# end of file
