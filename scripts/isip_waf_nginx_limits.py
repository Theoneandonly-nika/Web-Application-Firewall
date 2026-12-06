#!/usr/bin/env python3
#
# file: scripts/isip_waf_nginx_limits.py
#
# revision history:
# 20261120 (NE): Add shared HTTPS request and concurrency protection.
#
# Keep initial thresholds and rendering in one module for bundle generation,
# review and isolated Nginx tests. All protected hosts share the same zones.
#

import argparse
import re
import sys
from pathlib import Path

# Define illustrative limits for the public example.
#
POLICY = {
    'schema': 'isip-waf-nginx-limits-v1',
    'per_ip_active_requests': 4,
    'total_active_requests': 20,
    'per_ip_requests_per_second': 5,
    'per_ip_burst': 10,
    'rejection_status': 429,
}

# Define zones once at HTTP scope. The server hostname is a constant total key.
#
HTTP = '''
    # Share client and total budgets across every protected HTTPS hostname.
    #
    limit_req_zone $binary_remote_addr zone=isip_waf_requests:10m rate=5r/s;
    limit_conn_zone $binary_remote_addr zone=isip_waf_clients:10m;
    limit_conn_zone $hostname zone=isip_waf_total:1m;

'''

# Enforce budgets only at the existing protected Anubis proxy locations.
#
LOCATION = '''            # Bound request bursts and concurrent origin-facing requests.
            #
            limit_req zone=isip_waf_requests burst=10 nodelay;
            limit_req_status 429;
            limit_req_log_level warn;
            limit_conn isip_waf_clients 4;
            limit_conn isip_waf_total 20;
            limit_conn_status 429;
            limit_conn_log_level warn;
'''
# Accept a caller-supplied socket rather than depending on the live deployment.
def inject(text, socket_path, expected_routes):
    if not re.fullmatch(r"/[A-Za-z0-9_./-]+\.sock", socket_path):
        raise ValueError("Expected an absolute Unix socket path ending in .sock")
    if expected_routes < 1:
        raise ValueError("Expected route count must be positive")

    proxy = re.compile(
        r"^(?P<indent>[ \t]*)proxy_pass[ \t]+http://unix:"
        + re.escape(socket_path) + r":;[ \t]*$", re.MULTILINE
    )
    http_block = re.compile(r"^http[ \t]*\{[ \t]*$", re.MULTILINE)
    if len(proxy.findall(text)) != expected_routes or len(http_block.findall(text)) != 1:
        raise ValueError("Expected the requested proxy route count and one HTTP block")
    if re.search(r"(?m)^\s*limit_(?:req|conn)\w*\s", text):
        raise ValueError("Existing limit directives require explicit reconciliation")

    def add_location_limits(match):
        indent = match.group("indent")
        directives = "\n".join(indent + line.lstrip() for line in LOCATION.splitlines())
        return directives + "\n" + match.group(0)

    text = http_block.sub(lambda match: match.group(0) + HTTP, text, count=1)
    return proxy.sub(add_location_limits, text)


def main():
    parser = argparse.ArgumentParser(description="Render rate limits into an Nginx config draft.")
    parser.add_argument("config", type=Path)
    parser.add_argument("--socket", required=True)
    parser.add_argument("--expected-routes", type=int, required=True)
    args = parser.parse_args()
    try:
        sys.stdout.write(inject(args.config.read_text(encoding="utf-8"), args.socket, args.expected_routes))
    except (OSError, ValueError) as error:
        parser.exit(1, f"Cannot render config: {error}\n")


if __name__ == "__main__":
    main()
