#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: scripts/isip_waf_nginx_limits.py
#
# revision history:
# 20261120 (NE): Add shared HTTPS request and concurrency protection.
#
# Keep initial thresholds and rendering in one module for bundle generation,
# review and isolated Nginx tests. All protected hosts share the same zones.
#

# Define initial operating limits for review and measurement.
#
POLICY = {
    'schema': 'isip-waf-nginx-limits-v1',
    'per_ip_active_requests': 16,
    'total_active_requests': 128,
    'per_ip_requests_per_second': 10,
    'per_ip_burst': 40,
    'rejection_status': 429,
}

# Define zones once at HTTP scope. The server hostname is a constant total key.
#
HTTP = '''
    # Share client and total budgets across every protected HTTPS hostname.
    #
    limit_req_zone $binary_remote_addr zone=isip_waf_requests:10m rate=10r/s;
    limit_conn_zone $binary_remote_addr zone=isip_waf_clients:10m;
    limit_conn_zone $hostname zone=isip_waf_total:1m;

'''

# Enforce budgets only at the existing protected Anubis proxy locations.
#
LOCATION = '''            # Bound request bursts and concurrent origin-facing requests.
            #
            limit_req zone=isip_waf_requests burst=40 nodelay;
            limit_req_status 429;
            limit_req_log_level warn;
            limit_conn isip_waf_clients 16;
            limit_conn isip_waf_total 128;
            limit_conn_status 429;
            limit_conn_log_level warn;
'''
PROXY = '            proxy_pass http://unix:/run/isip-waf-anubis/anubis.sock:;'


# Reject unexpected layouts instead of silently protecting only some hostnames.
#
def inject(text):
    if text.count(PROXY) != 13 or text.count('http {') != 1:
        raise ValueError('Expected exactly 13 protected proxy routes and one HTTP block')
    if 'limit_req' in text or 'limit_conn' in text:
        raise ValueError('Existing limit directives require explicit reconciliation')
    text = text.replace('http {', 'http {' + HTTP, 1)
    return text.replace(PROXY, LOCATION + PROXY)

# end of file
