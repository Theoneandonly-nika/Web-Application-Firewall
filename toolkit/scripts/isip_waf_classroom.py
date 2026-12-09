#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
# file: scripts/isip_waf_classroom.py
# revision history:
# 20261125 (NE): Prepare scoped classroom limits without changing live services.
# purpose: Add an independently testable policy; preserve the legacy renderer.
# Python 3.6 compatible.

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile

HOSTS = ('research.example.test', 'www.research.example.test')
POLICY = {
    'schema': 'isip-waf-classroom-v1',
    'browse_rate': 60, 'browse_burst': 600, 'browse_delay_after': 120,
    'browse_per_ip': 128, 'bulk_rate': 10, 'bulk_burst': 40,
    'bulk_per_ip': 16, 'bulk_total': 32, 'overall_total': 128,
    'status': 429,
}

# Classify courses first. Extension rules never override the courses exception.
# This is URL classification, not a measurement of file size or resource cost.
HTTP = r'''
    # BEGIN ISIP CLASSROOM POLICY V1
    map $uri $isip_classroom_bulk {
        default 0;
        ~^/courses(?:/|$) 0;
        ~^/projects/datasets/data(?:/|$) 1;
        ~*\.(zip|gz|tgz|tar|bz2|xz|7z|rar|iso|edf|dat|npy)$ 1;
    }
    map $isip_classroom_bulk $isip_classroom_browse_ip {
        0 $binary_remote_addr;
        default "";
    }
    map $isip_classroom_bulk $isip_classroom_bulk_ip {
        1 $binary_remote_addr;
        default "";
    }
    map $isip_classroom_bulk $isip_classroom_bulk_total {
        1 $hostname;
        default "";
    }
    limit_req_zone $isip_classroom_browse_ip zone=isip_classroom_browse_rate:10m rate=60r/s;
    limit_req_zone $isip_classroom_bulk_ip zone=isip_classroom_bulk_rate:10m rate=10r/s;
    limit_conn_zone $isip_classroom_browse_ip zone=isip_classroom_browse_clients:10m;
    limit_conn_zone $isip_classroom_bulk_ip zone=isip_classroom_bulk_clients:10m;
    limit_conn_zone $isip_classroom_bulk_total zone=isip_classroom_bulk_total:1m;
    # END ISIP CLASSROOM POLICY V1
'''

REQUEST = '''            limit_req zone=isip_classroom_browse_rate burst=600 delay=120;
            limit_req zone=isip_classroom_bulk_rate burst=40 nodelay;'''
CONNECTION = '''            limit_conn isip_classroom_browse_clients 128;
            limit_conn isip_classroom_bulk_clients 16;
            limit_conn isip_classroom_bulk_total 32;'''


def digest(data):
    return hashlib.sha256(data).hexdigest()


def render(source):
    # Refuse unfamiliar layouts instead of doing a best-effort production edit.
    if 'isip_classroom_' in source:
        raise ValueError('Classroom policy already present')
    if source.count('http {') != 1:
        raise ValueError('Expected one HTTP block')
    if source.count('proxy_pass http://unix:/run/isip-waf-anubis/anubis.sock:;') != 13:
        raise ValueError('Expected thirteen protected Anubis routes')
    if source.count('limit_conn isip_waf_total 128;') != 13:
        raise ValueError('Expected thirteen existing overall caps')
    # Anchors occur outside the CSS literal in the observed configuration.
    old_req = 'limit_req zone=isip_waf_requests burst=40 nodelay;'
    old_conn = 'limit_conn isip_waf_clients 16;'
    for host in HOSTS:
        found = list(re.finditer(
            r'(?m)^[ \t]*server_name[ \t]+' + re.escape(host) + r';[ \t]*$', source))
        if len(found) != 1:
            raise ValueError('Expected exactly one HTTPS block for ' + host)
        match = found[0]
        start = source.rfind('    server {', 0, match.start())
        end = source.find('\n    server {', match.end())
        if start < 0:
            raise ValueError('Cannot locate server start')
        if end < 0:
            end = len(source)
        block = source[start:end]
        if block.count(old_req) != 1 or block.count(old_conn) != 1:
            raise ValueError('Unexpected limits for ' + host)
        if block.count('limit_conn isip_waf_total 128;') != 1:
            raise ValueError('Missing overall cap for ' + host)
        block = block.replace(old_req, REQUEST.strip(), 1)
        block = block.replace(old_conn, CONNECTION.strip(), 1)
        source = source[:start] + block + source[end:]
    return source.replace('http {', 'http {\n' + HTTP, 1)


def main():
    parser = argparse.ArgumentParser(description='Prepare only; never activate limits')
    parser.add_argument('--source', default='/etc/isip-waf/nginx.conf')
    parser.add_argument('--output-parent', default='/var/lib/isip-waf')
    args = parser.parse_args()
    os.umask(0o077)
    data = Path(args.source).read_bytes()
    candidate = render(data.decode('utf-8')).encode('utf-8')
    folder = Path(tempfile.mkdtemp(prefix='classroom-v1-', dir=args.output_parent))
    (folder / 'nginx.before.conf').write_bytes(data)
    (folder / 'nginx.candidate.conf').write_bytes(candidate)
    (folder / 'plan.json').write_text(json.dumps({
        'source': str(Path(args.source).resolve()),
        'source_sha256': digest(data), 'candidate_sha256': digest(candidate),
        'hosts': HOSTS, 'policy': POLICY,
        'status': 'prepared_not_syntax_checked_not_applied',
    }, indent=2, sort_keys=True) + '\n')
    print('[PASS] Candidate and source snapshot written; no services operated')
    print('[CANDIDATE] ' + str(folder / 'nginx.candidate.conf'))
    print('[PLAN] ' + str(folder / 'plan.json'))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError) as error:
        raise SystemExit('[FAIL] ' + str(error))
# end of file
