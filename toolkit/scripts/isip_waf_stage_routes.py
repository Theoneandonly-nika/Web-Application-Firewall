#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: /home/example-user/isip_waf/scripts/isip_waf_stage_routes.py
#
# revision history:
# 20261107 (NE): initial fail-closed production-derived staging configuration
#
# Generate inert, root-private Nginx/Anubis staging configuration from the
# Apache route inventory. Do not start services, edit installed configuration,
# or attach listeners. All generated files are review-only until approved.
#
import argparse
import datetime
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
import tempfile

# Identify the existing private Apache inventory location.
#
DEFAULT_INVENTORY = '/root/waf-production-routes.json'

# Keep generated files away from project Git and deployed service paths.
#
DEFAULT_DESTINATION = '/var/lib/isip-waf/route-staging'

# Refuse all wildcard, placeholder, and malformed hostname expressions.
#
HOST_PATTERN = re.compile(r'(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\Z')

# Accept only fixed, simple filesystem socket names without expansion.
#
SOCKET_PATTERN = re.compile(r'/[A-Za-z0-9_./-]+\Z')

# Identify Apache directives requiring explicit manual routing review.
#
REVIEW_DIRECTIVES = frozenset((
    'redirect', 'redirectmatch', 'rewriterule', 'rewritecond',
    'proxypass', 'proxypassreverse', 'alias', 'scriptalias',
    'serverpath', 'directoryindex', 'rewriteengine',
))


def require(test, message):
    # Fail closed whenever expected data is absent or malformed.
    #
    if not test:
        raise ValueError(message)


def sha256(data):
    # Fingerprint generated and source data for later comparison.
    #
    return hashlib.sha256(data).hexdigest()


def read_inventory(filename):
    # Refuse a symlink or an arbitrary non-regular inventory.
    #
    require(filename.is_file() and not filename.is_symlink(), 'Inventory file is missing or linked')
    # Keep individual inventory sizes within an operational bound.
    #
    require(filename.stat().st_size <= 16 * 1024 * 1024, 'Inventory too large')
    # Read the exact inventory bytes before validating the format.
    #
    raw = filename.read_bytes()
    # Decode the report and enforce its known schema.
    #
    report = json.loads(raw.decode('utf-8'))
    require(isinstance(report, dict), 'Inventory must be an object')
    require(report.get('schema') == 'isip-waf-production-routes-v1', 'Unexpected inventory schema')
    require(report.get('apache_config_root') == '/etc/httpd', 'Unexpected Apache config root')
    require(report.get('production_deployment_readiness') == 'BLOCKED', 'Unexpected readiness state')
    require(report.get('authoritative_domain_ownership') == 'NOT_VERIFIED', 'Unexpected ownership state')
    require(isinstance(report.get('virtual_hosts'), list) and report['virtual_hosts'], 'Missing virtual hosts')
    require(isinstance(report.get('configured_names'), list), 'Missing configured names')
    require(isinstance(report.get('parse_warnings'), list), 'Missing parse warnings')
    require(not report['parse_warnings'], 'Inventory contains parsing warnings; review them first')
    require(isinstance(report.get('httpd_S'), dict) and report['httpd_S'].get('exit_code') == 0,
            'Apache effective virtual-host report did not pass')
    return report, sha256(raw)


def validate_hostname(name):
    # Prevent nginx directives, hostname wildcards, and placeholders.
    #
    require(isinstance(name, str) and HOST_PATTERN.fullmatch(name) is not None,
            'Unsafe hostname: {}'.format(name))
    require(name != 'bogus-domain.invalid' and not name.endswith('.invalid'),
            'Invalid/placeholder hostname: ' + name)


def validate_port(value):
    # Restrict staging listeners to non-privileged, non-production ports.
    #
    require(1024 <= value <= 65535 and value not in (80, 443), 'Unsafe staging port')
    return value


def validate_backend(value):
    # Require an explicitly selected IPv4 loopback HTTP target.
    #
    require(re.fullmatch(r'127\.0\.0\.1:[0-9]{1,5}', value) is not None,
            'Backend must be explicit 127.0.0.1:PORT')
    port = int(value.rsplit(':', 1)[1])
    validate_port(port)
    return value


def validate_socket(value):
    # A relative or dynamic path could produce unsafe generated directives.
    #
    require(SOCKET_PATTERN.fullmatch(value) is not None and '..' not in value.split('/'),
            'Unsafe Anubis socket path')
    require(len(value.encode('utf-8')) < 100, 'Unix socket path is too long')
    return value


def analyze_hosts(report, names):
    # Only generate names that are present in the actual Apache inventory.
    #
    recorded = set(report['configured_names'])
    # Gather explicit evidence and unresolved behavior for each hostname.
    #
    outcome = []
    for name in names:
        validate_hostname(name)
        require(name in recorded, 'Hostname absent from Apache inventory: ' + name)
        matches = []
        for host in report['virtual_hosts']:
            require(isinstance(host, dict), 'Invalid virtual-host record')
            all_names = [host.get('server_name')] + host.get('server_aliases', [])
            if name in all_names:
                matches.append(host)
        require(matches, 'No VirtualHost declares hostname: ' + name)
        observations = []
        for host in matches:
            source = '{}:{}'.format(host.get('source', '?'), host.get('line', '?'))
            listeners = host.get('listeners', [])
            for item in host.get('directives', []):
                if item.get('name') in REVIEW_DIRECTIVES:
                    observations.append({'source': source, 'listeners': listeners,
                                         'directive': item.get('name'),
                                         'arguments': item.get('arguments', [])})
            for root in host.get('document_roots', []):
                if root.get('status') != 'present':
                    observations.append({'source': source, 'listeners': listeners,
                                         'directive': 'missing-documentroot',
                                         'arguments': [root.get('path', '?')]})
            for cert in host.get('tls_files', []):
                dep = cert.get('dependency', {})
                observations.append({'source': source, 'listeners': listeners,
                                     'directive': 'external-tls-dependency',
                                     'arguments': [cert.get('type', '?'), dep.get('path', '?'),
                                                   dep.get('status', '?')]})
        outcome.append({'hostname': name, 'matched_vhosts': len(matches),
                        'manual_review': observations})
    return outcome


def make_nginx(names, port, socket):
    # Generate a standalone nginx configuration limited to IPv4 loopback.
    # The matched name is forwarded unchanged; client-controlled XFF is reset.
    #
    lines = [
        '# WAFctl staging candidate only; not production-ready.',
        'worker_processes 1;',
        'pid /tmp/isip-waf-stage-nginx.pid;',
        'error_log stderr notice;',
        'events { worker_connections 128; }',
        'http {',
        '  access_log off;',
        '  server {',
        '    listen 127.0.0.1:{};'.format(port),
        '    server_name _;',
        '    return 421;',
        '  }',
        '  server {',
        '    listen 127.0.0.1:{};'.format(port),
        '    server_name {};'.format(' '.join(names)),
        '    location / {',
        '      proxy_http_version 1.1;',
        '      proxy_set_header Host $host;',
        '      proxy_set_header X-Real-IP $remote_addr;',
        '      proxy_set_header X-Forwarded-For $remote_addr;',
        '      proxy_set_header X-Forwarded-Proto $scheme;',
        '      proxy_set_header Forwarded "";',
        '      proxy_pass http://unix:{}:;'.format(socket),
        '    }',
        '  }',
        '}',
        '',
    ]
    return '\n'.join(lines)


def make_env(socket, backend):
    # Express the known Anubis 1.28.2 parameters without deploying a unit.
    # The policy must be configured and tested separately before any start.
    #
    return '\n'.join([
        '# Review-only example; do not load into production systemd.',
        'BIND_NETWORK=unix',
        'BIND={}'.format(socket),
        'TARGET=http://{}'.format(backend),
        'POLICY_FNAME=REPLACE_WITH_APPROVED_POLICY_PATH',
        '',
    ])


def safe_output_base(destination):
    # Avoid publishing private metadata into an operator-owned Git tree.
    #
    require(destination.is_absolute(), 'Staging destination must be absolute')
    require(not destination.is_symlink(), 'Staging destination is a symlink')
    require(destination.is_dir(), 'Create the root-controlled staging directory first')
    require(destination.stat().st_uid == 0, 'Staging directory must be root-owned')
    require(destination.stat().st_mode & 0o077 == 0,
            'Staging directory must not allow group/other access')
    return destination


def save_plan(destination, report, digest, hosts, port, socket, backend):
    # Stage all output atomically in a new temporary subdirectory.
    #
    work = Path(tempfile.mkdtemp(prefix='.candidate-', dir=str(destination)))
    try:
        # Preserve explicit blockers alongside the generated example files.
        #
        review = {
            'schema': 'isip-waf-route-staging-v1',
            'status': 'REVIEW_ONLY_NOT_DEPLOYABLE',
            'created_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
            'inventory_sha256': digest,
            'loopback_listener': '127.0.0.1:{}'.format(port),
            'anubis_socket': socket,
            'apache_backend': 'http://' + backend,
            'hosts': analyze_hosts(report, hosts),
            'blockers': [
                'Hostname ownership and current DNS are unverified',
                'Redirects, rewrites, proxy mappings and external TLS require review',
                'The original Apache listener must not be reused as backend without isolation',
                'Anubis policy, socket permissions and service lifecycle are not configured',
                'Production TLS, security controls, application acceptance and rollback remain untested',
                'No production activation authorization or release manifest is present',
            ],
        }
        # Create an inert Nginx configuration and Anubis environment template.
        #
        files = {
            'nginx.conf': make_nginx(hosts, port, socket).encode('utf-8'),
            'anubis.env.example': make_env(socket, backend).encode('utf-8'),
            'review.json': (json.dumps(review, sort_keys=True, indent=2) + '\n').encode('utf-8'),
        }
        # Write each file in private staging space.
        #
        for name, data in files.items():
            location = work / name
            location.write_bytes(data)
            os.chmod(str(location), 0o600)
        # Record hashes to detect future accidental changes.
        #
        checks = ''.join('{}  {}\n'.format(sha256(data), name)
                         for name, data in sorted(files.items()))
        (work / 'SHA256SUMS').write_text(checks)
        os.chmod(str(work / 'SHA256SUMS'), 0o600)
        # Publish with a unique generated name, never overwriting prior work.
        #
        target = destination / ('candidate-' + datetime.datetime.now(
            datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + digest[:12])
        require(not target.exists() and not target.is_symlink(), 'Candidate already exists')
        work.rename(target)
        return target, len(review['hosts']), sum(len(h['manual_review']) for h in review['hosts'])
    finally:
        # Clean failed draft files; never clean a successfully published candidate.
        #
        if work.exists():
            for item in work.iterdir():
                item.unlink()
            work.rmdir()


def selftest():
    # Build a representative completed inventory without reading the host.
    #
    with tempfile.TemporaryDirectory(prefix='waf-stage-selftest-') as temporary:
        base = Path(temporary)
        inventory = base / 'routes.json'
        data = {
            'schema': 'isip-waf-production-routes-v1',
            'apache_config_root': '/etc/httpd',
            'production_deployment_readiness': 'BLOCKED',
            'authoritative_domain_ownership': 'NOT_VERIFIED',
            'configured_names': ['example.org', 'www.example.org'],
            'virtual_hosts': [{'source': '/etc/httpd/conf.d/virtualhost.conf', 'line': 1,
                               'server_name': 'example.org',
                               'server_aliases': ['www.example.org'],
                               'listeners': ['*:443'],
                               'directives': [{'name': 'redirect', 'arguments': ['permanent', '/', 'https://example.org/']}],
                               'document_roots': [], 'tls_files': []}],
            'parse_warnings': [], 'httpd_S': {'exit_code': 0},
        }
        inventory.write_text(json.dumps(data))
        report, digest = read_inventory(inventory)
        hosts = ['example.org', 'www.example.org']
        analyze_hosts(report, hosts)
        config = make_nginx(hosts, 18081, '/run/waf-stage/anubis.sock')
        require('listen 127.0.0.1:18081;' in config, 'Nginx listener missing')
        require('X-Forwarded-For $remote_addr' in config, 'Forwarded header boundary missing')
        try:
            validate_hostname('*.example.org')
        except ValueError:
            pass
        else:
            raise AssertionError('Wildcard was accepted')
        # Synthetic private directory owned by the current test user is okay here.
        #
        target, count, unresolved = save_plan(base, report, digest, hosts, 18081,
                                              '/run/waf-stage/anubis.sock', '127.0.0.1:18082')
        require(count == 2 and unresolved == 2, 'Host analysis count is incorrect')
        require((target / 'SHA256SUMS').is_file(), 'Integrity inventory missing')
    print('[PASS] Route staging generator self-test; no services modified')


def main():
    # Parse explicit options without shell expansion or executing inventory data.
    #
    parser = argparse.ArgumentParser(description='Generate an inert Apache-derived WAF staging candidate')
    parser.add_argument('operation', choices=['generate', 'selftest'])
    parser.add_argument('--inventory', default=DEFAULT_INVENTORY)
    parser.add_argument('--destination', default=DEFAULT_DESTINATION)
    parser.add_argument('--hosts', help='Comma-separated, explicitly reviewed hostnames')
    parser.add_argument('--listen-port', type=int, default=18081)
    parser.add_argument('--backend', help='Required explicit Apache loopback backend, e.g. 127.0.0.1:18082')
    parser.add_argument('--anubis-socket', default='/run/isip-waf-stage/anubis.sock')
    args = parser.parse_args()
    if args.operation == 'selftest':
        selftest()
        return 0
    # Only root can read this report and publish root-owned candidate files.
    #
    require(os.geteuid() == 0, 'Generation requires root for private production inventory')
    require(args.hosts is not None and args.backend is not None,
            'Explicit --hosts and --backend are required; no guessed routing')
    names = [value.strip() for value in args.hosts.split(',')]
    require(names and all(names) and len(names) == len(set(names)), 'Duplicate or empty hostname')
    require(len(names) <= 64, 'Too many hostnames')
    port = validate_port(args.listen_port)
    backend = validate_backend(args.backend)
    require(int(backend.rsplit(':', 1)[1]) != port, 'Staging listener and backend cannot share port')
    socket = validate_socket(args.anubis_socket)
    report, digest = read_inventory(Path(args.inventory))
    destination = safe_output_base(Path(args.destination))
    target, host_count, observations = save_plan(destination, report, digest, names, port, socket, backend)
    print('[PASS] Private review-only staging candidate written: ' + str(target))
    print('[INFO] Explicit hostnames: {}'.format(host_count))
    print('[INFO] Manual-review observations: {}'.format(observations))
    print('[BLOCKED] This is not a deployable production release or proof of routing parity')
    print('[INFO] No services, listeners, firewall or /etc/httpd files changed')
    return 0


# Run the selected operation with explicit failure handling.
#
if __name__ == '__main__':
    try:
        sys.exit(main())
    except (ValueError, OSError, AssertionError, json.JSONDecodeError) as error:
        print('[FAIL] ' + str(error), file=sys.stderr)
        sys.exit(1)

# end of file
