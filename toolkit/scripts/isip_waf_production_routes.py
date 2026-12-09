#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: /home/example-user/isip_waf/scripts/isip_waf_production_routes.py
#
# revision history:
# 20261107 (NE): initial read-only Apache virtual-host dependency inventory
#
# Read the installed Apache virtual hosts and summarize route and TLS
# dependencies before authoring deployable Nginx/Anubis configurations.
# Never read certificate private-key contents or change running services.
# This tool DOES NOT establish domain ownership or deployment readiness.
#
import argparse
import datetime
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

# Define the supported Apache configuration tree.
APACHE_ROOT = Path('/etc/httpd')

# Keep an intentionally narrow set of non-secret directives.
ROUTE_DIRECTIVES = frozenset((
    'servername', 'serveralias', 'documentroot', 'redirect',
    'redirectmatch', 'proxypass', 'proxypassreverse',
    'rewriterule', 'rewritecond', 'rewriteengine',
    'directoryindex', 'alias', 'scriptalias', 'serverpath',
    'sslcertificatefile',
    'sslcertificatechainfile', 'sslcertificatekeyfile',
))

# Define sensitive fields that must not be copied to the report.
CERT_FIELDS = frozenset((
    'sslcertificatefile', 'sslcertificatechainfile',
    'sslcertificatekeyfile',
))

# Identify the start/end of a virtual host.
VHOST_OPEN = re.compile(r'^\s*<VirtualHost\s+([^>]+)>\s*$', re.IGNORECASE)
VHOST_CLOSE = re.compile(r'^\s*</VirtualHost>\s*$', re.IGNORECASE)

# Collect known Apache syntax warnings without interpreting them as success.
MISSING_ROOT = re.compile(r'DocumentRoot \[([^\]]+)\] does not exist')


def run(command):
    # Capture output without invoking a shell.
    try:
        result = subprocess.run(command, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, universal_newlines=True,
                                timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        return {'command': command, 'exit_code': None,
                'stdout': '', 'stderr': str(error)}
    # Return the entire command result for audit evidence.
    return {'command': command, 'exit_code': result.returncode,
            'stdout': result.stdout, 'stderr': result.stderr}


def parse_directive(line):
    # Strip comments, but preserve literal hash characters in quoted values.
    try:
        fields = shlex.split(line, comments=True, posix=True)
    except ValueError:
        return None
    # Ignore blank lines and nested block tags.
    if not fields or fields[0].startswith('<'):
        return None
    # Ignore directives unrelated to the routing inventory.
    name = fields[0].lower()
    if name not in ROUTE_DIRECTIVES:
        return None
    # Retain a structured version of the directive.
    return name, fields[1:]


def safe_dependency(path_string):
    # Never read or expose TLS private-key file contents.
    path = Path(path_string)
    # Refuse environment expressions and relative filenames.
    if not path.is_absolute() or '$' in path_string or '%' in path_string:
        return {'path': path_string, 'status': 'dynamic-or-relative'}
    # Report path existence without following it to read sensitive contents.
    try:
        exists = path.exists()
        is_file = path.is_file()
        is_symlink = path.is_symlink()
    except OSError:
        return {'path': path_string, 'status': 'uninspectable'}
    # Keep symlink details limited to a boolean, not key contents.
    return {'path': path_string, 'status': 'present' if exists and is_file else 'missing',
            'symlink': is_symlink}


def extract_vhosts(root):
    # Inspect the ordinary Apache configuration files without traversing links.
    conf_files = sorted(root.glob('conf/*.conf')) + sorted(root.glob('conf.d/*.conf'))
    vhosts = []
    errors = []
    # Examine each available regular configuration file.
    for filename in conf_files:
        # Skip symlinked files and unreadable inputs.
        if filename.is_symlink() or not filename.is_file():
            errors.append('Skipped non-regular or linked configuration: ' + str(filename))
            continue
        try:
            lines = filename.read_text(errors='replace').splitlines()
        except OSError as error:
            errors.append('Cannot read {}: {}'.format(filename, error))
            continue
        # Extract virtual-host blocks; nested Apache sections remain directives.
        current = None
        for line_number, line in enumerate(lines, 1):
            opening = VHOST_OPEN.match(line)
            if opening:
                if current is not None:
                    errors.append('Nested virtual host in {}:{}'.format(filename, line_number))
                current = {'source': str(filename), 'line': line_number,
                           'listeners': opening.group(1).split(),
                           'server_name': None, 'server_aliases': [],
                           'directives': [], 'tls_files': [],
                           'document_roots': []}
                continue
            if VHOST_CLOSE.match(line):
                if current is None:
                    errors.append('Unexpected closing virtual host in {}:{}'.format(filename, line_number))
                else:
                    vhosts.append(current)
                current = None
                continue
            if current is None:
                continue
            # Only parse non-secret whitelisted routing directives.
            directive = parse_directive(line)
            if directive is None:
                continue
            name, values = directive
            if name == 'servername' and values:
                current['server_name'] = values[0]
            if name == 'serveralias':
                current['server_aliases'].extend(values)
            if name == 'documentroot' and values:
                current['document_roots'].append(safe_dependency(values[0]))
            if name in CERT_FIELDS and values:
                current['tls_files'].append({'type': name,
                                             'dependency': safe_dependency(values[0])})
            # Keep key paths out of the ordinary route expression listing.
            if name not in CERT_FIELDS:
                current['directives'].append({'line': line_number,
                                              'name': name, 'arguments': values})
        # Report incomplete virtual host blocks rather than silently discarding.
        if current is not None:
            errors.append('Unclosed virtual host in ' + str(filename))
    return vhosts, errors


def inventory(root, skip_httpd):
    # Create a stable UTC timestamp for later evidence binding.
    timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat()
    # Discover static virtual-host routing and dependencies.
    vhosts, errors = extract_vhosts(root)
    # Ask Apache itself for the effective virtual-host map.
    httpd = None if skip_httpd else run(['/usr/sbin/httpd', '-S'])
    # Derive warnings, but do not try to interpret all Apache conditionals.
    warnings = []
    if httpd is not None:
        warnings = (httpd['stderr'] + '\n' + httpd['stdout']).splitlines()
    missing_roots = sorted(set(match.group(1) for message in warnings
                               for match in MISSING_ROOT.finditer(message)))
    # Distinguish the raw configuration map from confirmed domain ownership.
    names = sorted(set(name for host in vhosts
                       for name in ([host['server_name']] + host['server_aliases'])
                       if name))
    # Preserve the process's validation status explicitly.
    return {
        'schema': 'isip-waf-production-routes-v1',
        'created_at_utc': timestamp,
        'apache_config_root': str(root),
        'authoritative_domain_ownership': 'NOT_VERIFIED',
        'production_deployment_readiness': 'BLOCKED',
        'configured_names': names,
        'virtual_hosts': vhosts,
        'parse_warnings': errors,
        'missing_document_roots_reported_by_httpd': missing_roots,
        'httpd_S': httpd,
        'unresolved': [
            'Confirm every domain is currently owned and authorized',
            'Confirm effective virtual-host routing, including rewrite/include semantics',
            'Verify TLS certificate coverage, renewals and private-key permissions',
            'Verify non-Apache application backends and upstream dependencies',
            'Bind deployment to a service-level rollback drill and an approved window',
        ],
    }


def write_report(destination, report):
    # Restrict report files to the invoking user.
    parent = destination.parent
    if not parent.is_dir() or parent.is_symlink():
        raise RuntimeError('Output parent must be an existing non-linked directory')
    if destination.is_symlink():
        raise RuntimeError('Refusing a linked report destination')
    # Use a private temporary file and atomic replacement.
    descriptor, temp_name = tempfile.mkstemp(prefix='.waf-routes-', dir=str(parent))
    try:
        with os.fdopen(descriptor, 'w') as stream:
            json.dump(report, stream, indent=2, sort_keys=True)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temp_name, 0o600)
        os.replace(temp_name, str(destination))
    finally:
        if os.path.exists(temp_name):
            os.unlink(temp_name)


def selftest():
    # Exercise parsing with a disposable virtual-host fixture.
    with tempfile.TemporaryDirectory(prefix='isip_waf_routes_test_') as work:
        root = Path(work)
        (root / 'conf.d').mkdir()
        (root / 'conf').mkdir()
        sample = '''<VirtualHost *:80>
    ServerName example.org
    ServerAlias www.example.org
    Redirect permanent / https://example.org/
</VirtualHost>
<VirtualHost *:443>
    ServerName legacy.example.org
    DocumentRoot /nonexistent/legacy
    SSLCertificateFile /nonexistent/cert.pem
    SSLCertificateKeyFile /nonexistent/key.pem
</VirtualHost>
'''
        (root / 'conf.d' / 'virtualhost.conf').write_text(sample)
        report = inventory(root, skip_httpd=True)
        assert len(report['virtual_hosts']) == 2
        assert report['virtual_hosts'][0]['server_name'] == 'example.org'
        assert report['virtual_hosts'][0]['directives'][-1]['name'] == 'redirect'
        assert report['virtual_hosts'][1]['tls_files'][1]['type'] == 'sslcertificatekeyfile'
        assert report['production_deployment_readiness'] == 'BLOCKED'
        destination = root / 'routes.json'
        write_report(destination, report)
        assert json.loads(destination.read_text())['configured_names'] == [
            'example.org', 'legacy.example.org', 'www.example.org']
    print('[PASS] Production route inventory parser and JSON writer self-test')


def main():
    # Define read-only inventory and local self-test modes.
    parser = argparse.ArgumentParser(description='Apache routing inventory; no service changes')
    parser.add_argument('operation', choices=['inventory', 'selftest'])
    parser.add_argument('--output', default=None,
                        help='Path to a private JSON report (inventory only)')
    args = parser.parse_args()
    if args.operation == 'selftest':
        selftest()
        return 0
    # Require explicit output placement to avoid accidental terminal leakage.
    if not args.output:
        parser.error('inventory requires --output PATH')
    report = inventory(APACHE_ROOT, skip_httpd=False)
    # Disallow claiming success when Apache's mapping cannot be queried.
    status = report['httpd_S']['exit_code'] if report['httpd_S'] else None
    write_report(Path(args.output).expanduser().absolute(), report)
    print('[INFO] Wrote private production-route inventory: ' + args.output)
    print('[INFO] Configured hostnames: {}'.format(len(report['configured_names'])))
    print('[INFO] VirtualHost blocks parsed: {}'.format(len(report['virtual_hosts'])))
    print('[INFO] Missing roots reported by Apache: {}'.format(
        len(report['missing_document_roots_reported_by_httpd'])))
    if report['parse_warnings']:
        print('[BLOCKED] Parse limitations detected: {}'.format(len(report['parse_warnings'])))
    if status != 0:
        print('[BLOCKED] Apache -S did not complete successfully')
        return 2
    print('[PASS] Apache effective VirtualHost map collected')
    print('[BLOCKED] Domain ownership and full production route acceptance require review')
    return 0


# Run the requested operation without importing production side effects.
if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, RuntimeError, AssertionError) as error:
        print('[FAIL] ' + str(error), file=sys.stderr)
        sys.exit(1)

# end of file
