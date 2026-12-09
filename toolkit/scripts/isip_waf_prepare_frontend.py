#!/usr/bin/env python
# Public reference export: identifiers and deployment pins normalized.
#
# file: isip_waf/scripts/isip_waf_prepare_frontend.py
#
# revision history:
# 20261106 (NE): exclude commented Apache virtual-host blocks.
# 20261106 (NE): prepare offline production frontend and Anubis draft.
#
# Read a checksum-verified Apache backend draft, discover its HTTPS virtual
# hosts, and generate an isolated frontend configuration draft. No services
# are modified. This package is deliberately NOT production deployable.
#------------------------------------------------------------------------------

# import standard-library dependencies
#
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile

# identify all source and destination paths
#
ROOT = Path(__file__).resolve().parent.parent
BACKEND = ROOT / 'staging/production-cutover/draft-0002'
DEST = ROOT / 'staging/production-cutover/frontend-draft-0002'
CONFIG = BACKEND / 'original/virtualhost.conf'
MANIFEST = BACKEND / 'manifest.json'
HTTP_BIND = '127.0.0.1:18081'
HTTPS_BIND = '127.0.0.1:18443'
ANUBIS_BIND = '127.0.0.1:18924'
METRICS_BIND = '127.0.0.1:19091'
REHEARSAL_HTTPS_PORT = 19443

# fail without changing the active system
#
def fail(message):
    sys.exit('[FAIL] ' + message)

# hash a file without loading large files into memory
#
def sha256(path):
    digest = hashlib.sha256()
    with path.open('rb') as handle:
        for data in iter(lambda: handle.read(1048576), b''):
            digest.update(data)
    return digest.hexdigest()

# check that a required file has safe type and ownership
#
def require_file(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_nlink != 1:
        fail('Required regular, non-linked file unavailable: ' + str(path))
    if path.stat().st_uid != os.geteuid():
        fail('Input not owned by current user: ' + str(path))

# verify exactly the inputs recorded by the backend checksums
#
def verify_backend():
    if BACKEND.is_symlink() or not BACKEND.is_dir():
        fail('Backend draft directory is missing or linked')
    checksums = BACKEND / 'SHA256SUMS'
    require_file(checksums)
    required = {
        'manifest.json', 'original/httpd.conf', 'original/ssl.conf',
        'original/virtualhost.conf', 'proposed/httpd.conf',
        'proposed/ssl.conf', 'proposed/virtualhost.conf',
    }
    recorded = {}
    for line in checksums.read_text().splitlines():
        match = re.fullmatch(r'([0-9a-f]{64})  ([A-Za-z0-9_./-]+)', line)
        if match is None or match.group(2) in recorded:
            fail('Invalid or duplicate backend checksum entry')
        recorded[match.group(2)] = match.group(1)
    if set(recorded) != required:
        fail('Unexpected backend checksum inventory')
    for name, expected in recorded.items():
        path = BACKEND / name
        require_file(path)
        if sha256(path) != expected:
            fail('Backend checksum mismatch: ' + name)
    metadata = json.loads(MANIFEST.read_text())
    if (metadata.get('schema') != 'isip-waf-cutover-draft-v1'
            or metadata.get('status') != 'non-deployable'
            or metadata.get('apache_backend') != {
                'http': HTTP_BIND, 'https': HTTPS_BIND}):
        fail('Unexpected backend manifest identity or port settings')
    return sha256(checksums)

# parse Apache HTTPS blocks without executing configuration directives
#
def discover_hosts():
    # Exclude disabled Apache configuration lines before parsing.
    #
    content = '\n'.join(
        line
        for line in CONFIG.read_text().splitlines()
        if not line.lstrip().startswith('#')
    )

    blocks = re.findall(
        r'<VirtualHost\s+\*:443\s*>(.*?)</VirtualHost\s*>',
        content, flags=re.IGNORECASE | re.DOTALL,
    )
    declared = len(re.findall(r'<VirtualHost\s+\*:443\s*>', content, re.I))
    if not blocks or len(blocks) != declared:
        fail('Unable to reliably isolate each Apache HTTPS virtual host')
    hosts = []
    seen = set()
    for block in blocks:
        fields = {}
        for key in ('ServerName', 'SSLCertificateFile', 'SSLCertificateKeyFile'):
            matches = re.findall(r'^\s*' + key + r'\s+(\S+)\s*(?:#.*)?$',
                                 block, flags=re.I | re.M)
            if len(matches) != 1:
                fail('HTTPS vhost has missing/ambiguous ' + key)
            fields[key] = matches[0].strip('"\'')
        hostname = fields['ServerName']
        cert = fields['SSLCertificateFile']
        key = fields['SSLCertificateKeyFile']
        if not re.fullmatch(r'[a-zA-Z0-9.-]+', hostname) or hostname in seen:
            fail('Invalid or duplicated HTTPS hostname: ' + hostname)
        if any(not re.fullmatch(r'/[a-zA-Z0-9_./-]+', value) or '..' in Path(value).parts
               for value in (cert, key)):
            fail('Unexpected TLS file path for ' + hostname)
        seen.add(hostname)
        aliases = re.findall(r'^\s*ServerAlias\s+(.+?)\s*$', block, re.I | re.M)
        if aliases:
            # An alias may require distinct TLS coverage; fail closed for manual review.
            for alias_line in aliases:
                for alias in alias_line.split():
                    if not re.fullmatch(r'[a-zA-Z0-9.-]+', alias):
                        fail('Wildcard or invalid HTTPS alias requires review: ' + hostname)
        hosts.append({'hostname': hostname, 'certificate': cert, 'private_key_path': key,
                      'aliases': [alias for line in aliases for alias in line.split()]})
    # Assign explicit ServerName declarations priority over aliases.
    #
    primary_names = set(
        host['hostname'].lower()
        for host in hosts
    )

    # Track ownership of aliases that do not have dedicated vhosts.
    #
    alias_owners = {}

    # Process each discovered HTTPS virtual host.
    #
    for host in hosts:

        # Normalize the current primary hostname.
        #
        primary = host['hostname'].lower()

        # Collect valid, unique aliases for this host.
        #
        resolved = []
        local_seen = set()

        for raw_alias in host['aliases']:

            # Normalize aliases before comparing hostname ownership.
            #
            alias = raw_alias.lower()

            # Reject repeated aliases within the same block.
            #
            if alias in local_seen:
                continue

            local_seen.add(alias)

            # A separately declared ServerName gets its own Nginx host.
            #
            if alias in primary_names:

                if alias != primary:
                    print(
                        '[INFO] Excluded duplicate alias {} from {}'.format(
                            alias,
                            primary,
                        )
                    )

                continue

            # Refuse aliases claimed by two different virtual hosts.
            #
            previous = alias_owners.get(alias)

            if previous is not None and previous != primary:
                fail(
                    'Ambiguous HTTPS alias {}: {} and {}'.format(
                        alias,
                        previous,
                        primary,
                    )
                )

            # Assign the alias to this host.
            #
            alias_owners[alias] = primary
            resolved.append(alias)

        # Update the in-memory inventory, not the Apache configuration.
        #
        host['aliases'] = resolved

    return hosts

# render HTTPS-only loopback rehearsal configuration
#
def render_nginx(hosts, stage_path):
    lines = [
        '# Generated offline. NOT APPROVED FOR PRODUCTION.',
        '# No public 80/443 listeners exist in this draft.',
        'worker_processes 1;',
        'pid ' + str(stage_path / 'nginx.pid') + ';',
        'error_log ' + str(stage_path / 'nginx-error.log') + ' warn;',
        'events { worker_connections 256; }',
        'http {',
        '    access_log off;',
        '    server {',
        '        listen 127.0.0.1:' + str(REHEARSAL_HTTPS_PORT) + ' ssl default_server;',
        '        server_name _;',
        '        ssl_reject_handshake on;',
        '    }',
    ]
    for host in hosts:
        lines += [
            '    server {',
            '        listen 127.0.0.1:' + str(REHEARSAL_HTTPS_PORT) + ' ssl;',
            '        server_name ' + ' '.join([host['hostname']] + host['aliases']) + ';',
            '        ssl_certificate ' + host['certificate'] + ';',
            '        ssl_certificate_key ' + host['private_key_path'] + ';',
            '        location / {',
            '            proxy_pass http://' + ANUBIS_BIND + ';',
            '            proxy_set_header Host $host;',
            '            proxy_set_header X-Real-IP $remote_addr;',
            '            proxy_set_header X-Forwarded-For $remote_addr;',
            '            proxy_set_header X-Forwarded-Proto https;',
            '            proxy_set_header Connection "";',
            '        }',
            '    }',
        ]
    return '\n'.join(lines + ['}', '# end of file', ''])

# publish immutable-by-convention local snapshot; no overwrite
#
def publish(hosts, backend_hash):
    parent = DEST.parent
    if parent.is_symlink() or not parent.is_dir() or DEST.exists() or DEST.is_symlink():
        fail('Destination unavailable or frontend draft already exists')
    tmp = Path(tempfile.mkdtemp(prefix='.frontend-draft-', dir=str(parent)))
    try:
        (tmp / 'nginx').mkdir(mode=0o700)
        (tmp / 'anubis').mkdir(mode=0o700)
        (tmp / 'nginx/nginx.conf').write_text(render_nginx(hosts, DEST))
        (tmp / 'anubis/anubis.env.template').write_text(
            '# Non-deployable template; no signing key or policy installed.\n'
            'BIND=' + ANUBIS_BIND + '\n'
            'METRICS_BIND=' + METRICS_BIND + '\n'
            'TARGET=https://' + HTTPS_BIND + '\n'
            '# POLICY_FNAME must be provided by an approved deployment.\n'
            '# Backend TLS/SNI and original Host preservation require testing.\n'
            '# end of file\n'
        )
        (tmp / 'routing-inventory.json').write_text(json.dumps(hosts, indent=2) + '\n')
        manifest = {
            'schema': 'isip-waf-frontend-draft-v1',
            'status': 'non-deployable',
            'backend_draft': 'draft-0002',
            'backend_checksums_sha256': backend_hash,
            'https_vhosts_discovered': len(hosts),
            'nginx_rehearsal_listener': '127.0.0.1:' + str(REHEARSAL_HTTPS_PORT),
            'anubis_rehearsal_bind': ANUBIS_BIND,
            'unresolved': [
                'All HTTP virtual-host redirects and Mailman HTTP paths',
                'Apache default SSL vhost and certificate fallback',
                'Application/API/download paths that cannot accept challenges',
                'Anubis policy, signing key, service unit and process identity',
                'Apache HTTPS backend SNI, Host, certificate and scheme behavior',
                'Certificate name/chain validity and Nginx key read permissions',
                'Complete Apache include-tree syntax and application behavior',
                'Port reservations, SELinux, firewall and live services',
                'Approved production activation and independently tested rollback',
            ],
        }
        (tmp / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
        names = ('nginx/nginx.conf', 'anubis/anubis.env.template',
                 'routing-inventory.json', 'manifest.json')
        (tmp / 'SHA256SUMS').write_text(''.join(
            sha256(tmp / name) + '  ' + name + '\n' for name in sorted(names)))
        for path in tmp.rglob('*'):
            os.chmod(path, 0o700 if path.is_dir() else 0o600)
        if DEST.exists() or DEST.is_symlink():
            fail('Frontend draft appeared during publication')
        tmp.rename(DEST)
    finally:
        if tmp.exists():
            shutil.rmtree(str(tmp))

# entry point: non-root and no active-system mutations
#
def main():
    if os.geteuid() == 0:
        fail('Run as the unprivileged project user')
    if len(sys.argv) != 1:
        fail('Usage: python3 scripts/isip_waf_prepare_frontend.py')
    if DEST.exists() or DEST.is_symlink():
        fail('Frontend draft already exists; no overwriting')
    backend_hash = verify_backend()
    hosts = discover_hosts()
    publish(hosts, backend_hash)
    print('[PASS] Offline frontend draft created: ' + str(DEST))
    print('[PASS] Apache HTTPS virtual hosts discovered: ' + str(len(hosts)))
    print('[INFO] Rehearsal Nginx HTTPS: 127.0.0.1:' + str(REHEARSAL_HTTPS_PORT))
    print('[INFO] Proposed Anubis bind: ' + ANUBIS_BIND)
    print('[INFO] Apache HTTPS target: ' + HTTPS_BIND)
    print('[BLOCKED] HTTP routing, application exemptions, TLS and rollback remain unverified.')
    print('[BLOCKED] No production configuration or services were changed.')

# launch the safe offline generator
#
if __name__ == '__main__':
    main()

# end of file
