#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: isip_waf/scripts/isip_waf_prepare_production_candidate.py
#
# revision history:
# 20261110 (NE): generate combined HTTP and HTTPS frontend candidate.
#
# purpose:
# Build an offline Nginx and Anubis production-candidate configuration.
# Preserve Apache HTTP routing and HTTPS virtual-host routing.
# Reuse the existing verified backend and hostname discovery mechanisms.
#
# Never modify active configurations, services, or public listeners.
# This candidate is NOT authorized for deployment.
#
#------------------------------------------------------------------------------

# Import standard libraries.
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile

# Resolve the project and existing generator.
ROOT = Path(__file__).resolve().parent.parent
SOURCE_SCRIPT = ROOT / 'scripts/isip_waf_prepare_frontend.py'

# Define the immutable candidate destination.
DEST = ROOT / 'staging/production-cutover/frontend-candidate-0005'

# Define the current Apache private backend proposal.
HTTP_BACKEND = '127.0.0.1:18081'
HTTPS_BACKEND = '127.0.0.1:18443'

# Define the frontend's public listener bindings.
PUBLIC_HTTP = '198.51.100.11:80'
PUBLIC_HTTPS_PORT = 443

# Define the proposed Anubis listener.
ANUBIS_BACKEND = '127.0.0.1:18924'

# Require the known number of named HTTPS virtual hosts.
EXPECTED_HTTPS_HOSTS = 15


# Report an unsuccessful operation.
def fail(message):
    raise RuntimeError(message)


# Require an expected condition.
def require(condition, message):
    if not condition:
        fail(message)


# Calculate a regular file's SHA-256 checksum.
def digest(path):
    value = hashlib.sha256()

    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1048576), b''):
            value.update(block)

    return value.hexdigest()


# Import the existing offline frontend generator.
def load_source():
    require(
        SOURCE_SCRIPT.is_file() and not SOURCE_SCRIPT.is_symlink(),
        'Existing frontend generator is missing or linked',
    )

    spec = importlib.util.spec_from_file_location(
        'isip_existing_frontend',
        str(SOURCE_SCRIPT),
    )

    require(
        spec is not None and spec.loader is not None,
        'Cannot load existing frontend generator',
    )

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    return module


# Validate the discovered HTTPS host inventory.
def validate_hosts(hosts):
    require(
        len(hosts) == EXPECTED_HTTPS_HOSTS,
        'Expected {} named HTTPS hosts, found {}'.format(
            EXPECTED_HTTPS_HOSTS,
            len(hosts),
        ),
    )

    names = set()

    for host in hosts:
        hostname = host['hostname'].lower()

        require(
            re.fullmatch(r'[a-z0-9.-]+', hostname) is not None,
            'Invalid HTTPS host: ' + hostname,
        )

        require(
            hostname not in names,
            'Duplicated HTTPS host: ' + hostname,
        )

        names.add(hostname)

    return names


# Validate the proposed Apache backend port assignments.
def verify_backend_bindings(module):
    metadata = json.loads(module.MANIFEST.read_text())

    require(
        metadata.get('apache_backend') == {
            'http': HTTP_BACKEND,
            'https': HTTPS_BACKEND,
        },
        'Unexpected Apache backend listener assignments',
    )

    # Confirm that Apache's proposed HTTPS virtual hosts were remapped.
    proposed = (
        module.BACKEND / 'proposed/virtualhost.conf'
    ).read_text()

    # Count only uncommented, active HTTPS virtual-host declarations.
    active_https_hosts = [
        line.strip()
        for line in proposed.splitlines()
        if not line.lstrip().startswith('#')
        and re.match(
            r'^\s*<VirtualHost\s+\*:18443\s*>',
            line,
            re.I,
        )
    ]

    # Report the observed count before enforcing the invariant.
    print(
        '[INFO] Proposed active Apache HTTPS hosts: {}'.format(
            len(active_https_hosts)
        )
    )

    # Refuse incomplete or unexpected Apache routing.
    require(
        len(active_https_hosts) == EXPECTED_HTTPS_HOSTS,
        'Expected {} active Apache HTTPS virtual hosts, found {}'.format(
            EXPECTED_HTTPS_HOSTS,
            len(active_https_hosts),
        ),
    )

    # Confirm HTTP was mapped to the private backend listener.
    require(
        re.search(r'<VirtualHost\s+\*:18081\s*>',
                  proposed, re.I) is not None,
        'Private Apache HTTP virtual hosts missing',
    )


# Generate the common Nginx forwarding headers.
def forwarding_headers(scheme):
    return [
        '            proxy_http_version 1.1;',
        '            proxy_set_header Host $host;',
        '            proxy_set_header X-Real-IP $remote_addr;',
        '            proxy_set_header X-Forwarded-For $remote_addr;',
        '            proxy_set_header X-Forwarded-Proto ' + scheme + ';',
        '            proxy_set_header X-Forwarded-Host $host;',
        '            proxy_set_header Connection "";',
        '            proxy_connect_timeout 10s;',
        '            proxy_read_timeout 1800s;',
    ]


# Construct the Nginx candidate without touching live services.
def render_nginx(hosts, stage):
    lines = [
        '# ISIP WAF production frontend candidate.',
        '# NOT DEPLOYABLE: backend TLS and security gates remain open.',
        'worker_processes auto;',
        'pid ' + str(stage / 'nginx.pid') + ';',
        'error_log ' + str(stage / 'nginx-error.log') + ' warn;',
        'events { worker_connections 1024; }',
        'http {',
        '    access_log ' + str(stage / 'nginx-access.log') + ';',
        '    server_tokens off;',
        '',
        '    # Preserve all existing Apache HTTP virtual hosts.',
        '    server {',
        '        listen ' + PUBLIC_HTTP + ' default_server;',
        '        server_name _;',
        '        location / {',
        '            proxy_pass http://' + HTTP_BACKEND + ';',
    ]

    # Use Apache's existing HTTP redirects and application routing.
    lines += forwarding_headers('$scheme')

    lines += [
        '        }',
        '    }',
        '',
        '    # Reject unknown TLS hostnames pending default-host review.',
        '    server {',
        '        listen ' + str(PUBLIC_HTTPS_PORT) + ' ssl default_server;',
        '        server_name _;',
        '        ssl_reject_handshake on;',
        '    }',
    ]

    # Generate one HTTPS frontend for each named Apache HTTPS host.
    for host in hosts:
        names = [host['hostname']] + host['aliases']

        lines += [
            '',
            '    server {',
            '        listen ' + str(PUBLIC_HTTPS_PORT) + ' ssl;',
            '        server_name ' + ' '.join(names) + ';',
            '        ssl_certificate ' + {
            '/etc/letsencrypt/live/admin.example.test/cert.pem':
            '/etc/letsencrypt/live/admin.example.test/fullchain.pem',
        }.get(host['certificate'], host['certificate']) + ';',
            '        ssl_certificate_key ' + host['private_key_path'] + ';',
            '',
            '        location / {',
            '            proxy_pass http://' + ANUBIS_BACKEND + ';',
        ]

        # Send verified client transport information toward Anubis.
        lines += forwarding_headers('https')

        lines += [
            '        }',
            '    }',
        ]

    lines += [
        '}',
        '# end of file',
        '',
    ]

    return '\n'.join(lines)


# Publish a new immutable-by-convention candidate directory.
def publish(module, hosts, backend_hash):
    parent = DEST.parent

    require(
        parent.is_dir() and not parent.is_symlink(),
        'Candidate parent directory unavailable',
    )

    require(
        not DEST.exists() and not DEST.is_symlink(),
        'Candidate already exists; refusing overwrite',
    )

    temporary = Path(
        tempfile.mkdtemp(
            prefix='.frontend-candidate-0005-',
            dir=str(parent),
        )
    )

    try:
        # Create private candidate directories.
        (temporary / 'nginx').mkdir(mode=0o700)
        (temporary / 'anubis').mkdir(mode=0o700)

        # Write the actual proposed HTTP/HTTPS frontend configuration.
        nginx = temporary / 'nginx/nginx.conf'
        nginx.write_text(render_nginx(hosts, DEST))

        # Record the proposed Anubis routing without generating secrets.
        anubis = temporary / 'anubis/anubis.env.template'

        anubis.write_text(
            '# Candidate only. Not an approved runtime environment.\n'
            'BIND=' + ANUBIS_BACKEND + '\n'
            'TARGET=https://' + HTTPS_BACKEND + '\n'
            'TARGET_SNI=auto\n'
            'TARGET_INSECURE_SKIP_VERIFY=false\n'
            '# Backend SNI, certificate validation, client IP, policy,\n'
            '# signing keys, redirect domains and socket isolation unresolved.\n'
            '# end of file\n'
        )

        # Record the complete named HTTPS host inventory.
        inventory = temporary / 'https-hosts.json'
        inventory.write_text(json.dumps(hosts, indent=2) + '\n')

        # Make unresolved production requirements machine-readable.
        manifest = {
            'schema': 'isip-waf-production-frontend-candidate-v1',
            'status': 'non-deployable',
            'backend_checksums_sha256': backend_hash,
            'apache_http_backend': HTTP_BACKEND,
            'apache_https_backend': HTTPS_BACKEND,
            'nginx_http_listener': PUBLIC_HTTP,
            'nginx_https_port': PUBLIC_HTTPS_PORT,
            'anubis_bind': ANUBIS_BACKEND,
            'named_https_hosts': len(hosts),
            'blockers': [
                'Nginx syntax and certificate access not validated',
                'Default Apache HTTPS hostname behavior differs',
                'Anubis backend TLS verification and SNI unverified',
                'Anubis policies and application exemptions incomplete',
                'Anubis TCP listener isolation not approved',
                'Real 16-host application acceptance incomplete',
                'Fail2Ban production integration incomplete',
                'Executable activation and dual rollback incomplete',
            ],
        }

        metadata = temporary / 'manifest.json'
        metadata.write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + '\n'
        )

        # Record integrity fingerprints for all generated files.
        filenames = [
            'nginx/nginx.conf',
            'anubis/anubis.env.template',
            'https-hosts.json',
            'manifest.json',
        ]

        sums = temporary / 'SHA256SUMS'
        sums.write_text(
            ''.join(
                '{}  {}\n'.format(
                    digest(temporary / name),
                    name,
                )
                for name in sorted(filenames)
            )
        )

        # Keep all generated content private.
        for path in temporary.rglob('*'):
            if path.is_file():
                path.chmod(0o600)

        # Refuse to replace an existing candidate.
        require(
            not DEST.exists() and not DEST.is_symlink(),
            'Candidate appeared during publication',
        )

        # Publish the complete candidate atomically.
        temporary.rename(DEST)

    finally:
        # Remove only unpublished staging content.
        if temporary.exists():
            shutil.rmtree(str(temporary))

    print('[PASS] Production frontend candidate generated')
    print('[PASS] HTTP forwarding to Apache private backend included')
    print('[PASS] {} named HTTPS frontend hosts included'.format(len(hosts)))
    print('[INFO] Candidate: {}'.format(DEST))
    print('[BLOCKED] Candidate is not authorized for deployment')
    print('[PASS] Production configurations and services unchanged')


# Execute offline candidate generation.
def main():
    # Never generate as root.
    require(
        os.geteuid() != 0,
        'Run as the unprivileged project user',
    )

    # Refuse unexpected arguments.
    require(
        len(sys.argv) == 1,
        'This generator does not accept arguments',
    )

    # Authenticate the existing offline Apache source.
    module = load_source()
    backend_hash = module.verify_backend()

    # Discover the verified production HTTPS host inventory.
    hosts = module.discover_hosts()
    validate_hosts(hosts)

    # Verify proposed Apache private backend bindings.
    verify_backend_bindings(module)

    # Produce the new candidate.
    publish(module, hosts, backend_hash)


# Report failures explicitly.
if __name__ == '__main__':
    try:
        main()
    except (
        RuntimeError,
        OSError,
        ValueError,
        KeyError,
        TypeError,
    ) as exc:
        print('[FAIL] {}'.format(exc), file=sys.stderr)
        sys.exit(1)

# end of file
