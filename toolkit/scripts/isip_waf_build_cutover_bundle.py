#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: scripts/isip_waf_build_cutover_bundle.py
#
# revision history:
# 20261113 (NE): Assemble real service deployment files from a checksummed socket candidate.
#
# purpose: Create the versioned Nginx and systemd configuration inputs for the
# authorized production cutover. The command writes ONLY in the project bundle
# directory. The next deployment stage installs and supervises these files.
# Reject unknown input, symlinks, unsafe paths, unexpected site scope, and stale
# hashes rather than constructing an ambiguous system-level configuration.
#------------------------------------------------------------------------------

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import tempfile

ROOT = Path(__file__).resolve().parent.parent
CANDIDATES = ROOT / 'staging' / 'production-cutover'
BUNDLES = ROOT / 'cutover-bundles'
CANDIDATE_NAME = re.compile(r'frontend-candidate-[0-9]{4}\Z')
BUNDLE_NAME = re.compile(r'cutover-[A-Za-z0-9_-]+\Z')
SOCKET = '/run/isip-waf-anubis/anubis.sock'
PROXY = 'proxy_pass http://unix:' + SOCKET + ':;'
EXCLUDED = ('retired.example.test', 'www.retired.example.test')
PROTECTED = (
    'publisher.example.test', 'www.research.example.test', 'research.example.test',
    'www.publisher.example.test', 'conference.example.test', 'images.example.test',
    'www.conference.example.test', 'www.images.example.test',
    'www.git.example.test', 'git.example.test', 'data.example.test',
    'www.data.example.test', 'admin.example.test',
)


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require_tree(root):
    if not root.is_dir() or root.is_symlink():
        raise ValueError('Missing or symlinked directory: ' + str(root))
    for path in root.rglob('*'):
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            raise ValueError('Symlink or special file in source: ' + str(path))


def verify_hash_inventory(root):
    inventory = root / 'SHA256SUMS'
    if not inventory.is_file() or inventory.is_symlink():
        raise ValueError('Missing candidate SHA256SUMS')
    expected = {}
    for line in inventory.read_text().splitlines():
        match = re.fullmatch(r'([0-9a-f]{64})  ([^\s]+)', line)
        if not match:
            raise ValueError('Invalid candidate inventory line')
        rel = Path(match.group(2))
        if rel.is_absolute() or '..' in rel.parts or str(rel) in expected:
            raise ValueError('Unsafe or duplicate candidate inventory entry')
        expected[str(rel)] = match.group(1)
    excluded_runtime = {'SHA256SUMS', 'nginx.pid', 'nginx-error.log', 'nginx-access.log'}
    actual = {
        path.relative_to(root).as_posix(): sha256(path)
        for path in root.rglob('*')
        if path.is_file() and path.name not in excluded_runtime
    }
    if actual != expected:
        raise ValueError('Candidate inventory mismatch')
    return sha256(inventory)


def validate_source(name):
    if not CANDIDATE_NAME.fullmatch(name):
        raise ValueError('Invalid candidate name')
    require_tree(CANDIDATES)
    source = CANDIDATES / name
    require_tree(source)
    original_hash = verify_hash_inventory(source)
    manifest = json.loads((source / 'manifest.json').read_text())
    config = (source / 'nginx/nginx.conf').read_text()
    env = (source / 'anubis/anubis.env.template').read_text()
    if manifest.get('candidate_id') != name or manifest.get('frontend_transport') != 'unix':
        raise ValueError('Wrong candidate metadata or transport')
    if config.count(PROXY) != len(PROTECTED):
        raise ValueError('Expected 13 Unix-socket proxy routes')
    hostnames = re.findall(r'^\s*server_name\s+([^;]+);', config, re.M)
    named = [h.strip() for h in hostnames if h.strip() != '_']
    if len(named) != len(PROTECTED) or set(named) != set(PROTECTED):
        raise ValueError('Protected hostname inventory differs')
    for domain in EXCLUDED:
        if re.search(r'(?<![A-Za-z0-9.-])' + re.escape(domain) + r'(?![A-Za-z0-9.-])', config + env):
            raise ValueError('Excluded sold domain appeared in config')
    if 'BIND_NETWORK=unix' not in env or 'BIND=' + SOCKET not in env:
        raise ValueError('Anubis Unix-socket configuration missing')
    if 'SOCKET_MODE=0660' not in env or 'TARGET_INSECURE_SKIP_VERIFY=false' not in env:
        raise ValueError('Backend TLS enforcement or socket mode missing')
    if 'TARGET_SNI=auto' not in env or 'TARGET=https://127.0.0.1:18443' not in env:
        raise ValueError('Unexpected Apache backend target')
    if not (source / 'systemd/isip-waf-anubis.service.template').is_file():
        raise ValueError('Missing staged systemd draft')
    return source, manifest, config, env, original_hash


def replace_directive(config, key, new_value):
    pattern = r'(?m)^\s*' + re.escape(key) + r'\s+[^;]+;'
    hits = list(re.finditer(pattern, config))
    if len(hits) != 1:
        raise ValueError('Expected one ' + key + ' directive')
    return re.sub(pattern, key + ' ' + new_value + ';', config, count=1)


def nginx_service():
    return '''# file: /etc/systemd/system/isip-waf-nginx.service
# revision history:
# 20261113 (NE): generated Nginx frontend service for verified cutover bundle.
# purpose: Dedicated service; do not replace system nginx.service.
[Unit]
Description=ISIP WAF nginx frontend
After=network-online.target isip-waf-anubis.service
Wants=network-online.target
Requires=isip-waf-anubis.service

[Service]
Type=forking
PIDFile=/run/isip-waf-nginx/nginx.pid
RuntimeDirectory=isip-waf-nginx
RuntimeDirectoryMode=0755
ExecStartPre=/usr/sbin/nginx -t -c /etc/isip-waf/nginx.conf
ExecStart=/usr/sbin/nginx -c /etc/isip-waf/nginx.conf
ExecReload=/usr/sbin/nginx -s reload -c /etc/isip-waf/nginx.conf
ExecStop=/usr/sbin/nginx -s quit -c /etc/isip-waf/nginx.conf
Restart=on-failure
PrivateTmp=yes
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
# end of file
'''


def anubis_service():
    return '''# file: /etc/systemd/system/isip-waf-anubis.service
# revision history:
# 20261113 (NE): generated Anubis DynamicUser Unix-socket service.
# purpose: Dedicated unprivileged WAF backend. Env and policy require approval.
[Unit]
Description=ISIP WAF Anubis
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
DynamicUser=yes
User=isipwaf
Group=nginx
RuntimeDirectory=isip-waf-anubis
RuntimeDirectoryMode=0750
EnvironmentFile=/etc/isip-waf/anubis.env
ExecStart=/usr/bin/anubis
Restart=on-failure
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes

[Install]
WantedBy=multi-user.target
# end of file
'''


def safe_write(path, contents, mode=0o640):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(contents)
    path.chmod(mode)


def build(candidate_name, bundle_name):
    if not BUNDLE_NAME.fullmatch(bundle_name):
        raise ValueError('Invalid cutover bundle identifier')
    source, manifest, config, env, source_hash = validate_source(candidate_name)
    if BUNDLES.exists():
        require_tree(BUNDLES)
    else:
        BUNDLES.mkdir(mode=0o700)
    destination = BUNDLES / bundle_name
    if destination.exists() or destination.is_symlink():
        raise ValueError('Refusing to overwrite existing bundle')

    # Rewrite only non-application process paths; leave frontend routes/certs intact.
    config = replace_directive(config, 'pid', '/run/isip-waf-nginx/nginx.pid')
    config = replace_directive(config, 'error_log', '/var/log/isip-waf/nginx-error.log warn')
    config = replace_directive(config, 'access_log', '/var/log/isip-waf/nginx-access.log')

    # Include shared request/concurrency budgets in future generated bundles.
    #
    from isip_waf_nginx_limits import inject
    config = inject(config)
    if re.search(r'(?m)^\s*(pid|error_log|access_log)\s+.*frontend-candidate-', config):
        raise ValueError('Stale staging runtime paths still present')
    if config.count(PROXY) != 13:
        raise ValueError('Frontend proxy routes changed during rendering')

    # Do not silently invent policy, signing secrets, or TLS material.
    env = '# Generated from ' + candidate_name + '; policy/signing configuration must be supplied before installation.\n' + env
    temp = Path(tempfile.mkdtemp(prefix='.isip-bundle-', dir=str(BUNDLES)))
    try:
        safe_write(temp / 'nginx/nginx.conf', config)
        safe_write(temp / 'anubis/anubis.env.template', env)
        safe_write(temp / 'systemd/isip-waf-nginx.service', nginx_service())
        safe_write(temp / 'systemd/isip-waf-anubis.service', anubis_service())
        report = {
            'schema': 'isip-waf-cutover-bundle-v1',
            'candidate': candidate_name,
            'candidate_sha256s_sha256': source_hash,
            'bundle': bundle_name,
            'protected_hostnames': list(PROTECTED),
            'excluded_hostnames': list(EXCLUDED),
            'source_candidate_status': manifest.get('status'),
            'production_activation_allowed': False,
            'installed': False,
            'pending': [
                'Approved production Anubis policy and signing configuration',
                'Apache private backend listeners and rollback checkpoint',
                'Host backend firewall and production Fail2Ban configuration',
                'Apache-only legacy name behavior at shared public listeners',
                'Real systemd unit validation on this host',
                'Real public listener ownership and rollback acceptance',
                'Explicit operator approval',
            ],
        }
        safe_write(temp / 'bundle.json', json.dumps(report, indent=2, sort_keys=True) + '\n')
        files = sorted(p for p in temp.rglob('*') if p.is_file())
        safe_write(temp / 'SHA256SUMS', ''.join(
            '{}  {}\n'.format(sha256(p), p.relative_to(temp).as_posix())
            for p in files), 0o600)
        os.rename(str(temp), str(destination))
    finally:
        if temp.exists():
            shutil.rmtree(temp)
    print('[PASS] Created production service configuration bundle: ' + str(destination))
    print('[PASS] Preserved all 13 protected HTTPS vhosts and excluded the two sold names')
    print('[INFO] No host files or services changed')
    print('[BLOCKED] Bundle is not approved for activation; remaining stages install and verify it')


def main():
    parser = argparse.ArgumentParser(description='Build the actual WAF service configuration bundle')
    parser.add_argument('candidate')
    parser.add_argument('bundle')
    args = parser.parse_args()
    build(args.candidate, args.bundle)


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, KeyError, json.JSONDecodeError) as exc:
        raise SystemExit('[FAIL] ' + str(exc))

# end of file
