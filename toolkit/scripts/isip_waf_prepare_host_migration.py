#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: scripts/isip_waf_prepare_host_migration.py
#
# revision history:
# 20261113 (NE): Recognize and preserve Apache Listen 443 https protocol.
# 20261113 (NE): Prepare pinned Apache/Nginx/Anubis live-listener migration inputs.
#
# purpose: Generate actual deployment configuration replacements using the
# host's current Apache listener files and the already-installed WAF bundle.
# Preserve every Apache VirtualHost and the two sold-domain definitions.
# Only create versioned staging artifacts; never change /etc or services.
# Refuse ambiguous listeners, unverified bundles, links and duplicate output.
#------------------------------------------------------------------------------

import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
BUNDLE_ROOT = ROOT / 'cutover-bundles'
STAGE_ROOT = ROOT / 'host-migrations'
APACHE_ROOT = Path('/etc/httpd')
APACHE_FILES = (
    APACHE_ROOT / 'conf/httpd.conf',
    APACHE_ROOT / 'conf.d/ssl.conf',
)
SOLD_DOMAINS = ('retired.example.test', 'www.retired.example.test')
PROTECTED = (
    'publisher.example.test', 'www.research.example.test', 'research.example.test',
    'www.publisher.example.test', 'conference.example.test', 'images.example.test',
    'www.conference.example.test', 'www.images.example.test',
    'www.git.example.test', 'git.example.test',
    'data.example.test', 'www.data.example.test', 'admin.example.test',
)
LISTEN_RE = re.compile(r'(?m)^([ \t]*Listen[ \t]+)([^\s#]+)([ \t]+[A-Za-z][A-Za-z0-9_-]*)?([ \t]*(?:\#.*)?)$')
NGINX_LISTEN_RE = re.compile(r'(?m)^(\s*listen\s+)([^;]+)(;)')
SAFE_ID = re.compile(r'(?:cutover|host-migration)-[A-Za-z0-9_-]+\Z')


def sha256(payload):
    return hashlib.sha256(payload).hexdigest()


def require_regular(path):
    for component in (path,) + tuple(path.parents):
        if component.is_symlink():
            raise ValueError('Symlink prohibited: {}'.format(component))
    if not path.is_file() or not stat.S_ISREG(path.stat().st_mode):
        raise ValueError('Missing or non-regular source: {}'.format(path))
    return path.read_bytes()


def verify_bundle(identifier):
    if not SAFE_ID.fullmatch(identifier) or not identifier.startswith('cutover-'):
        raise ValueError('Unsafe bundle ID')
    bundle = BUNDLE_ROOT / identifier
    inventory = require_regular(bundle / 'SHA256SUMS').decode()
    listed = {}
    for line in inventory.splitlines():
        match = re.fullmatch(r'([a-f0-9]{64})  ([A-Za-z0-9_./-]+)', line)
        if not match:
            raise ValueError('Malformed checksum inventory')
        name = match.group(2)
        rel = Path(name)
        if rel.is_absolute() or '..' in rel.parts or name in listed:
            raise ValueError('Unsafe checksum inventory entry')
        listed[name] = match.group(1)
    required = {'nginx/nginx.conf', 'anubis/anubis.env.template',
                'systemd/isip-waf-anubis.service', 'systemd/isip-waf-nginx.service',
                'bundle.json'}
    if set(listed) != required:
        raise ValueError('Unexpected bundle file inventory')
    for name, expected in listed.items():
        if sha256(require_regular(bundle / name)) != expected:
            raise ValueError('Bundle checksum mismatch: {}'.format(name))
    metadata = json.loads(require_regular(bundle / 'bundle.json'))
    if metadata.get('bundle') != identifier:
        raise ValueError('Bundle identity mismatch')
    if sorted(metadata.get('protected_hostnames', [])) != sorted(PROTECTED):
        raise ValueError('Protected scope mismatch')
    if sorted(metadata.get('excluded_hostnames', [])) != sorted(SOLD_DOMAINS):
        raise ValueError('Sold-domain exclusion mismatch')
    return bundle


def all_apache_listeners():
    config_tree = (APACHE_ROOT / 'conf', APACHE_ROOT / 'conf.d')
    paths = []
    for directory in config_tree:
        if not directory.is_dir():
            raise ValueError('Missing Apache config directory: {}'.format(directory))
        for path in sorted(directory.rglob('*.conf')):
            contents = require_regular(path).decode('utf-8')
            for match in LISTEN_RE.finditer(contents):
                paths.append((path, match.group(2)))
    return paths


def rewrite_apache(public_ip):
    listeners = all_apache_listeners()
    if len(listeners) != 2:
        raise ValueError('Expected exactly two active Apache Listen directives, observed: {}'.format(listeners))
    expected_paths = set(APACHE_FILES)
    if set(path for path, unused in listeners) != expected_paths:
        raise ValueError('Apache Listen ownership differs from expected conf/httpd.conf and conf.d/ssl.conf: {}'.format(listeners))
    result = {}
    for path in APACHE_FILES:
        original = require_regular(path)
        decoded = original.decode('utf-8')
        matches = list(LISTEN_RE.finditer(decoded))
        if len(matches) != 1:
            raise ValueError('Expected one Listen directive in {}'.format(path))
        address = matches[0].group(2)
        protocol = (matches[0].group(3) or '').strip().lower()
        if path == APACHE_FILES[0]:
            if protocol not in ('', 'http'):
                raise ValueError('Unexpected Apache HTTP listener protocol {}'.format(protocol))
            if address not in (public_ip + ':80', '80', '*:80'):
                raise ValueError('Unexpected Apache HTTP listener {}'.format(address))
            replacement = '127.0.0.1:80'
        else:
            if protocol not in ('', 'https'):
                raise ValueError('Unexpected Apache HTTPS listener protocol {}'.format(protocol))
            if address not in ('443', '*:443', public_ip + ':443'):
                raise ValueError('Unexpected Apache HTTPS listener {}'.format(address))
            replacement = '127.0.0.1:443'
        candidate = LISTEN_RE.sub(lambda match: match.group(1) + replacement + (match.group(3) or '') + match.group(4), decoded, count=1)
        if candidate == decoded:
            raise ValueError('Apache listener unchanged unexpectedly')
        # Refuse accidental VirtualHost edits. Rewriting Listen alone keeps
        # sold-domain definitions verbatim, including their TLS settings.
        if '<VirtualHost' in decoded and '<VirtualHost' not in candidate:
            raise ValueError('Apache virtual hosts changed unexpectedly')
        result[path] = (original, candidate.encode('utf-8'))
    return result


def rewrite_nginx(config, public_ip):
    text = config.decode('utf-8')
    host_matches = re.findall(r'(?m)^\s*server_name\s+([^;]+);', text)
    actual_hosts = [host.strip() for host in host_matches if host.strip() != '_']
    if sorted(actual_hosts) != sorted(PROTECTED):
        raise ValueError('Nginx protected names changed')
    if any(domain in text for domain in SOLD_DOMAINS):
        raise ValueError('Sold-domain name found in frontend')
    changes = [0, 0]

    def replace(match):
        raw = match.group(2).strip()
        if raw == public_ip + ':80 default_server':
            changes[0] += 1
            new = raw
        elif raw in ('443 ssl', '443 ssl default_server'):
            changes[1] += 1
            new = public_ip + ':' + raw
        else:
            raise ValueError('Unexpected Nginx listener: {}'.format(raw))
        return match.group(1) + new + match.group(3)

    text = NGINX_LISTEN_RE.sub(replace, text)
    if changes != [1, 14]:
        raise ValueError('Expected one HTTP listener and 14 HTTPS listeners; observed {}'.format(changes))
    old = 'proxy_pass http://127.0.0.1:18081;'
    if text.count(old) != 1:
        raise ValueError('Expected exactly one Apache HTTP proxy target')
    text = text.replace(old, 'proxy_pass http://127.0.0.1:80;')
    if 'proxy_pass http://unix:/run/isip-waf-anubis/anubis.sock:;' not in text:
        raise ValueError('Anubis Unix socket proxy missing')
    return text.encode('utf-8')


def rewrite_anubis(env):
    text = env.decode('utf-8')
    old = 'TARGET=https://127.0.0.1:18443'
    if text.count(old) != 1:
        raise ValueError('Unexpected Apache TLS upstream')
    text = text.replace(old, 'TARGET=https://127.0.0.1:443')
    if 'TARGET_INSECURE_SKIP_VERIFY=false' not in text or 'TARGET_SNI=auto' not in text:
        raise ValueError('Backend TLS verification requirements missing')
    # No invented signing secrets, redirect allowlists or production policy.
    # The operator must provide and validate those separately before installation.
    return text.encode('utf-8')


def write(path, value, mode):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream:
        stream.write(value)
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(path, mode)


def prepare(bundle_id, migration_id, public_ip):
    if not SAFE_ID.fullmatch(migration_id) or not migration_id.startswith('host-migration-'):
        raise ValueError('Unsafe migration ID')
    ip = ipaddress.ip_address(public_ip)
    if ip.version != 4 or ip.is_loopback or ip.is_private or ip.is_unspecified:
        raise ValueError('Expected explicit public IPv4 listener address')
    bundle = verify_bundle(bundle_id)
    apache = rewrite_apache(public_ip)
    nginx = rewrite_nginx(require_regular(bundle / 'nginx/nginx.conf'), public_ip)
    env = rewrite_anubis(require_regular(bundle / 'anubis/anubis.env.template'))
    STAGE_ROOT.mkdir(exist_ok=True, mode=0o700)
    destination = STAGE_ROOT / migration_id
    if destination.exists() or destination.is_symlink():
        raise ValueError('Refusing to overwrite existing migration output')
    destination.mkdir(mode=0o700)
    files = {}
    try:
        for source, (before, after) in apache.items():
            rel = 'apache/' + source.relative_to(APACHE_ROOT).as_posix()
            write(destination / rel, after, 0o600)
            files[str(source)] = {
                'original_sha256': sha256(before),
                'replacement_sha256': sha256(after),
                'replacement': rel,
                'mode': stat.S_IMODE(source.stat().st_mode),
            }
        write(destination / 'nginx/nginx.conf', nginx, 0o600)
        write(destination / 'anubis/anubis.env.pending-review', env, 0o600)
        report = {
            'schema': 'isip-waf-apache-loopback-migration-v1',
            'bundle': bundle_id,
            'migration': migration_id,
            'public_ipv4': public_ip,
            'apache_changes': files,
            'generated_nginx_sha256': sha256(nginx),
            'generated_anubis_sha256': sha256(env),
            'sold_vhost_files_modified': False,
            'installed': False,
            'production_authorized': False,
            'unresolved': [
                'Verify Apache private Listen binding against complete host configuration',
                'Validate original Apache vhosts on loopback ports 80 and 443',
                'Verify Nginx public bind and TLS certificates',
                'Finalize and validate Anubis policy, redirect allowlist and signing key',
                'Verify production Fail2Ban and backend access controls',
                'Prove executable rollback on exact installed artifacts',
                'Explicit change authorization and accepted sold-domain public behavior',
            ],
        }
        write(destination / 'migration.json', (json.dumps(report, indent=2, sort_keys=True) + '\n').encode(), 0o600)
        entries = sorted(p for p in destination.rglob('*') if p.is_file())
        write(destination / 'SHA256SUMS', ''.join(
            '{}  {}\n'.format(sha256(p.read_bytes()), p.relative_to(destination).as_posix())
            for p in entries).encode(), 0o600)
    except BaseException:
        # Avoid leaving misleading incomplete staging artifacts.
        import shutil
        shutil.rmtree(destination)
        raise
    print('[PASS] Generated exact Apache listener migration: {}'.format(destination))
    print('[PASS] Existing Apache VirtualHost files are NOT modified')
    print('[PASS] Nginx HTTPS listeners pinned to {}'.format(public_ip))
    print('[PASS] Apache backend target prepared for loopback ports 80/443')
    print('[BLOCKED] Generated files are staging-only; no host changes performed')


def main():
    parser = argparse.ArgumentParser(description='Create non-destructive Apache/Nginx migration inputs')
    parser.add_argument('bundle')
    parser.add_argument('migration_id')
    parser.add_argument('--public-ip', required=True)
    args = parser.parse_args()
    prepare(args.bundle, args.migration_id, args.public_ip)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        print('[BLOCKED] {}'.format(exc), file=sys.stderr)
        sys.exit(2)

# end of file
