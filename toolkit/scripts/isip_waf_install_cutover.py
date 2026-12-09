#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: scripts/isip_waf_install_cutover.py
#
# revision history:
# 20261113 (NE): Add strict install and verify for versioned WAF service bundle.
#
# purpose: Install only dedicated ISIP WAF service artifacts after an explicit
# --apply request. The tool does not touch Apache, existing Nginx, Fail2Ban,
# firewall rules, public listeners, or active services. New files are created
# without following symlinks; existing files are never overwritten. A receipt
# binds installed files to SHA256SUMS for later activation/rollback verification.
#------------------------------------------------------------------------------

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
BUNDLE_ROOT = ROOT / 'cutover-bundles'
BUNDLE_PATTERN = re.compile(r'cutover-[A-Za-z0-9_-]+\Z')
DEST_ROOT = Path('/etc/isip-waf')
RECEIPT = DEST_ROOT / 'install-receipt.json'
UNIT_ROOT = Path('/etc/systemd/system')
LOG_ROOT = Path('/var/log/isip-waf')

FILES = {
    'nginx/nginx.conf': (DEST_ROOT / 'nginx.conf', 0o640),
    'anubis/anubis.env.template': (DEST_ROOT / 'anubis.env.template', 0o600),
    'systemd/isip-waf-nginx.service': (UNIT_ROOT / 'isip-waf-nginx.service', 0o644),
    'systemd/isip-waf-anubis.service': (UNIT_ROOT / 'isip-waf-anubis.service', 0o644),
}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require_clean_directory(path):
    if not path.is_dir() or path.is_symlink():
        raise ValueError('Invalid or symlinked directory: {}'.format(path))
    for current in path.rglob('*'):
        if current.is_symlink() or not (current.is_dir() or current.is_file()):
            raise ValueError('Special file or symlink in bundle: {}'.format(current))


def validate_bundle(name):
    if not BUNDLE_PATTERN.fullmatch(name):
        raise ValueError('Invalid bundle identifier')
    base = BUNDLE_ROOT / name
    require_clean_directory(base)
    data = json.loads((base / 'bundle.json').read_text())
    if data.get('bundle') != name or data.get('production_activation_allowed') is not False:
        raise ValueError('Invalid bundle identity or activation guard')
    if data.get('installed') is not False:
        raise ValueError('Bundle unexpectedly claims installed state')
    if len(data.get('protected_hostnames', [])) != 13:
        raise ValueError('Protected host inventory is not 13')
    excluded = set(data.get('excluded_hostnames', []))
    if excluded != {'retired.example.test', 'www.retired.example.test'}:
        raise ValueError('Sold-domain exclusion mismatch')
    inventory = {}
    for line in (base / 'SHA256SUMS').read_text().splitlines():
        matched = re.fullmatch(r'([0-9a-f]{64})  ([^\s]+)', line)
        if not matched:
            raise ValueError('Invalid bundle checksum entry')
        namepart = matched.group(2)
        rel = Path(namepart)
        if rel.is_absolute() or '..' in rel.parts or namepart in inventory:
            raise ValueError('Unsafe or duplicate bundle checksum entry')
        inventory[namepart] = matched.group(1)
    actual = {
        current.relative_to(base).as_posix(): sha(current)
        for current in base.rglob('*')
        if current.is_file() and current.name != 'SHA256SUMS'
    }
    if actual != inventory:
        raise ValueError('Bundle checksum inventory invalid or extra files present')
    if set(FILES) - set(inventory):
        raise ValueError('Missing required service bundle inputs')
    nginx = (base / 'nginx/nginx.conf').read_text()
    if 'proxy_pass http://unix:/run/isip-waf-anubis/anubis.sock:;' not in nginx:
        raise ValueError('Expected Anubis Unix socket proxy missing')
    if 'frontend-candidate-' in '\n'.join(
            line for line in nginx.splitlines()
            if re.match(r'^\s*(pid|access_log|error_log)\s', line)):
        raise ValueError('Staging runtime paths remain in Nginx config')
    return base, data


def ensure_no_symlink_ancestors(path):
    for part in [path] + list(path.parents):
        if part.is_symlink():
            raise ValueError('Refusing path through symlink: {}'.format(part))


def inspect_host_targets():
    for dest, _ in FILES.values():
        ensure_no_symlink_ancestors(dest)
        if dest.exists() or dest.is_symlink():
            raise ValueError('Refusing to overwrite host file: {}'.format(dest))
    for path in (DEST_ROOT, UNIT_ROOT, LOG_ROOT):
        ensure_no_symlink_ancestors(path)
        if path.exists() and not path.is_dir():
            raise ValueError('Existing non-directory destination: {}'.format(path))
    if RECEIPT.exists() or RECEIPT.is_symlink():
        raise ValueError('Install receipt already exists')


def create_file_exclusive(source, destination, mode):
    descriptor = os.open(str(destination), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), mode)
    try:
        with os.fdopen(descriptor, 'wb') as output:
            output.write(source.read_bytes())
            output.flush()
            os.fsync(output.fileno())
        os.chmod(str(destination), mode)
    except BaseException:
        try:
            destination.unlink()
        except OSError:
            pass
        raise


def verify(name):
    base, data = validate_bundle(name)
    if not RECEIPT.is_file() or RECEIPT.is_symlink():
        raise ValueError('Installed receipt absent; run install with --apply')
    receipt = json.loads(RECEIPT.read_text())
    if receipt.get('bundle') != name or receipt.get('bundle_manifest_sha256') != sha(base / 'bundle.json'):
        raise ValueError('Installed bundle identity mismatch')
    expected = receipt.get('installed_sha256', {})
    if set(expected) != set(str(dst) for dst, mode in FILES.values()):
        raise ValueError('Install receipt file inventory mismatch')
    for source, (destination, mode) in FILES.items():
        ensure_no_symlink_ancestors(destination)
        if not destination.is_file() or destination.is_symlink():
            raise ValueError('Installed artifact missing: {}'.format(destination))
        if sha(destination) != sha(base / source) or sha(destination) != expected[str(destination)]:
            raise ValueError('Installed artifact changed: {}'.format(destination))
        if stat.S_IMODE(destination.stat().st_mode) != mode:
            raise ValueError('Installed artifact permissions changed: {}'.format(destination))
    print('[PASS] Dedicated ISIP WAF host file installation verified: {}'.format(name))
    print('[BLOCKED] Services not started; approved env, policies and live cutover are separate')


def install(name, apply):
    base, data = validate_bundle(name)
    inspect_host_targets()
    if not apply:
        print('[PASS] Bundle verified and dedicated host targets are currently unoccupied')
        for src, (dst, mode) in FILES.items():
            print('[PLAN] {} -> {} (mode {:04o})'.format(src, dst, mode))
        print('[BLOCKED] No host files created; pass --apply as root to install')
        return
    if os.geteuid() != 0:
        raise ValueError('--apply requires root')
    created_files = []
    created_dirs = []
    try:
        for directory, mode in ((DEST_ROOT, 0o750), (LOG_ROOT, 0o750)):
            if not directory.exists():
                directory.mkdir(mode=mode)
                created_dirs.append(directory)
        for src, (dst, mode) in FILES.items():
            create_file_exclusive(base / src, dst, mode)
            created_files.append(dst)
        receipt = {
            'schema': 'isip-waf-cutover-host-install-v1',
            'bundle': name,
            'bundle_manifest_sha256': sha(base / 'bundle.json'),
            'installed_sha256': {str(dst): sha(dst) for dst in created_files},
            'services_started': False,
            'production_activation_allowed': False,
        }
        temporary = DEST_ROOT / '.install-receipt.json.pending'
        if temporary.exists() or temporary.is_symlink():
            raise ValueError('Temporary receipt path already exists')
        descriptor = os.open(str(temporary), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600)
        with os.fdopen(descriptor, 'w') as output:
            output.write(json.dumps(receipt, indent=2, sort_keys=True) + '\n')
            output.flush()
            os.fsync(output.fileno())
        os.rename(str(temporary), str(RECEIPT))
        created_files.append(RECEIPT)
        # Refresh the unit file cache without starting or enabling units.
        result = subprocess.run(['systemctl', 'daemon-reload'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        if result.returncode:
            raise ValueError('systemd daemon-reload failed: ' + result.stderr[-1200:])
        verify(name)
        print('[PASS] Installed dedicated WAF config and systemd units; none started or enabled')
        print('[INFO] Existing Apache, Nginx, Fail2Ban and host firewall unchanged')
    except BaseException:
        for path in reversed(created_files):
            try:
                path.unlink()
            except OSError:
                pass
        temporary = DEST_ROOT / '.install-receipt.json.pending'
        if temporary.exists():
            temporary.unlink()
        for directory in reversed(created_dirs):
            try:
                directory.rmdir()
            except OSError:
                pass
        raise


def main():
    parser = argparse.ArgumentParser(description='Install or verify dedicated ISIP WAF systemd/config files')
    parser.add_argument('operation', choices=('install', 'verify'))
    parser.add_argument('bundle')
    parser.add_argument('--apply', action='store_true', help='Explicitly create dedicated host service files')
    args = parser.parse_args()
    if args.operation == 'verify':
        if args.apply:
            raise ValueError('--apply only valid with install')
        verify(args.bundle)
    else:
        install(args.bundle, args.apply)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as error:
        print('[FAIL] {}'.format(error), file=sys.stderr)
        sys.exit(1)

# end of file
