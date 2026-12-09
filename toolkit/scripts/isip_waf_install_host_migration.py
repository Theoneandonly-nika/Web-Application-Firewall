#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: scripts/isip_waf_install_host_migration.py
#
# revision history:
# 20261113 (NE): Stage pinned production migration inputs without changing running services.
#
# purpose: Verify the generated host-migration artifact and pin it under
# /etc/isip-waf. Preserve production Apache, all VirtualHost files, existing
# systemd units, active Anubis env, installed nginx.conf, and firewall rules.
# Stage only immutable replacement copies and an explicitly UNAPPROVED plan.
# Never substitute an invented policy, signing secret, or authorization.
#------------------------------------------------------------------------------

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

ROOT = Path(__file__).resolve().parent.parent
MIGRATIONS = ROOT / 'host-migrations'
STAGE = Path('/etc/isip-waf')
PLAN = STAGE / 'live-cutover-plan.json.pending-review'
RECEIPT = STAGE / 'host-migration-stage-receipt.json'
SAFE_NAME = re.compile(r'host-migration-[A-Za-z0-9_-]+\Z')
PROTECTED = (
    'publisher.example.test', 'www.research.example.test', 'research.example.test',
    'www.publisher.example.test', 'conference.example.test', 'images.example.test',
    'www.conference.example.test', 'www.images.example.test',
    'www.git.example.test', 'git.example.test',
    'data.example.test', 'www.data.example.test', 'admin.example.test',
)
SOLD = ('retired.example.test', 'www.retired.example.test')
SOURCES = {
    'apache/conf/httpd.conf': Path('/etc/httpd/conf/httpd.conf'),
    'apache/conf.d/ssl.conf': Path('/etc/httpd/conf.d/ssl.conf'),
}
OUTPUT = {
    'apache/conf/httpd.conf': STAGE / 'apache/conf/httpd.conf',
    'apache/conf.d/ssl.conf': STAGE / 'apache/conf.d/ssl.conf',
    'nginx/nginx.conf': STAGE / 'nginx.next.conf',
    'anubis/anubis.env.pending-review': STAGE / 'anubis.env.pending-review',
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def check_path(path):
    for element in (path,) + tuple(path.parents):
        if element.is_symlink():
            raise ValueError('Symlinked path rejected: {}'.format(element))


def read_regular(path):
    check_path(path)
    if not path.is_file() or not stat.S_ISREG(path.stat().st_mode):
        raise ValueError('Missing or special file: {}'.format(path))
    return path.read_bytes()


def parse_inventory(directory):
    entries = {}
    for line in read_regular(directory / 'SHA256SUMS').decode('utf-8').splitlines():
        match = re.fullmatch(r'([a-f0-9]{64})  ([A-Za-z0-9_./-]+)', line)
        if not match:
            raise ValueError('Invalid migration SHA256SUMS entry')
        relative = Path(match.group(2))
        if relative.is_absolute() or '..' in relative.parts or relative.as_posix() in entries:
            raise ValueError('Unsafe or duplicate migration entry')
        entries[relative.as_posix()] = match.group(1)
    if set(entries) != set(OUTPUT) | {'migration.json'}:
        raise ValueError('Unexpected migration file inventory')
    for item, expected in entries.items():
        if digest(read_regular(directory / item)) != expected:
            raise ValueError('Checksum mismatch: {}'.format(item))
    return entries


def validate(name):
    if not SAFE_NAME.fullmatch(name):
        raise ValueError('Invalid migration ID')
    directory = MIGRATIONS / name
    check_path(directory)
    if not directory.is_dir():
        raise ValueError('Missing generated migration: {}'.format(directory))
    entries = parse_inventory(directory)
    metadata = json.loads(read_regular(directory / 'migration.json'))
    if metadata.get('schema') != 'isip-waf-apache-loopback-migration-v1':
        raise ValueError('Unexpected migration schema')
    if metadata.get('migration') != name or metadata.get('bundle') != 'cutover-0008':
        raise ValueError('Unexpected migration or bundle identity')
    if metadata.get('sold_vhost_files_modified') is not False or metadata.get('installed') is not False:
        raise ValueError('Migration metadata does not preserve exclusions')
    old_files = metadata.get('apache_changes', {})
    if set(old_files) != set(str(p) for p in SOURCES.values()):
        raise ValueError('Apache source inventory differs')
    for relative, source in SOURCES.items():
        original = read_regular(source)
        change = old_files[str(source)]
        if change.get('replacement') != relative:
            raise ValueError('Migration replacement ownership mismatch')
        if digest(original) != change.get('original_sha256'):
            raise ValueError('Original Apache file has changed since migration generation')
        staged = read_regular(directory / relative)
        if digest(staged) != change.get('replacement_sha256'):
            raise ValueError('Apache replacement pin mismatch')
        if any(sold.encode('ascii') in staged.lower() for sold in SOLD):
            raise ValueError('Refusing Apache listener replacement mentioning sold domain')
    nginx = read_regular(directory / 'nginx/nginx.conf').decode('utf-8')
    env = read_regular(directory / 'anubis/anubis.env.pending-review').decode('utf-8')
    if any(sold in nginx for sold in SOLD):
        raise ValueError('Sold host unexpectedly added to nginx')
    if not all('server_name ' + domain + ';' in nginx for domain in PROTECTED):
        raise ValueError('Protected host inventory incomplete')
    if 'TARGET=https://127.0.0.1:443' not in env or 'TARGET_INSECURE_SKIP_VERIFY=false' not in env:
        raise ValueError('Anubis TLS target verification changed')
    if 'proxy_pass http://127.0.0.1:80;' not in nginx:
        raise ValueError('Apache HTTP loopback target not configured')
    if metadata.get('generated_nginx_sha256') != digest(nginx.encode('utf-8')):
        raise ValueError('Nginx migration metadata checksum mismatch')
    if metadata.get('generated_anubis_sha256') != digest(env.encode('utf-8')):
        raise ValueError('Anubis migration metadata checksum mismatch')
    return directory, metadata, entries


def stage_plan(name, metadata, entries):
    return {
        'schema': 'isip-waf-host-handoff-v1',
        'bundle': metadata['bundle'],
        'migration': name,
        'authorization': 'NOT_APPROVED',
        'approved_by': None,
        'approved_change_id': None,
        'production_status': 'BLOCKED',
        'sold_domain_config_policy': 'NEVER_MODIFY',
        'protected_hosts': list(PROTECTED),
        'excluded_hosts': list(SOLD),
        'apache_service': 'httpd',
        'nginx_service': 'isip-waf-nginx',
        'anubis_service': 'isip-waf-anubis',
        'backend_access_controls_verified': False,
        'application_approval_record': None,
        'apache_changes': [
            {
                'live': str(source),
                'private_replacement': str(OUTPUT[relative]),
                'original_sha256': metadata['apache_changes'][str(source)]['original_sha256'],
                'replacement_sha256': entries[relative],
            }
            for relative, source in SOURCES.items()
        ],
        'healthchecks': [],
        'mandatory_remaining': [
            'Approve and install /etc/isip-waf/anubis.env with correct key, policies and REDIRECT_DOMAINS',
            'Apply pinned Nginx replacement transactionally with reversible install receipt update',
            'Validate final installed systemd units and Apache loopback configuration',
            'Approve host firewall and Fail2Ban rules after isolated verification',
            'Verify HTTPS healthchecks actually target bound public IP and working certificates',
            'Record application signoff and explicit treatment of sold-domain public requests',
            'Authorize exact release and prove real service rollback',
        ],
    }


def create_exclusive(path, content, mode):
    check_path(path)
    descriptor = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), mode)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(str(path), mode)
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def validate_targets():
    if not STAGE.is_dir() or STAGE.is_symlink():
        raise ValueError('Patch 2 dedicated /etc/isip-waf installation missing')
    for path in list(OUTPUT.values()) + [PLAN, RECEIPT]:
        check_path(path)
    for path in list(OUTPUT.values()) + [PLAN, RECEIPT]:
        if path.exists() or path.is_symlink():
            raise ValueError('Refusing to overwrite existing migration staging path: {}'.format(path))


def stage(name, apply):
    directory, metadata, entries = validate(name)
    validate_targets()
    for relative, target in OUTPUT.items():
        print('[PLAN] {} -> {}'.format(directory / relative, target))
    print('[PLAN] UNAPPROVED cutover plan -> {}'.format(PLAN))
    if not apply:
        print('[BLOCKED] No files installed; pass --apply with sudo to stage protected copies')
        return
    if os.geteuid() != 0:
        raise ValueError('Staging /etc/isip-waf requires sudo')
    directories = []
    files = []
    try:
        for target in OUTPUT.values():
            if not target.parent.exists():
                target.parent.mkdir(mode=0o700, parents=True)
                directories.append(target.parent)
        for relative, target in OUTPUT.items():
            create_exclusive(target, read_regular(directory / relative), 0o600)
            files.append(target)
        plan = stage_plan(name, metadata, entries)
        create_exclusive(PLAN, (json.dumps(plan, indent=2, sort_keys=True) + '\n').encode('utf-8'), 0o600)
        files.append(PLAN)
        receipt = {
            'schema': 'isip-waf-host-migration-stage-v1',
            'migration': name,
            'manifest_sha256': digest(read_regular(directory / 'migration.json')),
            'staged_sha256': {str(target): digest(read_regular(target)) for target in OUTPUT.values()},
            'plan_sha256': digest(read_regular(PLAN)),
            'production_unchanged': True,
        }
        create_exclusive(RECEIPT, (json.dumps(receipt, indent=2, sort_keys=True) + '\n').encode('utf-8'), 0o600)
        files.append(RECEIPT)
        verify(name)
        print('[PASS] Exact Apache listener and WAF migration artifacts staged under /etc/isip-waf')
        print('[INFO] Production Apache, listeners, systemd units and firewall unchanged')
    except BaseException:
        for path in reversed(files):
            path.unlink(missing_ok=True)
        for directory in sorted(set(directories), key=lambda p: len(p.parts), reverse=True):
            try:
                directory.rmdir()
            except OSError:
                pass
        raise


def verify(name):
    directory, metadata, entries = validate(name)
    receipt = json.loads(read_regular(RECEIPT))
    if receipt.get('schema') != 'isip-waf-host-migration-stage-v1' or receipt.get('migration') != name:
        raise ValueError('Wrong staging receipt')
    if receipt.get('manifest_sha256') != digest(read_regular(directory / 'migration.json')):
        raise ValueError('Migration manifest changed')
    if set(receipt.get('staged_sha256', {})) != set(str(item) for item in OUTPUT.values()):
        raise ValueError('Staged file inventory mismatch')
    for relative, target in OUTPUT.items():
        if digest(read_regular(directory / relative)) != digest(read_regular(target)):
            raise ValueError('Staged replacement differs from migration: {}'.format(target))
        if receipt['staged_sha256'][str(target)] != digest(read_regular(target)):
            raise ValueError('Staged artifact changed: {}'.format(target))
        if stat.S_IMODE(target.stat().st_mode) != 0o600:
            raise ValueError('Staged file permissions changed: {}'.format(target))
    if digest(read_regular(PLAN)) != receipt.get('plan_sha256'):
        raise ValueError('Cutover planning record changed')
    plan = json.loads(read_regular(PLAN))
    if plan.get('authorization') != 'NOT_APPROVED' or plan.get('production_status') != 'BLOCKED':
        raise ValueError('Staged plan must remain unapproved')
    print('[PASS] Pinned host migration staged and verified: {}'.format(name))
    print('[BLOCKED] Active env, firewall policy, live service transition and approval remain separate')


def main():
    parser = argparse.ArgumentParser(description='Stage verified host migration inputs without service changes')
    parser.add_argument('command', choices=('stage', 'verify'))
    parser.add_argument('migration')
    parser.add_argument('--apply', action='store_true')
    args = parser.parse_args()
    if args.command == 'verify' and args.apply:
        raise ValueError('Cannot apply a verification')
    if args.command == 'stage':
        stage(args.migration, args.apply)
    else:
        verify(args.migration)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        print('[BLOCKED] {}'.format(exc), file=sys.stderr)
        sys.exit(2)

# end of file
