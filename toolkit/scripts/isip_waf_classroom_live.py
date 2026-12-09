#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
# file: scripts/isip_waf_classroom_live.py
# revision history:
# 20261125 (NE): Journal classroom overlay apply/recovery through dedicated reload.
# purpose: Preserve original cutover approvals; record this configuration separately.
# Python 3.6 compatible.

import argparse
import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile

import isip_waf_classroom as classroom

LIVE = Path('/etc/isip-waf/nginx.conf')
STATE = Path('/var/lib/isip-waf/classroom-live')
LOCK = Path('/var/lib/isip-waf/live-cutover/.lock')
NGINX = '/usr/sbin/nginx'
UID = 0


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def secure(path):
    path = Path(path)
    if not path.is_absolute() or '..' in path.parts:
        raise ValueError('Absolute normalized path required')
    for part in reversed([path] + list(path.parents)):
        info = part.lstat()
        if stat.S_ISLNK(info.st_mode) or info.st_uid != UID:
            raise ValueError('Linked or non-root-owned path: ' + str(part))
        if info.st_mode & 0o022:
            raise ValueError('Group/world-writable path: ' + str(part))
    if not stat.S_ISREG(path.stat().st_mode):
        raise ValueError('Regular file required: ' + str(path))
    return path.read_bytes()


def run(arguments):
    result = subprocess.run(arguments, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            universal_newlines=True)
    if result.returncode:
        raise RuntimeError('Command failed: {}\n{}'.format(' '.join(arguments), result.stderr.strip()))
    return result.stdout


def replace_file(path, data):
    # Copy metadata/xattrs from the destination before an atomic replacement.
    info = path.stat()
    fd, name = tempfile.mkstemp(prefix='.classroom-', dir=str(path.parent))
    os.close(fd)
    try:
        shutil.copy2(str(path), name)
        with open(name, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.chown(name, info.st_uid, info.st_gid)
        os.chmod(name, stat.S_IMODE(info.st_mode))
        os.replace(name, str(path))
        directory = os.open(str(path.parent), os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def write_record(record):
    record['updated_utc'] = now()
    fd, name = tempfile.mkstemp(prefix='.record-', dir=str(STATE))
    try:
        with os.fdopen(fd, 'w') as stream:
            json.dump(record, stream, sort_keys=True, indent=2)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, str(STATE / 'current.json'))
        directory = os.open(str(STATE), os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def read_record():
    path = STATE / 'current.json'
    return json.loads(secure(path).decode()) if path.exists() else None


def services():
    for service in ('httpd', 'isip-waf-anubis', 'isip-waf-nginx'):
        run(['systemctl', 'is-active', '--quiet', service])


def syntax(path):
    run([NGINX, '-t', '-c', str(path)])


def reload_frontend():
    run(['systemctl', 'reload', 'isip-waf-nginx.service'])
    services()


def probes(ip):
    # These are existing contracts, not a load test. Bound requests and bodies.
    tests = [
        ('research.example.test', '/', 429, False),
        ('www.research.example.test', '/', 429, False),
        ('research.example.test', '/publications/_index.shtml', 200, True),
        ('research.example.test', '/projects/_index.shtml', 200, True),
        ('research.example.test', '/courses/_index.shtml', 200, True),
        ('research.example.test', '/patents/_index.shtml', 200, True),
        ('research.example.test', '/projects/datasets/data/tuh_eeg/', 401, True),
        ('research.example.test', '/projects/datasets/data/tuh_eeg/TEST', 401, True),
        ('research.example.test', '/images/general/logos/ieee/ieee_logo.jpg', 200, True),
        ('www.research.example.test', '/courses/_index.shtml', 301, True),
    ]
    for host, path, expected, head in tests:
        command = ['curl', '-q', '--compressed', '--noproxy', '*', '--silent',
                   '--show-error', '--connect-timeout', '5', '--max-time', '15',
                   '--max-filesize', '262144', '--resolve', '{}:443:{}'.format(host, ip),
                   '--output', '/dev/null', '--write-out', '%{http_code}']
        if head:
            command.append('--head')
        result = run(command + ['https://' + host + path]).strip()
        if result != str(expected):
            raise RuntimeError('Health probe {}{} expected {}, got {}'.format(host, path, expected, result))
    print('[PASS] Ten public routing, image, challenge and authentication probes')


def validated(candidate):
    data = secure(candidate)
    plan = json.loads(secure(candidate.parent / 'plan.json').decode())
    before = secure(candidate.parent / 'nginx.before.conf')
    if plan.get('source') != str(LIVE) or tuple(plan.get('hosts', [])) != classroom.HOSTS:
        raise ValueError('Unexpected candidate source or hostname scope')
    if plan.get('policy') != classroom.POLICY:
        raise ValueError('Candidate policy differs from installed project code')
    if sha(before) != plan.get('source_sha256') or sha(data) != plan.get('candidate_sha256'):
        raise ValueError('Candidate or source snapshot changed')
    if classroom.render(before.decode()).encode() != data:
        raise ValueError('Candidate is not the exact scoped transformation')
    if secure(LIVE) != before:
        raise ValueError('Live configuration changed since candidate preparation')
    addresses = set(re.findall(r'(?m)^\s*listen\s+(\d+\.\d+\.\d+\.\d+):443\s+ssl', before.decode()))
    if len(addresses) != 1:
        raise ValueError('Expected one public IPv4 listener address')
    return before, data, plan, addresses.pop()


def restore(record):
    backup = secure(Path(record['backup']))
    if sha(backup) != record['before_sha256']:
        raise ValueError('Rollback backup hash mismatch')
    current = sha(secure(LIVE))
    if current not in (record['before_sha256'], record['applied_sha256']):
        raise ValueError('Unrelated configuration drift; refusing rollback overwrite')
    record['phase'] = 'restoring'
    write_record(record)
    replace_file(LIVE, backup)
    syntax(LIVE)
    reload_frontend()
    probes(record['public_ip'])
    record['phase'] = 'rolled_back'
    write_record(record)
    print('[PASS] Exact previous Nginx configuration restored and verified')


def apply(candidate):
    old = read_record()
    if old and old.get('phase') != 'rolled_back':
        raise ValueError('Existing classroom transaction; inspect status or rollback first')
    before, data, plan, ip = validated(candidate)
    services()
    syntax(candidate)
    probes(ip)
    # Durable snapshot before any live mutation.
    folder = Path(tempfile.mkdtemp(prefix='change-', dir=str(STATE)))
    backup = folder / 'nginx.before.conf'
    with backup.open('xb') as stream:
        stream.write(before)
        stream.flush()
        os.fsync(stream.fileno())
    directory = os.open(str(folder), os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    shutil.copyfile(str(candidate.parent / 'plan.json'), str(folder / 'plan.json'))
    record = {
        'schema': 'isip-waf-classroom-live-v1', 'phase': 'prepared',
        'created_utc': now(), 'candidate': str(candidate), 'backup': str(backup),
        'before_sha256': sha(before), 'applied_sha256': sha(data),
        'public_ip': ip, 'hosts': classroom.HOSTS, 'policy': classroom.POLICY,
        'cutover_approvals_modified': False,
    }
    write_record(record)
    try:
        # Record intent so an interrupted write/reload can be recovered.
        if sha(secure(LIVE)) != record['before_sha256']:
            raise ValueError('Live file changed after preflight')
        record['phase'] = 'install_started'
        write_record(record)
        replace_file(LIVE, data)
        syntax(LIVE)
        record['phase'] = 'reload_started'
        write_record(record)
        reload_frontend()
        probes(ip)
        if sha(secure(LIVE)) != record['applied_sha256']:
            raise ValueError('Live configuration hash changed after reload')
        record['phase'] = 'committed'
        write_record(record)
        print('[PASS] Classroom configuration activated with dedicated Nginx reload')
        print('[RECEIPT] ' + str(STATE / 'current.json'))
        print('[BACKUP] ' + str(backup))
    except BaseException:
        try:
            restore(record)
        except BaseException as error:
            record['phase'] = 'recovery_required'
            record['recovery_error'] = str(error)
            write_record(record)
            print('[FAIL] RECOVERY REQUIRED: ' + str(error))
        raise


def status():
    record = read_record()
    if not record:
        print('[INFO] No classroom deployment receipt')
        return
    print('Phase: ' + str(record.get('phase')))
    current = sha(secure(LIVE))
    print('Matches classroom config: ' + str(current == record.get('applied_sha256')))
    print('Matches previous config: ' + str(current == record.get('before_sha256')))
    print('Receipt: ' + str(STATE / 'current.json'))


def main():
    parser = argparse.ArgumentParser(description='Guarded classroom Nginx overlay')
    parser.add_argument('operation', choices=('apply', 'status', 'rollback'))
    parser.add_argument('candidate', nargs='?')
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise ValueError('Requires sudo for protected receipts and live operations')
    if (args.operation == 'apply') != bool(args.candidate):
        raise ValueError('Only apply takes a candidate file argument')
    os.umask(0o077)
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    # Validate protected state and share the existing cutover lock.
    if STATE.is_symlink() or STATE.stat().st_uid != 0 or STATE.stat().st_mode & 0o077:
        raise ValueError('Classroom state must be root-owned mode 0700')
    secure(LIVE)
    fd = os.open(str(LOCK), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if info.st_uid != 0 or info.st_mode & 0o077:
            raise ValueError('Insecure cutover lock')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args.operation == 'apply':
            apply(Path(args.candidate))
        elif args.operation == 'rollback':
            record = read_record()
            if not record:
                raise ValueError('No classroom rollback record')
            restore(record)
        else:
            status()
    finally:
        os.close(fd)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, RuntimeError) as error:
        raise SystemExit('[FAIL] ' + str(error))
    except KeyboardInterrupt:
        raise SystemExit('[STOP] Interrupted; inspect classroom status before retrying')
# end of file
