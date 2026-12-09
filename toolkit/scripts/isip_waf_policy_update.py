#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: scripts/isip_waf_policy_update.py
#
# revision history:
# 20261119 (NE): Add transactional Anubis policy updates and recovery.
#
# Validate with the installed Anubis parser, save recovery material before
# replacing files, and retain the existing signing key and service state.
#

# Import standard libraries and the existing installation verifier.
#
import argparse
import base64
import fcntl
import http.client
import json
import os
from pathlib import Path
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time

import isip_waf_prepare_active_anubis as runtime

# Keep all mutable update metadata within the existing protected directory.
#
PENDING = runtime.CONFIG_ROOT / 'policy-update-pending.json'
HISTORY = runtime.CONFIG_ROOT / 'policy-history'
LOCK = runtime.CONFIG_ROOT / 'policy-update.lock'
SERVICE = 'isip-waf-anubis.service'
ANUBIS = '/usr/bin/anubis'
UNSHARE = '/usr/bin/unshare'


# Require private root-owned update directories and regular metadata files.
#
def protected(path, directory=False):
    for parent in path.parents:
        if parent.is_symlink():
            raise ValueError('Linked parent directory: ' + str(parent))
    info = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if not kind(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise ValueError('Unsafe update path: ' + str(path))
    if not directory and info.st_nlink != 1:
        raise ValueError('Hard-linked update file: ' + str(path))


# Flush directory entries after a durable replacement or archive rename.
#
def sync_directory(path):
    descriptor = os.open(str(path), os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


# Write private data before atomically replacing the intended destination.
#
def replace(path, content, mode):
    descriptor, name = tempfile.mkstemp(prefix='.' + path.name + '.', dir=str(path.parent))
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, str(path))
        sync_directory(path.parent)
    finally:
        if os.path.exists(name):
            os.unlink(name)


# Run a bounded systemd operation and retain concise failure diagnostics.
#
# Inspect the dependent frontend without accepting transitional states.
#
def frontend_active():
    result = subprocess.run(
        ['systemctl', 'show', '--property=ActiveState', '--value',
         'isip-waf-nginx.service'],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        universal_newlines=True, timeout=10)
    state = result.stdout.strip()
    if result.returncode or state not in ('active', 'inactive'):
        raise ValueError('Expected active or inactive Nginx; observed ' + state)
    return state == 'active'


# Restore the recorded frontend state after Anubis has passed readiness.
# Starting an already active service does not restart its workers.
#
def frontend_restore(was_active):
    if type(was_active) is not bool:
        raise ValueError('Invalid recorded Nginx state')
    operation = 'start' if was_active else (
        'stop' if frontend_active() else None)
    if operation:
        result = subprocess.run(
            ['systemctl', operation, 'isip-waf-nginx.service'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            universal_newlines=True, timeout=60)
        if result.returncode:
            raise ValueError('Nginx {} failed: {}'.format(
                operation, result.stderr[-1200:]))
    if frontend_active() != was_active:
        raise ValueError('Nginx did not return to its recorded state')


def service_command(operation):
    result = subprocess.run(['systemctl', operation, SERVICE], stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, universal_newlines=True, timeout=60)
    if result.returncode:
        raise ValueError('Anubis {} failed: {}'.format(operation, result.stderr[-1200:]))


# Distinguish cleanly stopped services from active or transitional units.
#
def active():
    result = subprocess.run(['systemctl', 'show', '--property=ActiveState', '--value', SERVICE],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            universal_newlines=True, timeout=10)
    state = result.stdout.strip()
    if result.returncode or state not in ('active', 'inactive'):
        raise ValueError('Expected active or inactive Anubis; observed ' + state)
    return state == 'active'


# Ask the Unix listener for a response without following redirects or solving PoW.
#
def request_status(path):
    connection = http.client.HTTPConnection('localhost', timeout=3)
    transport = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        transport.settimeout(3)
        transport.connect(str(path))
        connection.sock = transport
        connection.request('GET', '/', headers={
            'Host': runtime.HOSTS[0], 'X-Forwarded-Proto': 'https',
            'X-Real-IP': '127.0.0.1', 'X-Forwarded-For': '127.0.0.1',
        })
        return connection.getresponse().status
    finally:
        connection.close()
        transport.close()


# Parse and initialize the replacement using temporary sockets and a random key.
# Network isolation prevents policy initialization from reaching the public network.
#
def validate(content):
    with tempfile.TemporaryDirectory(prefix='isip-waf-policy.') as directory:
        work = Path(directory)
        candidate = work / 'policy.yaml'
        candidate.write_bytes(content)
        listener = work / 'anubis.sock'
        command = [UNSHARE, '--net', '--', ANUBIS,
                   '-policy-fname', str(candidate), '-bind-network', 'unix',
                   '-bind', str(listener), '-metrics-bind-network', 'unix',
                   '-metrics-bind', str(work / 'metrics.sock'), '-target', '']
        # Supply a clean environment so production environment overrides cannot leak.
        #
        with (work / 'validation.log').open('w+b') as log:
            process = subprocess.Popen(command, stdout=log, stderr=log,
                                       env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C'},
                                       start_new_session=True)
            try:
                deadline = time.monotonic() + 15
                ready_since = None
                while time.monotonic() < deadline:
                    if process.poll() is not None:
                        break
                    try:
                        status = request_status(listener)
                        if 200 <= status < 500:
                            ready_since = ready_since or time.monotonic()
                            if time.monotonic() - ready_since >= 1:
                                print('[PASS] Replacement initialized in isolated Anubis')
                                return
                    except (OSError, http.client.HTTPException):
                        pass
                    time.sleep(0.1)
                log.seek(0)
                raise ValueError('Isolated policy validation failed: ' +
                                 log.read()[-3000:].decode('utf-8', errors='replace'))
            finally:
                # Stop the whole temporary process group even after a timeout.
                #
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGTERM)
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        os.killpg(process.pid, signal.SIGKILL)
                        process.wait()


# Require the runtime policy bytes and an HTTP response from the active service.
# Application acceptance remains the operator's separate browser/path check.
#
def health(content):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        try:
            if (active() and Path('/run/isip-waf-anubis/policy.yaml').read_bytes() == content
                    and 200 <= request_status(runtime.SOCKET) < 500):
                return
        except (OSError, ValueError, http.client.HTTPException):
            pass
        time.sleep(0.2)
    raise ValueError('Anubis runtime policy or HTTP service check failed')


# Read and validate a self-contained recovery record before modifying either file.
#
def recovery_record():
    protected(PENDING)
    record = json.loads(PENDING.read_text())
    if record.get('schema') != 'isip-waf-policy-update-v1' or type(record.get('active')) is not bool:
        raise ValueError('Invalid policy recovery record')
    if 'frontend_active' in record:
        if type(record['frontend_active']) is not bool:
            raise ValueError('Invalid Nginx state in recovery record')
        if record['frontend_active'] and not record['active']:
            raise ValueError('Recovery record has Nginx active without Anubis')
    for name in ('policy', 'receipt'):
        content = base64.b64decode(record[name], validate=True)
        if runtime.digest(content) != record[name + '_sha256']:
            raise ValueError('Policy recovery checksum mismatch: ' + name)
    policy = base64.b64decode(record['policy'])
    receipt = json.loads(base64.b64decode(record['receipt']).decode('utf-8'))
    if receipt.get('installed_sha256', {}).get(str(runtime.POLICY)) != runtime.digest(policy):
        raise ValueError('Recovery policy and receipt disagree')
    return record


# Archive a completed record while preserving the prior policy and receipt.
#
def finish(outcome):
    if not HISTORY.exists():
        HISTORY.mkdir(mode=0o700)
    protected(HISTORY, directory=True)
    destination = HISTORY / ('{}-{}-{}.json'.format(time.time_ns() if hasattr(time, 'time_ns')
                                                else int(time.time() * 1000000000),
                                                os.getpid(), outcome))
    os.replace(str(PENDING), str(destination))
    sync_directory(HISTORY)
    sync_directory(PENDING.parent)
    print('[PASS] Policy backup retained at ' + str(destination))


# Restore both files together logically, then restore the previous running state.
# Keep the pending record until file verification and service recovery succeed.
#
def recover():
    record = recovery_record()
    policy = base64.b64decode(record['policy'])
    replace(runtime.POLICY, policy, 0o644)
    replace(runtime.RECEIPT, base64.b64decode(record['receipt']), 0o600)
    runtime.verify()
    if record['active']:
        service_command('restart')
        health(policy)
    elif active():
        service_command('stop')
    if 'frontend_active' in record:
        frontend_restore(record['frontend_active'])
    else:
        print('[INFO] Legacy recovery record lacks Nginx state; verify Nginx manually',
              file=sys.stderr)
    finish('restored')
    print('[PASS] Previous policy, receipt and service state restored')


# Validate first and persist old bytes before either installed file is replaced.
#
def update(source, apply):
    runtime.verify()
    protected(runtime.POLICY)
    protected(runtime.RECEIPT)
    content = runtime.safe_source(source)
    validate(content)
    print('[PLAN] Installed policy SHA256 ' + runtime.digest(content))
    if not apply:
        print('[PASS] Preview complete')
        return
    # Recheck installed inputs after the disposable parser has completed.
    #
    runtime.verify()
    running = active()
    frontend_running = frontend_active()
    if frontend_running and not running:
        raise ValueError('Nginx is active without Anubis; resolve service state first')
    previous = runtime.POLICY.read_bytes()
    receipt = runtime.RECEIPT.read_bytes()
    if running:
        health(previous)
    record = {'schema': 'isip-waf-policy-update-v1', 'active': running,
              'policy': base64.b64encode(previous).decode('ascii'),
              'policy_sha256': runtime.digest(previous),
              'receipt': base64.b64encode(receipt).decode('ascii'),
              'receipt_sha256': runtime.digest(receipt),
              'frontend_active': frontend_running}
    replace(PENDING, (json.dumps(record, indent=2) + '\n').encode(), 0o600)
    try:
        replacement = json.loads(receipt.decode('utf-8'))
        replacement['installed_sha256'][str(runtime.POLICY)] = runtime.digest(content)
        replace(runtime.POLICY, content, 0o644)
        replace(runtime.RECEIPT, (json.dumps(replacement, indent=2, sort_keys=True) + '\n').encode(), 0o600)
        runtime.verify()
        if running:
            service_command('restart')
            health(content)
        frontend_restore(frontend_running)
    except BaseException:
        print('[INFO] Restoring the previous Anubis policy', file=sys.stderr)
        recover()
        raise
    finish('applied')
    print('[PASS] Policy update applied; Anubis ' + ('restarted' if running else 'remains inactive'))


# Serialize update/recovery operations and refuse a new update after interruption.
#
def main():
    parser = argparse.ArgumentParser(description='Update or recover the installed Anubis policy')
    commands = parser.add_subparsers(dest='command')
    prepare = commands.add_parser('update')
    prepare.add_argument('policy', type=Path)
    prepare.add_argument('--apply', action='store_true')
    commands.add_parser('recover')
    args = parser.parse_args()
    if args.command is None:
        parser.error('a subcommand is required')
    if os.geteuid() != 0:
        parser.error('policy validation and updates require sudo')
    protected(runtime.CONFIG_ROOT, directory=True)
    descriptor = os.open(str(LOCK), os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'wb') as lock:
        protected(LOCK)
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args.command == 'recover':
            recover()
        else:
            if PENDING.exists() or PENDING.is_symlink():
                raise ValueError('Interrupted update found; run policy-recover first')
            update(args.policy, args.apply)


# Report a failed update with its recovery instructions intact.
#
if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        sys.exit('[FAIL] ' + str(error))

# end of file
