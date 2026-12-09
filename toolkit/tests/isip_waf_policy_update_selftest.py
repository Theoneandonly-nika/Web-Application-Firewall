#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: tests/isip_waf_policy_update_selftest.py
#
# revision history:
# 20261119 (NE): Exercise policy update failure and interruption recovery.
#
# Use disposable files and substitute service operations. Run without sudo.
#

# Import the helper from the project scripts directory.
#
import base64
import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import isip_waf_policy_update as updater


# Assert that a tested failure is reported to the caller.
#
def fails(callback):
    try:
        callback()
    except (ValueError, OSError):
        return
    raise AssertionError('Expected operation to fail')


# Build a private fixture containing only policy, key fingerprint and receipt.
#
def fixture(directory, running=False):
    root = Path(directory)
    runtime = updater.runtime
    runtime.POLICY = root / 'policy.yaml'
    runtime.RECEIPT = root / 'receipt.json'
    updater.PENDING = root / 'pending.json'
    updater.HISTORY = root / 'history'
    updater.LOCK = root / 'lock'
    policy = b'bots: []\n'
    runtime.POLICY.write_bytes(policy)
    runtime.RECEIPT.write_text(json.dumps({
        'installed_sha256': {str(runtime.POLICY): runtime.digest(policy)},
        'key_sha256': 'persistent-key-fingerprint',
    }))
    runtime.POLICY.chmod(0o644)
    runtime.RECEIPT.chmod(0o600)
    state = {'running': running, 'operations': [], 'fail_health': False}

    # Preserve the verifier's essential policy/receipt relationship in this fixture.
    #
    def verify():
        receipt = json.loads(runtime.RECEIPT.read_text())
        assert receipt['key_sha256'] == 'persistent-key-fingerprint'
        if receipt['installed_sha256'][str(runtime.POLICY)] != runtime.digest(runtime.POLICY.read_bytes()):
            raise ValueError('Fixture policy/receipt mismatch')

    # Simulate an Anubis parser that rejects a malformed replacement.
    #
    def validate(content):
        if content == b'invalid':
            raise ValueError('Policy parse failure')

    # Check updates using private file ownership rather than requiring root.
    #
    def protected(path, directory=False):
        if path.is_symlink() or (not path.is_dir() if directory else not path.is_file()):
            raise ValueError('Unsafe fixture path')

    # Model a failed service check only for the replacement, allowing recovery.
    #
    def health(content):
        if state['fail_health'] and content != policy:
            raise ValueError('Replacement health failure')

    def service_command(operation):
        state['operations'].append(operation)
        state['running'] = operation != 'stop'

    runtime.verify = verify
    updater.validate = validate
    updater.protected = protected
    updater.active = lambda: state['running']
    updater.health = health
    updater.service_command = service_command
    updater.frontend_active = lambda: False
    updater.frontend_restore = lambda was_active: None
    source = root / 'new.yaml'
    source.write_bytes(b'bots: []\n# replacement\n')
    source.chmod(0o600)
    return source, state, policy


# Exercise process startup and cleanup with a substitute binary and HTTP check.
#
def validator_test():
    original = (updater.UNSHARE, updater.ANUBIS, updater.request_status)
    try:
        with tempfile.TemporaryDirectory(prefix='isip-waf-validator-test.') as directory:
            root = Path(directory)
            launcher = root / 'unshare'
            launcher.write_text('#!/bin/sh\nshift\nshift\nexec "$@"\n')
            launcher.chmod(0o755)
            binary = root / 'anubis'
            binary.write_text('#!' + sys.executable + '\n' +
                              'import sys,time\nfrom pathlib import Path\n' +
                              'args=sys.argv[1:]\n' +
                              "if Path(args[args.index('-policy-fname')+1]).read_bytes()==b'invalid':\n" +
                              " print('invalid fixture policy',flush=True);sys.exit(1)\n" +
                              'time.sleep(30)\n')
            binary.chmod(0o755)
            updater.UNSHARE = str(launcher)
            updater.ANUBIS = str(binary)
            updater.request_status = lambda path: 429
            updater.validate(b'bots: []')
            fails(lambda: updater.validate(b'invalid'))
    finally:
        updater.UNSHARE, updater.ANUBIS, updater.request_status = original
    print('[PASS] Validator subprocess startup, failure and cleanup with substitute HTTP')


# Cover preview, running and stopped updates, recovery, and tampered backups.
#
def main():
    validator_test()
    cases = ('preview', 'inactive', 'active', 'invalid', 'writable',
             'health-failure', 'interrupted', 'tampered-recovery', 'repeat')
    for case in cases:
        with tempfile.TemporaryDirectory(prefix='isip-waf-policy-test.') as directory:
            source, state, original = fixture(directory, case in ('active', 'health-failure'))
            policy = updater.runtime.POLICY
            receipt = updater.runtime.RECEIPT
            original_receipt = receipt.read_bytes()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                if case == 'preview':
                    updater.update(source, False)
                    assert policy.read_bytes() == original and receipt.read_bytes() == original_receipt
                    assert not updater.PENDING.exists() and not state['operations']
                elif case in ('invalid', 'writable'):
                    if case == 'invalid':
                        source.write_bytes(b'invalid')
                    else:
                        source.chmod(0o666)
                    fails(lambda: updater.update(source, True))
                    assert policy.read_bytes() == original and not updater.PENDING.exists()
                elif case == 'health-failure':
                    state['fail_health'] = True
                    fails(lambda: updater.update(source, True))
                    assert policy.read_bytes() == original and receipt.read_bytes() == original_receipt
                    assert state['operations'] == ['restart', 'restart']
                    assert not updater.PENDING.exists()
                elif case in ('interrupted', 'tampered-recovery'):
                    real_replace = updater.replace
                    def interrupted(path, content, mode):
                        real_replace(path, content, mode)
                        if path == updater.PENDING:
                            raise KeyboardInterrupt()
                    updater.replace = interrupted
                    try:
                        updater.update(source, True)
                    except KeyboardInterrupt:
                        pass
                    finally:
                        updater.replace = real_replace
                    assert updater.PENDING.exists()
                    if case == 'tampered-recovery':
                        record = json.loads(updater.PENDING.read_text())
                        record['policy'] = base64.b64encode(b'tampered').decode()
                        updater.PENDING.write_text(json.dumps(record))
                        fails(updater.recover)
                        assert updater.PENDING.exists() and policy.read_bytes() == original
                    else:
                        policy.write_bytes(source.read_bytes())
                        updater.recover()
                        assert policy.read_bytes() == original and receipt.read_bytes() == original_receipt
                else:
                    updater.update(source, True)
                    assert policy.read_bytes() == source.read_bytes()
                    assert not updater.PENDING.exists()
                    assert state['operations'] == (['restart'] if case == 'active' else [])
                    assert policy.stat().st_mode & 0o777 == 0o644
                    assert receipt.stat().st_mode & 0o777 == 0o600
                    if case == 'repeat':
                        updater.update(source, True)
                        assert len(list(updater.HISTORY.glob('*.json'))) == 2
            print('[PASS] ' + case)
    print('[PASS] Nine isolated policy transaction cases')


# Execute the disposable regression suite.
#
if __name__ == '__main__':
    main()

# end of file
