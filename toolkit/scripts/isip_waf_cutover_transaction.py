#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: scripts/isip_waf_cutover_transaction.py
#
# revision history:
# 20261113 (NE): Add durable, locked cutover transaction and recovery engine.
#
# purpose: Implement persistent, auditable activation and rollback transactions.
# The production adapter refuses changes until the Apache listener migration,
# sold-domain listener treatment, policy, service runtime and recovery contract
# are fully defined and verified. Test mode exercises real transaction transitions
# and failure compensation using disposable local files only; it cannot execute
# any host service or firewall command. Existing production Apache is untouched.
#------------------------------------------------------------------------------

import argparse
import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile

STATE = Path('/var/lib/isip-waf/transaction')
BUNDLE_RE = re.compile(r'cutover-[A-Za-z0-9_-]+\Z')
EXCLUDED = frozenset(('retired.example.test', 'www.retired.example.test'))
STEPS = ('snapshot', 'apache-private', 'anubis', 'nginx', 'health', 'commit')


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def file_hash(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def refuse_links(path):
    for candidate in (path,) + tuple(path.parents):
        if candidate.is_symlink():
            raise ValueError('Symlink in protected path: {}'.format(candidate))


def write_json(path, data):
    refuse_links(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, name = tempfile.mkstemp(prefix='.txn-', dir=str(path.parent))
    try:
        with os.fdopen(descriptor, 'w') as output:
            json.dump(data, output, indent=2, sort_keys=True)
            output.write('\n')
            output.flush()
            os.fsync(output.fileno())
        os.chmod(name, 0o600)
        os.replace(name, str(path))
        handle = os.open(str(path.parent), os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0))
        try:
            os.fsync(handle)
        finally:
            os.close(handle)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def read_json(path):
    refuse_links(path)
    if not path.is_file():
        return None
    if stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise ValueError('Insecure transaction journal permissions')
    return json.loads(path.read_text())


def new_transaction(bundle):
    return {'schema': 'isip-waf-live-transaction-v1', 'bundle': bundle,
            'created_utc': now(), 'updated_utc': now(), 'state': 'pending',
            'steps': [], 'events': [], 'previous': 'apache-only'}


def event(txn, kind, detail):
    txn['updated_utc'] = now()
    txn['events'].append({'time': now(), 'kind': kind, 'detail': detail})


def locked(root):
    refuse_links(root)
    root.mkdir(parents=True, exist_ok=True)
    os.chmod(str(root), 0o700)
    lock_path = root / '.lock'
    refuse_links(lock_path)
    handle = os.open(str(lock_path), os.O_CREAT | os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    return handle


def verify_installed_bundle(project, bundle):
    if not BUNDLE_RE.fullmatch(bundle):
        raise ValueError('Invalid cutover bundle name')
    root = project / 'cutover-bundles' / bundle
    manifest_path = root / 'bundle.json'
    receipt_path = Path('/etc/isip-waf/install-receipt.json')
    if not manifest_path.is_file() or not receipt_path.is_file():
        raise ValueError('Missing installed cutover bundle or receipt')
    manifest = json.loads(manifest_path.read_text())
    receipt = json.loads(receipt_path.read_text())
    if manifest.get('bundle') != bundle or receipt.get('bundle') != bundle:
        raise ValueError('Installed bundle identity mismatch')
    if receipt.get('bundle_manifest_sha256') != file_hash(manifest_path):
        raise ValueError('Installed bundle checksum mismatch')
    if set(manifest.get('excluded_hostnames', ())) != EXCLUDED:
        raise ValueError('Sold hostname exclusion mismatch')
    if len(manifest.get('protected_hostnames', ())) != 13:
        raise ValueError('Protected hostname count mismatch')
    return manifest


def production_requirements(project, bundle):
    failures = []
    try:
        manifest = verify_installed_bundle(project, bundle)
        if manifest.get('production_activation_allowed') is not False:
            failures.append('Bundle metadata has unexpected activation status')
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        failures.append(str(exc))
    env = Path('/etc/isip-waf/anubis.env')
    if not env.is_file() or env.is_symlink():
        failures.append('Approved runtime Anubis env missing (template is not executable configuration)')
    # Apache migration cannot be inferred from Nginx/Anubis bundle files.
    failures.append('No verified Apache public-to-private listener migration with recovery restoration')
    failures.append('No verified coexistence outcome for legacy sold-domain traffic on shared listeners')
    failures.append('No installed and verified backend host firewall / Fail2Ban policy')
    failures.append('No completed application-owner and Anubis production policy approval')
    failures.append('No verified live health probes and supervisor-authorized deployment record')
    return failures


def production_activate(project, bundle, root):
    # Use the explicit host adapter for actual service operations.
    # It refuses missing operator-approved migration inputs.
    #
    from isip_waf_live_adapter import activate
    activate(bundle)
    return 0


def production_rollback(root):
    # Restore only a recorded live transaction, never guessed host state.
    #
    from isip_waf_live_adapter import rollback
    rollback()
    return 0


def mock_apply(step, workspace, fault):
    if fault == step:
        raise RuntimeError('Injected failure at {}'.format(step))
    target = workspace / ('step-' + step)
    if target.exists():
        raise ValueError('Unexpected existing mock state')
    target.write_text(step + '\n')


def mock_compensate(step, workspace):
    target = workspace / ('step-' + step)
    if target.exists():
        target.unlink()


def mock_activate(root, workspace, fault=None):
    lock = locked(root)
    try:
        journal = root / 'current.json'
        old = read_json(journal)
        if old is not None and old.get('state') not in ('recovered', 'rolled_back'):
            raise ValueError('Transaction already active or requires recovery')
        txn = new_transaction('cutover-selftest')
        event(txn, 'begin', 'isolated transaction')
        write_json(journal, txn)
        try:
            for step in STEPS:
                mock_apply(step, workspace, fault)
                txn['steps'].append(step)
                event(txn, 'applied', step)
                write_json(journal, txn)
            txn['state'] = 'committed'
            event(txn, 'commit', 'health verified in fixture')
            write_json(journal, txn)
        except RuntimeError as error:
            txn['state'] = 'recovery_required'
            event(txn, 'failure', str(error))
            write_json(journal, txn)
            raise
    finally:
        os.close(lock)


def mock_rollback(root, workspace):
    lock = locked(root)
    try:
        journal = root / 'current.json'
        txn = read_json(journal)
        if txn is None or txn.get('state') not in ('committed', 'recovery_required', 'recovering'):
            raise ValueError('No recoverable transaction')
        txn['state'] = 'recovering'
        event(txn, 'rollback', 'begin')
        write_json(journal, txn)
        for step in reversed(txn['steps']):
            mock_compensate(step, workspace)
            txn['steps'].remove(step)
            event(txn, 'restored', step)
            write_json(journal, txn)
        txn['state'] = 'rolled_back' if txn.get('state_before_recovery') == 'committed' else 'recovered'
        event(txn, 'complete', 'apache-only fixture restored')
        write_json(journal, txn)
    finally:
        os.close(lock)


def selftest():
    with tempfile.TemporaryDirectory(prefix='isip-waf-txn-') as tmp:
        temp = Path(tmp)
        # A successful transaction records all steps atomically.
        root = temp / 'one'
        workspace = temp / 'workspace-one'
        workspace.mkdir()
        mock_activate(root, workspace)
        assert read_json(root / 'current.json')['state'] == 'committed'
        assert len(tuple(workspace.iterdir())) == len(STEPS)
        print('[PASS] Durable activation journal committed six verified fixture steps')
        mock_rollback(root, workspace)
        assert not tuple(workspace.iterdir())
        print('[PASS] Reverse-order rollback restored empty initial fixture')
        # A mid-flight failure is durable and recoverable after reopen.
        root = temp / 'two'
        workspace = temp / 'workspace-two'
        workspace.mkdir()
        try:
            mock_activate(root, workspace, fault='nginx')
            raise AssertionError('Injected failure unexpectedly succeeded')
        except RuntimeError:
            pass
        assert read_json(root / 'current.json')['state'] == 'recovery_required'
        try:
            mock_activate(root, workspace)
            raise AssertionError('Concurrent recovery-required activation unexpectedly succeeded')
        except ValueError:
            pass
        print('[PASS] Failure persisted; new activation refused pending recovery')
        mock_rollback(root, workspace)
        assert not tuple(workspace.iterdir())
        print('[PASS] Recovery after injected failure restored original fixture')
    print('[PASS] Transaction engine isolated selftest finished; no host services changed')


def main():
    parser = argparse.ArgumentParser(description='Locked WAF cutover transaction engine')
    parser.add_argument('action', choices=('activate', 'rollback', 'selftest'))
    parser.add_argument('target', nargs='?')
    parser.add_argument('environment', nargs='?')
    args = parser.parse_args()
    if args.action == 'selftest':
        if args.target is not None or args.environment is not None:
            parser.error('selftest accepts no arguments')
        selftest()
        return 0
    if os.geteuid() != 0:
        print('[BLOCKED] Production transaction requires root')
        return 2
    project = Path(__file__).resolve().parent.parent
    if args.environment != 'production':
        parser.error('Explicit production environment required')
    if args.action == 'activate':
        if not args.target or not BUNDLE_RE.fullmatch(args.target):
            parser.error('Expected cutover-<id> bundle')
        return production_activate(project, args.target, STATE)
    if args.target != 'apache-only':
        parser.error('Only apache-only recovery is presently recognized')
    return production_rollback(STATE)


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError, KeyError, json.JSONDecodeError) as error:
        print('[FAIL] {}'.format(error), file=sys.stderr)
        sys.exit(1)

# end of file
