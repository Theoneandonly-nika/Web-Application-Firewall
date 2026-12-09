#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: isip_waf/scripts/isip_waf_recovery_targets.py
#
# revision history:
# 20261110 (NE): introduce protected dual-target rollback registry.
#
# purpose:
# Bind the verified Apache-only checkpoint and expose two fail-closed
# recovery targets. A previous WAF release becomes available only after
# a future authenticated deployment transaction records its success.
# This program NEVER changes services, listeners, firewall, or /etc/httpd.
#------------------------------------------------------------------------------

# Import standard libraries.
import argparse
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys

# Resolve trusted project paths.
SCRIPT_DIR = Path(__file__).resolve().parent
CHECKPOINT_SCRIPT = SCRIPT_DIR / 'isip_waf_checkpoint.py'
STATE_DIR = Path('/var/lib/isip-waf/deployments')
STATE_FILE = STATE_DIR / 'state.json'
LOCK_FILE = STATE_DIR / '.lock'
CHECKPOINT_PATTERN = re.compile(r'^checkpoint-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}$')
RELEASE_PATTERN = re.compile(r'^release-[A-Za-z0-9_-]+$')


# Print consistent operation results.
def report(kind, message):
    print('[{}] {}'.format(kind, message), flush=True)


# Refuse any unverified input or state.
def require(condition, message):
    if not condition:
        raise RuntimeError(message)


# Load the existing verified-checkpoint code; do not invent a verifier.
def checkpoint_module():
    require(CHECKPOINT_SCRIPT.is_file() and not CHECKPOINT_SCRIPT.is_symlink(),
            'Checkpoint verifier unavailable or linked')
    spec = importlib.util.spec_from_file_location('isip_checkpoint', str(CHECKPOINT_SCRIPT))
    require(spec is not None and spec.loader is not None, 'Cannot load checkpoint verifier')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# Reject symlinked privileged state paths.
def secure_directory():
    current = Path('/')
    for part in STATE_DIR.parts[1:]:
        current = current / part
        require(not current.is_symlink(), 'Symlinked state path: {}'.format(current))
    STATE_DIR.mkdir(parents=True, mode=0o700, exist_ok=True)
    info = STATE_DIR.stat()
    require(info.st_uid == 0 and stat.S_ISDIR(info.st_mode),
            'Deployment state directory is not root-owned')
    os.chmod(str(STATE_DIR), 0o700)


# Validate registry content before trusting any recovery pointer.
def validate_state(value):
    require(isinstance(value, dict), 'Invalid deployment registry')
    require(value.get('schema') == 'isip-waf-recovery-state-v1', 'Unexpected registry schema')
    require(value.get('generation') == 0, 'Registry generation unsupported without deployer')
    require(value.get('active_mode') == 'apache-only',
            'Unexpected active mode: deployment writer not yet implemented')
    require(value.get('active_release') is None and value.get('previous_good_release') is None,
            'WAF release pointers cannot be trusted without an authenticated deployer')
    checkpoint_id = value.get('apache_checkpoint')
    require(isinstance(checkpoint_id, str) and CHECKPOINT_PATTERN.fullmatch(checkpoint_id),
            'Invalid Apache checkpoint pointer')
    return value


# Read the state file without following links or accepting non-root ownership.
def read_state():
    try:
        descriptor = os.open(str(STATE_FILE), os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    with os.fdopen(descriptor, 'r') as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0,
                'Registry is not a root-owned regular file')
        require(stat.S_IMODE(info.st_mode) == 0o600, 'Unsafe registry permissions')
        require(info.st_size <= 65536, 'Registry exceeds size limit')
        value = json.load(stream)
    return validate_state(value)


# Validate the checkpoint through the original integrity-verification algorithm.
def verify_apache_checkpoint(checkpoint_id):
    require(CHECKPOINT_PATTERN.fullmatch(checkpoint_id) is not None,
            'Invalid checkpoint identifier')
    module = checkpoint_module()
    module.secure_checkpoint_directory(module.CHECKPOINT_ROOT)
    metadata = module.verify_checkpoint(module.CHECKPOINT_ROOT, checkpoint_id)
    require(metadata.get('source') == str(module.APACHE_ROOT),
            'Checkpoint belongs to a different source')
    return metadata


# Initialize a recovery registry without altering the running Apache service.
def bind_apache(checkpoint_id):
    require(CHECKPOINT_PATTERN.fullmatch(checkpoint_id) is not None,
            'Invalid checkpoint identifier')
    secure_directory()
    with LOCK_FILE.open('a+') as lock:
        os.chmod(str(LOCK_FILE), 0o600)
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        require(read_state() is None, 'Recovery registry already initialized; refusing overwrite')
        verify_apache_checkpoint(checkpoint_id)
        value = {
            'schema': 'isip-waf-recovery-state-v1',
            'generation': 0,
            'active_mode': 'apache-only',
            'active_release': None,
            'previous_good_release': None,
            'apache_checkpoint': checkpoint_id,
        }
        # Exclusive creation refuses concurrent replacement and symlinks.
        descriptor = os.open(str(STATE_FILE),
                             os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(descriptor, 'w') as stream:
                json.dump(value, stream, indent=2, sort_keys=True)
                stream.write('\n')
                stream.flush()
                os.fsync(stream.fileno())
        except BaseException:
            STATE_FILE.unlink()
            raise
        # Persist the directory entry as well as the file contents.
        dirfd = os.open(str(STATE_DIR), os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
    report('PASS', 'Apache-only checkpoint bound to protected recovery registry')
    report('INFO', 'Checkpoint: {}'.format(checkpoint_id))
    report('INFO', 'Registry: {}'.format(STATE_FILE))
    report('BLOCKED', 'No executable production rollback is implemented')
    report('PASS', 'No production services, configuration, or listeners modified')


# Display the two recovery targets, distinguishing verification from execution.
def targets(choice=None):
    secure_directory()
    value = read_state()
    require(value is not None, 'Recovery registry not initialized')
    if choice is None or choice == 'apache-only':
        checkpoint_id = value['apache_checkpoint']
        verify_apache_checkpoint(checkpoint_id)
        report('PASS', 'Apache-only checkpoint integrity verified: {}'.format(checkpoint_id))
        report('BLOCKED', 'Apache-only restoration execution and health checks not implemented')
    if choice is None or choice == 'previous':
        previous = value['previous_good_release']
        if previous is None:
            report('BLOCKED', 'Previous WAF release unavailable: no prior healthy activation recorded')
        else:
            require(RELEASE_PATTERN.fullmatch(previous) is not None,
                    'Invalid previous release pointer')
            report('BLOCKED', 'WAF release rollback verifier and execution not implemented')
    report('INFO', 'Current registered mode: {}'.format(value['active_mode']))
    report('INFO', 'No production services, configuration, or listeners changed')


# Exercise the registry's target-selection constraints without privileged writes.
def selftest():
    value = {
        'schema': 'isip-waf-recovery-state-v1',
        'generation': 0,
        'active_mode': 'apache-only',
        'active_release': None,
        'previous_good_release': None,
        'apache_checkpoint': 'checkpoint-20261110T043940Z-16515954b147',
    }
    require(validate_state(value) == value, 'Valid initial registry rejected')
    poisoned = dict(value)
    poisoned['previous_good_release'] = 'release-0002'
    try:
        validate_state(poisoned)
    except RuntimeError:
        pass
    else:
        raise RuntimeError('Unverified previous WAF release was accepted')
    poisoned = dict(value)
    poisoned['apache_checkpoint'] = '../../etc/httpd'
    try:
        validate_state(poisoned)
    except RuntimeError:
        pass
    else:
        raise RuntimeError('Unsafe Apache checkpoint name was accepted')
    report('PASS', 'Initial Apache-only state accepted')
    report('PASS', 'Unverified previous WAF release and unsafe checkpoint rejected')
    report('INFO', 'Self-test made no privileged filesystem changes')


# Route exactly the supported recovery commands.
def main():
    parser = argparse.ArgumentParser(description='ISIP protected dual-target recovery registry')
    sub = parser.add_subparsers(dest='command')
    sub.required = True
    sub.add_parser('selftest')
    binding = sub.add_parser('bind-apache')
    binding.add_argument('checkpoint_id')
    sub.add_parser('targets')
    planning = sub.add_parser('plan')
    planning.add_argument('target', choices=('previous', 'apache-only'))
    args = parser.parse_args()
    if args.command == 'selftest':
        selftest()
        return
    require(os.geteuid() == 0, 'Protected recovery operations require sudo')
    if args.command == 'bind-apache':
        bind_apache(args.checkpoint_id)
    elif args.command == 'targets':
        targets()
    elif args.command == 'plan':
        targets(args.target)


# Return failure without claiming that a rollback took place.
if __name__ == '__main__':
    try:
        main()
    except (OSError, RuntimeError, ValueError, TypeError, json.JSONDecodeError) as exc:
        report('FAIL', str(exc))
        sys.exit(1)

# end of file
