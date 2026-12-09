#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: scripts/isip_waf_transaction_journal.py
#
# revision history:
# 20261111 (NE): introduce persistent deployment transaction journal.
#
# purpose:
# Record and validate deployment state transitions.
# Detect interrupted transactions and require explicit recovery.
# Self-tests use disposable storage only.
# No production deployment or restoration operations are implemented.
#
#------------------------------------------------------------------------------

# Import standard libraries.
import argparse
import fcntl
import json
import os
import stat
import sys
import tempfile
from pathlib import Path

# Define supported deployment modes and transaction phases.
MODES = ('apache-only', 'waf')
PHASES = ('healthy', 'pending', 'recovery-required')


# Print consistent diagnostic messages.
def report(kind, message):
    print('[{}] {}'.format(kind, message), flush=True)


# Reject an invalid state or operation.
def require(condition, message):
    if not condition:
        raise RuntimeError(message)


# Validate a journal before accepting its contents.
def validate(value):
    require(isinstance(value, dict), 'Invalid journal object')
    require(value.get('schema') == 'isip-waf-transaction-v1',
            'Unexpected journal schema')

    require(value.get('phase') in PHASES, 'Invalid phase')
    require(value.get('active_mode') in MODES, 'Invalid active mode')
    require(value.get('generation', -1) >= 0, 'Invalid generation')
    require(isinstance(value.get('generation'), int),
            'Invalid generation type')

    phase = value['phase']
    pending = value.get('pending')

    if phase == 'healthy':
        require(pending is None,
                'Healthy state cannot have a pending transaction')
    else:
        require(isinstance(pending, dict),
                'Unfinished transaction has no recovery information')
        require(pending.get('original_mode') in MODES,
                'Original deployment mode missing')
        require(pending.get('target_mode') in MODES,
                'Target deployment mode missing')
        require(pending.get('checkpoint_id'),
                'Recovery checkpoint missing')

    return value


# Store a journal using atomic replacement and filesystem sync.
class Journal:

    # Select an explicitly supplied storage directory.
    def __init__(self, directory):
        self.directory = Path(directory)
        self.state_file = self.directory / 'transaction.json'
        self.lock_file = self.directory / '.lock'

    # Require a local private journal directory.
    def check_directory(self):
        require(self.directory.is_dir(), 'Journal directory missing')
        require(not self.directory.is_symlink(),
                'Journal directory is a symlink')

        info = self.directory.stat()

        require(stat.S_IMODE(info.st_mode) == 0o700,
                'Journal directory must have mode 0700')

    # Serialize all operations with a filesystem lock.
    def locked(self, operation):
        self.check_directory()

        require(not self.lock_file.is_symlink(),
                'Journal lock is a symlink')

        with self.lock_file.open('a+') as stream:
            os.chmod(str(self.lock_file), 0o600)
            fcntl.flock(stream.fileno(), fcntl.LOCK_EX)

            return operation()

    # Read the last durable state.
    def read(self):
        if not self.state_file.exists():
            return None

        require(not self.state_file.is_symlink(),
                'Journal state is a symlink')

        info = self.state_file.stat()

        require(info.st_size <= 65536,
                'Journal exceeds maximum size')

        require(stat.S_IMODE(info.st_mode) == 0o600,
                'Journal state must have mode 0600')

        with self.state_file.open() as stream:
            return validate(json.load(stream))

    # Persist an entire validated state atomically.
    def write(self, value):
        validate(value)

        descriptor, temporary = tempfile.mkstemp(
            prefix='.transaction-',
            dir=str(self.directory)
        )

        try:
            os.fchmod(descriptor, 0o600)

            with os.fdopen(descriptor, 'w') as stream:
                json.dump(value, stream, indent=2, sort_keys=True)
                stream.write('\n')
                stream.flush()
                os.fsync(stream.fileno())

            os.replace(temporary, str(self.state_file))
            temporary = None

            directory_fd = os.open(
                str(self.directory),
                os.O_RDONLY | os.O_DIRECTORY
            )

            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)

        finally:
            if temporary is not None and os.path.exists(temporary):
                os.unlink(temporary)

    # Initialize a fresh simulated Apache-only state.
    def initialize(self):
        require(self.read() is None, 'Journal already initialized')

        self.write({
            'schema': 'isip-waf-transaction-v1',
            'generation': 0,
            'phase': 'healthy',
            'active_mode': 'apache-only',
            'active_release': None,
            'previous_good_release': None,
            'pending': None,
        })

    # Record recovery information before any hypothetical handoff.
    def begin(self, target_mode, release, checkpoint_id):
        value = self.read()

        require(value is not None, 'Journal not initialized')
        require(value['phase'] == 'healthy',
                'Unfinished transaction blocks activation')
        require(target_mode in MODES, 'Invalid target mode')
        require(checkpoint_id, 'Recovery checkpoint required')

        value['pending'] = {
            'original_mode': value['active_mode'],
            'original_release': value['active_release'],
            'target_mode': target_mode,
            'target_release': release,
            'checkpoint_id': checkpoint_id,
        }

        value['phase'] = 'pending'
        value['generation'] += 1

        self.write(value)

    # Explicitly record that rollback remains necessary.
    def require_recovery(self):
        value = self.read()

        require(value['phase'] == 'pending',
                'Expected a pending transaction')

        value['phase'] = 'recovery-required'
        value['generation'] += 1

        self.write(value)

    # Commit only when an external controller supplies verified health.
    def commit(self, health_verified):
        require(health_verified is True,
                'Healthy release evidence is required')

        value = self.read()

        require(value['phase'] == 'pending',
                'Cannot commit an unfinished recovery')

        pending = value['pending']

        value['previous_good_release'] = pending['original_release']
        value['active_mode'] = pending['target_mode']
        value['active_release'] = pending['target_release']
        value['pending'] = None
        value['phase'] = 'healthy'
        value['generation'] += 1

        self.write(value)

    # Finalize a simulated rollback after external recovery verification.
    def complete_recovery(self, recovery_verified):
        require(recovery_verified is True,
                'Verified recovery evidence is required')

        value = self.read()

        require(value['phase'] == 'recovery-required',
                'Recovery has not been requested')

        pending = value['pending']

        value['active_mode'] = pending['original_mode']
        value['active_release'] = pending['original_release']
        value['pending'] = None
        value['phase'] = 'healthy'
        value['generation'] += 1

        self.write(value)


# Exercise interruptions, invalid commits and recovery.
def selftest():
    with tempfile.TemporaryDirectory(
        prefix='isip-waf-journal-test-'
    ) as directory:

        os.chmod(directory, 0o700)

        journal = Journal(directory)

        # Initialize an Apache-only baseline.
        journal.locked(journal.initialize)

        report('PASS', 'Initial Apache-only journal created')

        # Begin a simulated WAF activation.
        journal.locked(lambda: journal.begin(
            'waf',
            'release-test-A',
            'checkpoint-test'
        ))

        # Simulate a controller restart by reopening its durable journal.
        restarted = Journal(directory)
        pending = restarted.locked(restarted.read)

        require(pending['phase'] == 'pending',
                'Interrupted transaction was lost')

        report('PASS', 'Pending activation survives controller restart')

        # Reject a second activation while the first remains incomplete.
        try:
            restarted.locked(lambda: restarted.begin(
                'waf',
                'release-test-B',
                'checkpoint-test'
            ))
        except RuntimeError:
            report('PASS', 'Concurrent activation rejected')
        else:
            raise RuntimeError('Unsafe overlapping activation accepted')

        # Refuse a release commit without verified health.
        try:
            restarted.locked(lambda: restarted.commit(False))
        except RuntimeError:
            report('PASS', 'Unverified activation commit rejected')
        else:
            raise RuntimeError('Unverified activation was committed')

        # Mark the interrupted operation as requiring recovery.
        restarted.locked(restarted.require_recovery)

        # Reject a recovery completion without verification.
        try:
            restarted.locked(
                lambda: restarted.complete_recovery(False)
            )
        except RuntimeError:
            report('PASS', 'Unverified recovery rejected')
        else:
            raise RuntimeError('Unverified recovery was committed')

        # Simulate an independently verified Apache-only restoration.
        restarted.locked(
            lambda: restarted.complete_recovery(True)
        )

        state = restarted.locked(restarted.read)

        require(state['phase'] == 'healthy',
                'Recovery did not restore healthy journal phase')
        require(state['active_mode'] == 'apache-only',
                'Recovery did not restore Apache-only mode')

        report('PASS', 'Simulated Apache-only recovery committed')

        # Rehearse a successful activation transaction.
        restarted.locked(lambda: restarted.begin(
            'waf',
            'release-test-A',
            'checkpoint-test'
        ))

        restarted.locked(lambda: restarted.commit(True))

        state = restarted.locked(restarted.read)

        require(state['phase'] == 'healthy',
                'Successful activation left journal unfinished')
        require(state['active_release'] == 'release-test-A',
                'Wrong active release recorded')

        report('PASS', 'Verified simulated release commit accepted')
        report('PASS', 'All transaction journal self-tests passed')
        report('INFO', 'No production state or services modified')


# Accept only explicitly supported commands.
def main():
    parser = argparse.ArgumentParser(
        description='ISIP WAF deployment transaction journal'
    )

    parser.add_argument(
        'command',
        choices=('selftest',)
    )

    args = parser.parse_args()

    if args.command == 'selftest':
        selftest()


# Report failures without touching production.
if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        report('FAIL', str(error))
        sys.exit(1)

# end of file
