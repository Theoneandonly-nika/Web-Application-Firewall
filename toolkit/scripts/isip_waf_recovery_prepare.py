#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: scripts/isip_waf_recovery_prepare.py
#
# revision history:
# 20261111 (NE): implement protected Apache-only recovery preparation.
#
# purpose:
# Authenticate the original Apache checkpoint and verify that its
# recorded filesystem state still matches the production server.
# Write an auditable, root-protected preparation record.
# Do not restore files, change listeners or restart services.
#
#------------------------------------------------------------------------------

# Import standard libraries.
import datetime
import fcntl
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

# Define project and existing controller locations.
SCRIPT_DIR = Path(__file__).resolve().parent
CHECKPOINT_TOOL = SCRIPT_DIR / 'isip_waf_checkpoint.py'
REGISTRY_TOOL = SCRIPT_DIR / 'isip_waf_recovery_targets.py'

# Define the protected deployment storage.
STATE_ROOT = Path('/var/lib/isip-waf/deployments')
PREPARATION_ROOT = STATE_ROOT / 'preparations'
LOCK_FILE = STATE_ROOT / '.lock'


# Display a consistent diagnostic message.
def report(kind, message):
    print('[{}] {}'.format(kind, message), flush=True)


# Reject any invalid mandatory condition.
def require(condition, message):
    if not condition:
        raise RuntimeError(message)


# Load an established project implementation.
def load_module(path, name):
    require(path.is_file() and not path.is_symlink(),
            'Missing trusted implementation: {}'.format(path))

    spec = importlib.util.spec_from_file_location(name, str(path))

    require(spec is not None and spec.loader is not None,
            'Cannot load {}'.format(path))

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    return module


# Run a bounded, read-only system diagnostic.
def run_check(command):
    result = subprocess.run(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        universal_newlines=True,
        timeout=30,
        check=False
    )

    require(result.returncode == 0,
            '{} failed: {}'.format(command[0], result.stdout[-1500:]))

    return result.stdout.strip()


# Verify a root-owned private directory without following links.
def check_directory(path):
    require(not path.is_symlink(),
            'Symlinked protected directory: {}'.format(path))

    info = os.lstat(str(path))

    require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0,
            'Unsafe protected directory: {}'.format(path))

    require(stat.S_IMODE(info.st_mode) == 0o700,
            'Unexpected protected directory mode: {}'.format(path))


# Compare every archived object with production without modifying it.
def verify_live_tree(checkpoint, checkpoint_id, metadata):
    source = checkpoint.APACHE_ROOT

    # Require an exact inventory match, including unexpected new files.
    current = checkpoint.inventory_tree(source)

    archived = {
        item['path']: item
        for item in metadata['entries']
    }

    live = {
        item['path']: item
        for item in current
    }

    require(set(archived) == set(live),
            'Apache file inventory drift detected')

    # Read ownership from the authenticated tar archive.
    archive = checkpoint.CHECKPOINT_ROOT / checkpoint_id / 'apache.tar'

    count = 0

    with tarfile.open(str(archive), 'r:') as bundle:
        for member in bundle.getmembers():
            require(checkpoint.safe_member_name(member.name),
                    'Unsafe archive member')

            relative = member.name[len('httpd/'):].rstrip('/')
            expected = archived[relative]
            actual = live[relative]

            require(expected == actual,
                    'Apache content, mode or link drift: {}'.format(relative))

            # Compare owner and group using lstat, not stat.
            info = os.lstat(str(source / relative))

            require(info.st_uid == member.uid and
                    info.st_gid == member.gid,
                    'Apache ownership drift: {}'.format(relative))

            count += 1

    require(count == len(archived),
            'Checkpoint inventory count mismatch')

    report('PASS', '{} Apache filesystem entries match checkpoint'.format(count))

    return count


# Validate references needed for the Apache-only service.
def verify_dependencies(checkpoint, metadata):
    source = checkpoint.APACHE_ROOT

    # Require the original symlink destinations to exist.
    links = [
        item
        for item in metadata['entries']
        if item['type'] == 'link'
    ]

    for entry in links:
        path = source / entry['path']

        require(path.is_symlink(),
                'Missing Apache symlink: {}'.format(path))

        require(path.exists(),
                'Broken Apache symlink: {}'.format(path))

    report('PASS', '{} Apache symlink destinations available'.format(len(links)))

    # Require the actual production configuration to parse.
    run_check(['/usr/sbin/httpd', '-t'])

    report('PASS', 'Current production Apache syntax valid')

    # Verify systemd-managed Apache is active.
    active = run_check([
        '/usr/bin/systemctl', 'is-active', 'httpd.service'
    ])

    require(active == 'active', 'Production Apache is not active')

    report('PASS', 'Production Apache service active')

    # Require the existing restart override to remain installed.
    override = Path(
        '/etc/systemd/system/httpd.service.d/override.conf'
    )

    require(override.is_file() and not override.is_symlink(),
            'Apache systemd override missing or linked')

    require(
        'Restart=always' in override.read_text(),
        'Apache restart policy changed'
    )

    report('PASS', 'Apache systemd restart override present')


# Publish a durable preparation record atomically.
def publish_record(record):
    check_directory(STATE_ROOT)

    # Create a protected preparation directory if necessary.
    if not PREPARATION_ROOT.exists():
        PREPARATION_ROOT.mkdir(mode=0o700)

    check_directory(PREPARATION_ROOT)

    # Use a unique filename without replacing earlier records.
    timestamp = datetime.datetime.now(
        datetime.timezone.utc
    ).strftime('%Y%m%dT%H%M%S%fZ')

    destination = PREPARATION_ROOT / (
        'apache-only-' + timestamp + '.json'
    )

    require(not destination.exists() and not destination.is_symlink(),
            'Preparation record already exists')

    temporary = None

    try:
        # Create the unpublished record inside protected storage.
        descriptor, name = tempfile.mkstemp(
            prefix='.preparing-',
            dir=str(PREPARATION_ROOT)
        )

        temporary = Path(name)

        os.fchmod(descriptor, 0o600)

        with os.fdopen(descriptor, 'w') as stream:
            json.dump(record, stream, indent=2, sort_keys=True)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())

        # Publish without allowing an existing record to be replaced.
        os.link(str(temporary), str(destination))
        temporary.unlink()
        temporary = None

        # Persist the directory update.
        directory_fd = os.open(
            str(PREPARATION_ROOT),
            os.O_RDONLY | os.O_DIRECTORY
        )

        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)

    finally:
        if temporary is not None and temporary.exists():
            temporary.unlink()

    return destination


# Execute the protected recovery preparation transaction.
def main():
    require(os.geteuid() == 0, 'Run with sudo')

    report('INFO', 'ISIP Apache-only recovery preparation')

    checkpoint = load_module(
        CHECKPOINT_TOOL, 'isip_recovery_checkpoint'
    )

    registry = load_module(
        REGISTRY_TOOL, 'isip_recovery_registry'
    )

    # Require the existing protected deployment directory.
    check_directory(STATE_ROOT)

    # Serialize the preparation against registry operations.
    with LOCK_FILE.open('a+') as lock:
        require(os.fstat(lock.fileno()).st_uid == 0,
                'Recovery lock is not root-owned')

        require(not LOCK_FILE.is_symlink(),
                'Recovery lock is a symlink')

        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)

        # Authenticate the current deployment registry.
        state = registry.read_state()

        require(state is not None, 'Recovery registry unavailable')

        require(state['active_mode'] == 'apache-only',
                'Server is not registered in Apache-only mode')

        require(state['generation'] == 0,
                'Unexpected deployment generation')

        checkpoint_id = state['apache_checkpoint']

        # Authenticate the original checkpoint.
        metadata = registry.verify_apache_checkpoint(checkpoint_id)

        require(metadata.get('restorable') is False,
                'Unexpected checkpoint safety classification')

        report('PASS', 'Protected checkpoint authenticated')

        # Refuse changed production configuration.
        entries = verify_live_tree(
            checkpoint, checkpoint_id, metadata
        )

        # Verify original Apache dependencies and service state.
        verify_dependencies(checkpoint, metadata)

        # Record evidence without declaring rollback executable.
        record = {
            'schema': 'isip-waf-apache-recovery-preparation-v1',
            'created_utc': datetime.datetime.now(
                datetime.timezone.utc
            ).isoformat(),
            'checkpoint_id': checkpoint_id,
            'checkpoint_archive_sha256': metadata['archive_sha256'],
            'registry_generation': state['generation'],
            'registered_mode': state['active_mode'],
            'verified_entries': entries,
            'production_files_modified': False,
            'executable_rollback': False,
            'activation_authorized': False,
            'unresolved': [
                'Live configuration restoration transaction',
                'Systemd listener handoff and restart coordination',
                'Automatic recovery after interrupted activation',
                'Post-rollback application health verification',
                'Recovery after process crash or machine reboot',
            ],
        }

        destination = publish_record(record)

        report('PASS', 'Protected preparation record published')
        report('INFO', 'Record: {}'.format(destination))

    report('BLOCKED', 'Executable production rollback not yet implemented')
    report('BLOCKED', 'Production activation remains prohibited')
    report('PASS', 'No production files, listeners or services changed')

    return 0


# Report any failure explicitly.
if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as error:
        report('FAIL', str(error))
        sys.exit(1)

# end of file
