#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: tests/isip_waf_apache_recovery_audit.py
#
# revision history:
# 20261111 (NE): initial Apache checkpoint recovery audit.
#
# purpose:
# Inspect authenticated Apache checkpoint metadata, ownership,
# symlinks and live configuration drift before implementing rollback.
# Never restore or modify production configuration or services.
#

# Import standard libraries.
import importlib.util
import os
import stat
import sys
import tarfile
from pathlib import Path

# Define the trusted project layout.
PROJECT = Path(__file__).resolve().parent.parent
CHECKPOINT_SCRIPT = PROJECT / 'scripts/isip_waf_checkpoint.py'

# Identify our existing protected checkpoint.
CHECKPOINT_ID = 'checkpoint-20261110T043940Z-16515954b147'


# Load the existing checkpoint verifier.
def load_checkpoint():
    spec = importlib.util.spec_from_file_location(
        'isip_checkpoint_audit',
        str(CHECKPOINT_SCRIPT)
    )

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    return module


# Compare an archived item with the current filesystem.
def inspect_current(member, destination, checkpoint):
    try:
        info = os.lstat(str(destination))
    except FileNotFoundError:
        return 'missing'

    if member.isfile():
        if not stat.S_ISREG(info.st_mode):
            return 'type-changed'

        expected = member.name[len('httpd/'):]

        if checkpoint.hash_file(destination) != FILE_HASHES[expected]:
            return 'content-changed'

    elif member.isdir():
        if not stat.S_ISDIR(info.st_mode):
            return 'type-changed'

    elif member.issym():
        if not stat.S_ISLNK(info.st_mode):
            return 'type-changed'

        if os.readlink(str(destination)) != member.linkname:
            return 'link-changed'

    if stat.S_IMODE(info.st_mode) != stat.S_IMODE(member.mode):
        return 'mode-changed'

    if info.st_uid != member.uid or info.st_gid != member.gid:
        return 'owner-changed'

    return 'unchanged'


# Execute a read-only recovery audit.
def main():
    if os.geteuid() != 0:
        raise RuntimeError('Run with sudo')

    checkpoint = load_checkpoint()

    # Validate the root-owned checkpoint storage without changing modes.
    root_info = os.lstat(str(checkpoint.CHECKPOINT_ROOT))

    if not stat.S_ISDIR(root_info.st_mode) or root_info.st_uid != 0:
        raise RuntimeError('Checkpoint storage is not root-owned directory')

    # Verify all checkpoint inventory entries and hashes.
    metadata = checkpoint.verify_checkpoint(
        checkpoint.CHECKPOINT_ROOT,
        CHECKPOINT_ID
    )

    if metadata.get('source') != str(checkpoint.APACHE_ROOT):
        raise RuntimeError('Unexpected Apache source directory')

    if metadata.get('restorable') is not False:
        raise RuntimeError('Unexpected checkpoint safety classification')

    print('[PASS] Authenticated checkpoint verified')
    print('[INFO] Checkpoint remains classified non-restorable')

    # Map recorded file hashes for independent live comparisons.
    global FILE_HASHES
    FILE_HASHES = {
        item['path']: item['sha256']
        for item in metadata['entries']
        if item['type'] == 'file'
    }

    # Read original ownership and symlink metadata from the archive.
    archive = (
        checkpoint.CHECKPOINT_ROOT
        / CHECKPOINT_ID
        / 'apache.tar'
    )

    counts = {}
    owners = set()
    links = []

    with tarfile.open(str(archive), 'r:') as bundle:
        for member in bundle.getmembers():
            relative = member.name[len('httpd/'):].rstrip('/')
            destination = checkpoint.APACHE_ROOT / relative

            # Record the archived owner/group information.
            owners.add((member.uid, member.gid))

            # Compare recorded and current filesystem state.
            result = inspect_current(
                member,
                destination,
                checkpoint
            )

            counts[result] = counts.get(result, 0) + 1

            # Identify symlink targets without changing them.
            if member.issym():
                links.append((relative, member.linkname, result))

    print()
    print('[INFO] Archived ownership identities: {}'.format(
        sorted(owners)
    ))

    print('[INFO] Archived symlinks: {}'.format(len(links)))

    for name, target, result in links:
        print('[LINK] {} -> {} [{}]'.format(
            name, target, result
        ))

    print()
    print('[INFO] Live configuration comparison:')

    for result, count in sorted(counts.items()):
        print('  {}: {}'.format(result, count))

    print()
    print('[PASS] Recovery metadata audit completed')
    print('[BLOCKED] No executable rollback has been implemented')
    print('[INFO] No production configuration or services changed')

    return 0


# Report audit failures without attempting restoration.
if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as error:
        print('[FAIL] {}'.format(error), file=sys.stderr)
        sys.exit(1)

# end of file
