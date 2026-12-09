#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: isip_waf/scripts/isip_waf_restore_stage.py
#
# revision history:
# 20261110 (NE): stage verified Apache checkpoint in protected scratch storage.
#
# purpose:
# Create an atomic, checksummed Apache-only recovery tree from the existing
# protected checkpoint. Never write /etc/httpd or touch running services.
# Preserve symlink metadata without following potentially external targets.
# This is a restoration staging transaction, NOT a live rollback.
#
#------------------------------------------------------------------------------

# Import standard-library dependencies.
import argparse
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys
import tarfile
import tempfile

# Locate the existing trusted checkpoint implementation.
SCRIPT_DIR = Path(__file__).resolve().parent
CHECKPOINT_SCRIPT = SCRIPT_DIR / 'isip_waf_checkpoint.py'

# Import the existing checkpoint implementation.
spec = importlib.util.spec_from_file_location(
    'isip_waf_checkpoint',
    str(CHECKPOINT_SCRIPT),
)

if spec is None or spec.loader is None:
    raise SystemExit('[FAIL] Checkpoint module unavailable')

checkpoint = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checkpoint)


# Report a result.
def report(kind, message):
    print('[{}] {}'.format(kind, message), flush=True)


# Refuse invalid recovery inputs.
def require(condition, message):
    if not condition:
        raise RuntimeError(message)


# Calculate a file checksum.
def digest(path):
    value = hashlib.sha256()

    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            value.update(block)

    return value.hexdigest()


# Stage a complete verified checkpoint without deploying it.
def stage(checkpoint_id):
    # Use the existing protected checkpoint directory.
    root = checkpoint.CHECKPOINT_ROOT
    checkpoint.secure_checkpoint_directory(root)

    # Reject malformed checkpoint identifiers.
    require(
        checkpoint.CHECKPOINT_PATTERN.fullmatch(checkpoint_id) is not None,
        'Invalid checkpoint identifier',
    )

    # Select a unique private staging destination.
    destination = root / ('.restore-stage-' + checkpoint_id)

    # Refuse existing stages.
    require(
        not destination.exists() and not destination.is_symlink(),
        'A staging transaction already exists for this checkpoint',
    )

    # Serialize checkpoint and restoration operations.
    lock_path = root / '.lock'

    with lock_path.open('a+') as lock:
        os.chmod(str(lock_path), 0o600)
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)

        # Authenticate the full checkpoint archive.
        metadata = checkpoint.verify_checkpoint(
            root,
            checkpoint_id,
        )

        # Require the expected Apache source identity.
        require(
            metadata.get('source') == str(checkpoint.APACHE_ROOT),
            'Checkpoint source is not the expected Apache directory',
        )

        # Preserve the original checkpoint safety classification.
        require(
            metadata.get('restorable') is False,
            'Unexpected checkpoint safety status',
        )

        # Refuse concurrent or repeated publication.
        require(
            not destination.exists() and not destination.is_symlink(),
            'A staging transaction already exists',
        )

        # Create a private temporary staging directory.
        workspace = Path(
            tempfile.mkdtemp(
                prefix='.restore-building-',
                dir=str(root),
            )
        )

        try:
            # Restrict the staging workspace.
            os.chmod(str(workspace), 0o700)

            # Prepare the reconstructed Apache configuration tree.
            tree = workspace / 'httpd'
            tree.mkdir(mode=0o700)

            # Track reconstructed objects.
            count = 0
            directories = 0
            links = []

            # Select the verified checkpoint archive.
            archive = root / checkpoint_id / 'apache.tar'

            # Inspect archive members without using tarfile.extract.
            with tarfile.open(str(archive), 'r:') as bundle:
                for member in bundle.getmembers():

                    # Reject unsafe archive member paths.
                    require(
                        checkpoint.safe_member_name(member.name),
                        'Unsafe archive member name',
                    )

                    # Build the private target path.
                    relative = member.name[len('httpd/'):].rstrip('/')
                    target = tree / relative

                    # Reconstruct directories.
                    if member.isdir():
                        target.mkdir(
                            mode=0o700,
                            parents=True,
                            exist_ok=True,
                        )
                        directories += 1

                    # Reconstruct regular files.
                    elif member.isfile():
                        target.parent.mkdir(
                            mode=0o700,
                            parents=True,
                            exist_ok=True,
                        )

                        # Refuse duplicate file destinations.
                        require(
                            not target.exists() and not target.is_symlink(),
                            'Duplicate archive file',
                        )

                        # Write the recovered bytes.
                        with bundle.extractfile(member) as source:
                            with target.open('xb') as output:
                                shutil.copyfileobj(
                                    source,
                                    output,
                                    length=1024 * 1024,
                                )

                        # Keep staged files private.
                        target.chmod(0o600)
                        count += 1

                    # Record symlinks without creating them.
                    elif member.issym():
                        links.append({
                            'path': relative,
                            'target': member.linkname,
                        })

                    # Refuse unsupported archive objects.
                    else:
                        raise RuntimeError(
                            'Unsupported archive member'
                        )

            # Independently verify every reconstructed regular file.
            for entry in metadata['entries']:
                if entry['type'] == 'file':

                    # Resolve the expected staging destination.
                    target = tree / entry['path']

                    # Require the expected ordinary file.
                    require(
                        target.is_file() and not target.is_symlink(),
                        'Missing recovered file',
                    )

                    # Verify size and SHA-256 fingerprint.
                    require(
                        target.stat().st_size == entry['bytes']
                        and digest(target) == entry['sha256'],
                        'Recovered file does not match checkpoint: '
                        + entry['path'],
                    )

            # Refuse an empty restoration.
            require(count > 0, 'Empty restored tree')

            # Record unresolved restoration dependencies.
            result = {
                'schema': 'isip-waf-restore-stage-v1',
                'checkpoint_id': checkpoint_id,
                'checkpoint_manifest_sha256': digest(
                    root / checkpoint_id / 'manifest.json'
                ),
                'files': count,
                'directories': directories,
                'unmaterialized_symlinks': links,
                'production_modified': False,
                'deployable': False,
                'blockers': [
                    'Symlinks and external TLS dependencies are not installed',
                    'File owner/group, service configuration and runtime state are not restored',
                    'Live Apache listener cutover and rollback have not been rehearsed',
                    'Application health and end-to-end recovery have not been established',
                ],
            }

            # Write the staging manifest.
            summary = workspace / 'restore-stage.json'
            summary.write_text(
                json.dumps(result, indent=2, sort_keys=True) + '\n'
            )
            summary.chmod(0o600)

            # Publish only after successful reconstruction.
            require(
                not destination.exists() and not destination.is_symlink(),
                'Stage destination appeared during preparation',
            )

            workspace.rename(destination)

            # Report what actually passed.
            report(
                'PASS',
                'Verified {} Apache configuration files in protected restore stage'.format(
                    count
                ),
            )

            report('INFO', 'Stage: {}'.format(destination))
            report(
                'INFO',
                'Symlinks recorded, not installed: {}'.format(len(links)),
            )

            # Preserve the deployment safety boundary.
            report(
                'BLOCKED',
                'Stage is NOT an executable production rollback',
            )

            report(
                'PASS',
                'No production configuration, services, or listeners modified',
            )

        finally:
            # Remove only unpublished temporary content.
            if workspace.exists():
                shutil.rmtree(str(workspace))


# Validate an explicit restoration staging request.
def main():
    # Create the command interface.
    parser = argparse.ArgumentParser(
        description='Protected Apache checkpoint restore staging'
    )

    # Require a checkpoint identifier.
    parser.add_argument('checkpoint_id')

    # Parse the selected checkpoint.
    arguments = parser.parse_args()

    # Require root for protected checkpoint access.
    require(
        os.geteuid() == 0,
        'Staging requires root to read protected checkpoints',
    )

    # Refuse a missing or symlinked checkpoint implementation.
    require(
        CHECKPOINT_SCRIPT.is_file()
        and not CHECKPOINT_SCRIPT.is_symlink(),
        'Unsafe checkpoint implementation path',
    )

    # Begin the protected staging transaction.
    stage(arguments.checkpoint_id)


# Run with explicit failure reporting.
if __name__ == '__main__':
    try:
        main()
    except (
        OSError,
        RuntimeError,
        ValueError,
        tarfile.TarError,
    ) as exc:
        report('FAIL', str(exc))
        sys.exit(1)

# end of file
