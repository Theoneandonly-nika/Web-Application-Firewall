#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: /home/example-user/isip_waf/scripts/isip_waf_checkpoint.py
#
# revision history:
#
# 20261107 (NE): initial root-controlled Apache checkpoint, verification and rehearsal
#
# Capture the Apache configuration without altering production services.
# Verify an exact archived inventory and rehearse regular-file recovery in
# private scratch storage. This does NOT establish operational restorability.
#
# end of header

import argparse
import datetime
import fcntl
import hashlib
import io
import json
import os
import pathlib
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile

# Define deployment-specific paths centrally.
APACHE_ROOT = pathlib.Path('/etc/httpd')
CHECKPOINT_ROOT = pathlib.Path('/var/lib/isip-waf/checkpoints')
MAX_ARCHIVE_BYTES = 512 * 1024 * 1024
BLOCK_SIZE = 1024 * 1024
CHECKPOINT_PATTERN = re.compile(r'^checkpoint-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}$')
SCHEMA = 'isip-waf-apache-checkpoint-v1'


def report(kind, message):
    # Print stable human-readable outcomes.
    print('[{}] {}'.format(kind, message), flush=True)


def require(condition, message):
    # Fail closed on all unexpected states.
    if not condition:
        raise RuntimeError(message)


def hash_file(path):
    # Compute a content hash without loading an entire file into memory.
    digest = hashlib.sha256()
    with open(str(path), 'rb') as stream:
        while True:
            block = stream.read(BLOCK_SIZE)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


def hash_stream(stream):
    # Hash archive content as a stream.
    digest = hashlib.sha256()
    while True:
        block = stream.read(BLOCK_SIZE)
        if not block:
            break
        digest.update(block)
    return digest.hexdigest()


def check_path_components(path):
    # Reject symlinked ancestors for privileged checkpoint storage.
    absolute = pathlib.Path(os.path.abspath(str(path)))
    current = pathlib.Path('/')
    for part in absolute.parts[1:]:
        current = current / part
        require(not current.is_symlink(), 'Symlink in checkpoint path: {}'.format(current))


def secure_checkpoint_directory(path):
    # Ensure only root can enumerate or modify checkpoint contents.
    check_path_components(path)
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(path.is_dir() and not path.is_symlink(), 'Invalid checkpoint directory')
    info = path.stat()
    require(info.st_uid == 0, 'Checkpoint directory must be owned by root')
    os.chmod(str(path), 0o700)


def inventory_tree(source):
    # Record files, folders and symlinks without following symlinks.
    require(source.is_dir() and not source.is_symlink(), 'Apache source must be an ordinary directory')
    entries = []
    total = 0
    for current, directory_names, file_names in os.walk(str(source), topdown=True, followlinks=False):
        directory_names.sort()
        file_names.sort()
        for name in directory_names + file_names:
            candidate = pathlib.Path(current) / name
            relative = candidate.relative_to(source).as_posix()
            info = os.lstat(str(candidate))
            entry = {'path': relative, 'mode': stat.S_IMODE(info.st_mode)}
            if stat.S_ISLNK(info.st_mode):
                entry['type'] = 'link'
                entry['target'] = os.readlink(str(candidate))
                if name in directory_names:
                    directory_names.remove(name)
            elif stat.S_ISDIR(info.st_mode):
                entry['type'] = 'dir'
            elif stat.S_ISREG(info.st_mode):
                require(info.st_nlink == 1, 'Hard-linked configuration file: {}'.format(relative))
                total += info.st_size
                require(total <= MAX_ARCHIVE_BYTES, 'Apache configuration exceeds archive safety limit')
                entry['type'] = 'file'
                entry['bytes'] = info.st_size
                entry['sha256'] = hash_file(candidate)
            else:
                raise RuntimeError('Unsupported special file in Apache configuration: {}'.format(relative))
            entries.append(entry)
    entries.sort(key=lambda item: item['path'])
    return entries


def capture_command(command):
    # Capture bounded diagnostic output without changing system state.
    try:
        result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                universal_newlines=True, timeout=30, check=False)
        return {'command': command, 'exit_code': result.returncode, 'output': result.stdout[:200000]}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {'command': command, 'exit_code': None, 'error': str(exc)}


def capture_baseline():
    # Preserve service and listener evidence with the configuration snapshot.
    commands = [
        ['/usr/sbin/httpd', '-t'],
        ['/usr/sbin/httpd', '-S'],
        ['/usr/bin/systemctl', 'show', 'httpd.service', '-p', 'LoadState',
         '-p', 'ActiveState', '-p', 'UnitFileState', '-p', 'FragmentPath', '-p', 'DropInPaths'],
        ['/usr/bin/systemctl', 'cat', 'httpd.service'],
        ['/usr/sbin/ss', '-ltn'],
    ]
    return [capture_command(command) for command in commands]


def build_checkpoint(source, root, checkpoint_id, baseline):
    # Create an unpublished directory in protected checkpoint storage.
    target = root / checkpoint_id
    require(not target.exists() and not target.is_symlink(), 'Checkpoint already exists')
    workspace = pathlib.Path(tempfile.mkdtemp(prefix='.building-', dir=str(root)))
    try:
        os.chmod(str(workspace), 0o700)
        entries = inventory_tree(source)
        require(entries, 'Refusing to archive an empty Apache configuration')
        archive = workspace / 'apache.tar'
        with tarfile.open(str(archive), mode='w', dereference=False) as bundle:
            for entry in entries:
                path = source / pathlib.Path(entry['path'])
                # Verify each file is unchanged between inventory and archive creation.
                if entry['type'] == 'file':
                    require(hash_file(path) == entry['sha256'],
                            'Configuration changed during capture: {}'.format(entry['path']))
                bundle.add(str(path), arcname='httpd/' + entry['path'], recursive=False)
        require(archive.stat().st_size <= MAX_ARCHIVE_BYTES + 1024 * 1024,
                'Generated archive exceeds safety limit')
        metadata = {
            'schema': SCHEMA,
            'checkpoint_id': checkpoint_id,
            'created_utc': datetime.datetime.utcnow().isoformat() + 'Z',
            'source': str(source),
            'entries': entries,
            'baseline': baseline,
            'archive_sha256': hash_file(archive),
            'restorable': False,
            'unresolved': [
                'Systemd state, TLS material, mounts and external application dependencies are not restored',
                'No real Apache service restoration has been exercised',
                'Runtime/application and remote-client health are not established by this checkpoint',
            ],
        }
        manifest = workspace / 'manifest.json'
        manifest.write_text(json.dumps(metadata, indent=2, sort_keys=True) + '\n')
        sums = workspace / 'SHA256SUMS'
        sums.write_text('{}  apache.tar\n{}  manifest.json\n'.format(
            hash_file(archive), hash_file(manifest)))
        for file_path in (archive, manifest, sums):
            os.chmod(str(file_path), 0o600)
        # Publish only after the entire snapshot has been written.
        require(not target.exists() and not target.is_symlink(), 'Checkpoint appeared during capture')
        os.rename(str(workspace), str(target))
        return target
    finally:
        if workspace.exists():
            shutil.rmtree(str(workspace))


def safe_member_name(name):
    # Never accept archive paths that can escape the selected scratch directory.
    if not name.startswith('httpd/'):
        return False
    remainder = name[len('httpd/'):]
    parts = pathlib.PurePosixPath(remainder).parts
    return bool(parts) and not any(item in ('', '.', '..') for item in parts)


def verify_checkpoint(root, checkpoint_id):
    # Require exact checkpoint contents, hashes and tar member inventory.
    require(CHECKPOINT_PATTERN.fullmatch(checkpoint_id) is not None, 'Invalid checkpoint identifier')
    target = root / checkpoint_id
    require(target.is_dir() and not target.is_symlink(), 'Checkpoint missing or linked')
    require({item.name for item in target.iterdir()} == {'apache.tar', 'manifest.json', 'SHA256SUMS'},
            'Unexpected checkpoint file inventory')
    for name in ('apache.tar', 'manifest.json', 'SHA256SUMS'):
        file_path = target / name
        require(file_path.is_file() and not file_path.is_symlink(), 'Unsafe checkpoint file: ' + name)
    lines = (target / 'SHA256SUMS').read_text().splitlines()
    expected = ['{}  apache.tar'.format(hash_file(target / 'apache.tar')),
                '{}  manifest.json'.format(hash_file(target / 'manifest.json'))]
    require(lines == expected, 'Checkpoint checksum manifest mismatch')
    manifest = json.loads((target / 'manifest.json').read_text())
    require(manifest.get('schema') == SCHEMA and manifest.get('checkpoint_id') == checkpoint_id,
            'Incorrect checkpoint metadata identity')
    require(manifest.get('restorable') is False, 'Unexpected restorable assertion')
    require(manifest.get('archive_sha256') == hash_file(target / 'apache.tar'),
            'Archive content hash mismatch')
    entries = manifest.get('entries')
    require(isinstance(entries, list) and entries, 'Empty checkpoint inventory')
    by_path = {}
    for entry in entries:
        relative = entry.get('path', '')
        require(safe_member_name('httpd/' + relative), 'Unsafe inventory path')
        require(relative not in by_path, 'Duplicate inventory path')
        require(entry.get('type') in ('dir', 'file', 'link'), 'Invalid inventory type')
        by_path[relative] = entry
    with tarfile.open(str(target / 'apache.tar'), 'r:') as bundle:
        members = bundle.getmembers()
        require(len(members) == len(entries), 'Archive inventory count mismatch')
        seen = set()
        for member in members:
            require(safe_member_name(member.name), 'Unsafe archive path')
            relative = member.name[len('httpd/'):].rstrip('/')
            require(relative in by_path and relative not in seen, 'Unexpected archive member')
            seen.add(relative)
            entry = by_path[relative]
            kind = entry['type']
            require((kind == 'file' and member.isfile()) or
                    (kind == 'dir' and member.isdir()) or
                    (kind == 'link' and member.issym()), 'Archive member type mismatch')
            require(stat.S_IMODE(member.mode) == entry['mode'], 'Archive mode mismatch')
            if kind == 'file':
                require(member.size == entry['bytes'], 'Archive file size mismatch')
                content = bundle.extractfile(member)
                require(content is not None and hash_stream(content) == entry['sha256'],
                        'Archived file checksum mismatch: ' + relative)
            elif kind == 'link':
                require(member.linkname == entry['target'], 'Archived link target mismatch')
    return manifest


def rehearse_files(root, checkpoint_id):
    # Reconstruct only regular files and directories in a private test area.
    manifest = verify_checkpoint(root, checkpoint_id)
    target = root / checkpoint_id
    rehearsal = pathlib.Path(tempfile.mkdtemp(prefix='.rehearsal-', dir=str(root)))
    try:
        os.chmod(str(rehearsal), 0o700)
        copied = 0
        with tarfile.open(str(target / 'apache.tar'), 'r:') as bundle:
            for member in bundle.getmembers():
                relative = member.name[len('httpd/'):].rstrip('/')
                destination = rehearsal / 'httpd' / pathlib.Path(relative)
                if member.isdir():
                    destination.mkdir(mode=0o700, parents=True, exist_ok=True)
                elif member.isfile():
                    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                    with bundle.extractfile(member) as src, open(str(destination), 'wb') as dst:
                        shutil.copyfileobj(src, dst, length=BLOCK_SIZE)
                    copied += 1
                # Preserve symlink information in the manifest only; never follow it.
        for entry in manifest['entries']:
            if entry['type'] == 'file':
                destination = rehearsal / 'httpd' / pathlib.Path(entry['path'])
                require(hash_file(destination) == entry['sha256'],
                        'Rehearsal reconstructed incorrect bytes')
        require(copied > 0, 'No regular configuration files were reconstructed')
        report('PASS', 'Reconstructed and verified {} regular files in private scratch space'.format(copied))
        report('BLOCKED', 'This is a file-level rehearsal, not live Apache service restoration')
    finally:
        shutil.rmtree(str(rehearsal))


def selftest():
    # Validate archive round-trip, symlink treatment, and tamper detection.
    with tempfile.TemporaryDirectory(prefix='isip-waf-checkpoint-test-') as scratch:
        base = pathlib.Path(scratch)
        source = base / 'source'
        source.mkdir()
        (source / 'conf').mkdir()
        (source / 'conf' / 'httpd.conf').write_text('ServerRoot "/etc/httpd"\n')
        (source / 'conf' / 'external').symlink_to('/etc/letsencrypt/live/example.invalid')
        store = base / 'store'
        store.mkdir()
        name = 'checkpoint-20261107T000000Z-abcdef123456'
        target = build_checkpoint(source, store, name, [{'test': 'synthetic'}])
        verify_checkpoint(store, name)
        rehearse_files(store, name)
        with open(str(target / 'apache.tar'), 'ab') as stream:
            stream.write(b'tamper')
        try:
            verify_checkpoint(store, name)
            raise RuntimeError('Tampered archive incorrectly accepted')
        except RuntimeError as exc:
            require('checksum' in str(exc).lower() or 'hash' in str(exc).lower(),
                    'Tamper rejection failed unexpectedly')
        report('PASS', 'Tampering rejected; synthetic checkpoint self-test complete')


def main():
    # Provide a fixed command interface with no user-selected source paths.
    parser = argparse.ArgumentParser(description='ISIP Apache-only checkpoint utility')
    parser.add_argument('action', choices=('capture', 'verify', 'rehearse', 'selftest'))
    parser.add_argument('checkpoint', nargs='?')
    arguments = parser.parse_args()
    if arguments.action == 'selftest':
        require(arguments.checkpoint is None, 'Self-test accepts no checkpoint argument')
        selftest()
        return
    require(os.geteuid() == 0, 'Production checkpoint operations require root')
    secure_checkpoint_directory(CHECKPOINT_ROOT)
    # Serialize operations to avoid mixed archives or concurrent scratch use.
    lock_path = CHECKPOINT_ROOT / '.lock'
    with open(str(lock_path), 'a+') as lock:
        os.chmod(str(lock_path), 0o600)
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        if arguments.action == 'capture':
            require(arguments.checkpoint is None, 'Capture generates its own checkpoint identifier')
            require(APACHE_ROOT.is_dir() and not APACHE_ROOT.is_symlink(), 'Apache configuration unavailable')
            token = secrets.token_hex(6)
            stamp = datetime.datetime.utcnow().strftime('%Y%m%dT%H%M%SZ')
            checkpoint_id = 'checkpoint-{}-{}'.format(stamp, token)
            baseline = capture_baseline()
            target = build_checkpoint(APACHE_ROOT, CHECKPOINT_ROOT, checkpoint_id, baseline)
            verify_checkpoint(CHECKPOINT_ROOT, checkpoint_id)
            report('PASS', 'Apache configuration captured and verified: {}'.format(checkpoint_id))
            report('INFO', 'Root-only checkpoint location: {}'.format(target))
            report('BLOCKED', 'External TLS/application dependencies and live restoration not yet verified')
        else:
            require(arguments.checkpoint is not None, 'Checkpoint identifier required')
            if arguments.action == 'verify':
                verify_checkpoint(CHECKPOINT_ROOT, arguments.checkpoint)
                report('PASS', 'Checkpoint archive, inventory and per-file hashes verified')
                report('BLOCKED', 'Archive verification is not a tested production rollback')
            else:
                rehearse_files(CHECKPOINT_ROOT, arguments.checkpoint)
                report('PASS', 'File-level recovery rehearsal complete; scratch files removed')


if __name__ == '__main__':
    # Report failures as nonzero exits without changing live services.
    try:
        main()
    except (RuntimeError, OSError, ValueError, tarfile.TarError) as exc:
        report('FAIL', str(exc))
        sys.exit(1)

# end of file
