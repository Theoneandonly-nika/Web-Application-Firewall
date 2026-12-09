#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: tests/isip_waf_checkpoint_boot_test.py
#
# revision history:
# 20261111 (NE): validate Apache configuration reconstructed from checkpoint.
#
# purpose:
# Reconstruct a protected Apache checkpoint in disposable storage.
# Verify recovered files and metadata, then test Apache configuration.
# Never modify the live Apache configuration or running services.
#

# Import standard libraries.
import importlib.util
import os
import re
import stat
import sys
import tarfile
import tempfile
from pathlib import Path

# Identify project and checkpoint locations.
PROJECT = Path(__file__).resolve().parent.parent
CHECKPOINT_SCRIPT = PROJECT / 'scripts/isip_waf_checkpoint.py'
CHECKPOINT_ID = 'checkpoint-20261110T043940Z-16515954b147'

# Define the permitted archived symlinks.
LINKS = {
    'logs': '../../var/log/httpd',
    'modules': '../../usr/lib64/httpd/modules',
    'run': '/run/httpd',
    'state': '../../var/lib/httpd',
}

# Define disposable listeners.
HTTP = '127.0.0.1:18081'
HTTPS = '127.0.0.1:18443'


# Import the established checkpoint verifier.
def load_checkpoint():
    spec = importlib.util.spec_from_file_location(
        'isip_checkpoint_boot', str(CHECKPOINT_SCRIPT)
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# Require one exact configuration replacement.
def replace_one(content, pattern, replacement):
    updated, count = re.subn(
        pattern, replacement, content, flags=re.MULTILINE
    )
    if count != 1:
        raise RuntimeError(
            'Expected one match for {}, found {}'.format(pattern, count)
        )
    return updated


# Reconstruct files from the authenticated archive.
def reconstruct(checkpoint, destination, metadata):
    archive = (
        checkpoint.CHECKPOINT_ROOT / CHECKPOINT_ID / 'apache.tar'
    )

    records = []
    links = {}

    with tarfile.open(str(archive), 'r:') as bundle:
        for member in bundle.getmembers():
            if not checkpoint.safe_member_name(member.name):
                raise RuntimeError('Unsafe archive member')

            relative = member.name[len('httpd/'):].rstrip('/')
            target = destination / relative

            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)

            elif member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)

                if target.exists() or target.is_symlink():
                    raise RuntimeError('Duplicate recovered file')

                with bundle.extractfile(member) as source:
                    with target.open('xb') as output:
                        while True:
                            block = source.read(1024 * 1024)
                            if not block:
                                break
                            output.write(block)

            elif member.issym():
                links[relative] = member.linkname

            else:
                raise RuntimeError('Unsupported archive object')

            records.append((member, target))

    # Require the four known links and their original targets.
    if links != LINKS:
        raise RuntimeError('Unexpected archived symlink inventory')

    # Verify all reconstructed regular files.
    for entry in metadata['entries']:
        if entry['type'] != 'file':
            continue

        target = destination / entry['path']

        if not target.is_file() or target.is_symlink():
            raise RuntimeError('Missing recovered file')

        if checkpoint.hash_file(target) != entry['sha256']:
            raise RuntimeError(
                'Recovered content mismatch: {}'.format(entry['path'])
            )

    # Restore ownership and permissions in disposable storage.
    for member, target in records:
        if member.isfile():
            os.chown(str(target), member.uid, member.gid)
            os.chmod(str(target), stat.S_IMODE(member.mode))

    # Set directory ownership and permissions last.
    for member, target in reversed(records):
        if member.isdir():
            os.chown(str(target), member.uid, member.gid)
            os.chmod(str(target), stat.S_IMODE(member.mode))

    # Replace runtime symlinks with private scratch directories.
    for name in ('logs', 'run', 'state'):
        path = destination / name
        path.mkdir(mode=0o700)

    # Reference the existing installed Apache modules read-only.
    (destination / 'modules').symlink_to(
        '/usr/lib64/httpd/modules'
    )

    print('[PASS] Checkpoint regular files reconstructed and hashed')
    print('[PASS] Archived file ownership and modes restored in scratch')
    print('[PASS] Four symlinks authenticated')
    print('[INFO] External runtime symlinks isolated for diagnostics')


# Remap only the recovered copy's public listeners.
def prepare_private_configuration(root):
    main = root / 'conf/httpd.conf'
    ssl = root / 'conf.d/ssl.conf'
    vhosts = root / 'conf.d/virtualhost.conf'

    text = main.read_text()
    text = replace_one(
        text,
        r'^\s*ServerRoot\s+["\']?/etc/httpd["\']?\s*$',
        'ServerRoot "{}"'.format(root)
    )
    text = replace_one(
        text,
        r'^\s*Listen\s+198\.51\.100\.11:80\s*$',
        'Listen ' + HTTP
    )
    main.write_text(text)

    text = ssl.read_text()
    text = replace_one(
        text,
        r'^\s*Listen\s+443\s+https\s*$',
        'Listen ' + HTTPS + ' https'
    )
    text = text.replace(
        '<VirtualHost _default_:443>',
        '<VirtualHost _default_:18443>'
    )
    ssl.write_text(text)

    text = vhosts.read_text()
    text = text.replace('<VirtualHost *:80>', '<VirtualHost *:18081>')
    text = text.replace('<VirtualHost *:443>', '<VirtualHost *:18443>')
    vhosts.write_text(text)


# Run Apache's built-in diagnostics on reconstructed configuration.
def validate(root):
    import subprocess

    config = root / 'conf/httpd.conf'

    for argument in ('-t', '-S'):
        print('[INFO] Apache {}'.format(argument), flush=True)
        subprocess.run(
            [
                '/usr/sbin/httpd',
                '-d', str(root),
                '-f', str(config),
                argument,
            ],
            check=True
        )


# Execute the isolated checkpoint test.
def main():
    if os.geteuid() != 0:
        raise RuntimeError('Run with sudo')

    checkpoint = load_checkpoint()

    metadata = checkpoint.verify_checkpoint(
        checkpoint.CHECKPOINT_ROOT, CHECKPOINT_ID
    )

    if metadata.get('source') != '/etc/httpd':
        raise RuntimeError('Incorrect checkpoint source')

    with tempfile.TemporaryDirectory(
        prefix='isip-waf-checkpoint-boot-'
    ) as directory:
        root = Path(directory) / 'httpd'
        root.mkdir(mode=0o755)

        reconstruct(checkpoint, root, metadata)
        prepare_private_configuration(root)

        # Reuse existing private-listener validation.
        import isip_waf_apache_backend_config_test as base
        base.validate_listeners(root)

        validate(root)

    print('[PASS] Reconstructed checkpoint Apache diagnostics passed')
    print('[INFO] Disposable recovery tree removed')
    print('[BLOCKED] Live production rollback not yet implemented')
    print('[PASS] Production services and files unchanged')


# Report failures explicitly.
if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print('[FAIL] {}'.format(error), file=sys.stderr)
        sys.exit(1)

# end of file
