#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: scripts/isip_waf_prepare_active_anubis.py
#
# revision history:
# 20261113 (NE): Add fail-closed preparation for DynamicUser Anubis runtime configuration.
#
# purpose: Install a dedicated Anubis environment, reviewed policy, signing key,
#          service-only key bootstrap and systemd drop-in. Installation does not
#          start or enable WAF services, edit Apache or change public listeners.
#          The operator supplies the policy; this tool never approves a policy.
#------------------------------------------------------------------------------

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

CONFIG_ROOT = Path('/etc/isip-waf')
UNIT_ROOT = Path('/etc/systemd/system/isip-waf-anubis.service.d')
BOOTSTRAP = Path('/usr/local/libexec/isip-waf-stage-anubis-key.py')
UNIT = Path('/etc/systemd/system/isip-waf-anubis.service')
ENV = CONFIG_ROOT / 'anubis.env'
POLICY = CONFIG_ROOT / 'anubis-policy.yaml'
KEY = CONFIG_ROOT / 'anubis-signing.hex'
DROPIN = UNIT_ROOT / '10-isip-signing.conf'
RECEIPT = CONFIG_ROOT / 'anubis-runtime-receipt.json'
SOCKET = '/run/isip-waf-anubis/anubis.sock'
RUNTIME_KEY = '/run/isip-waf-anubis/signing.hex'
HOSTS = (
    'publisher.example.test', 'www.research.example.test', 'research.example.test',
    'www.publisher.example.test', 'conference.example.test', 'images.example.test',
    'www.conference.example.test', 'www.images.example.test',
    'www.git.example.test', 'git.example.test', 'data.example.test',
    'www.data.example.test', 'admin.example.test',
)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def safe_source(path):
    # Reject symlinks and nonregular policy inputs.
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode):
        raise ValueError('Policy source must be a regular file')
    if metadata.st_mode & 0o022:
        raise ValueError('Policy source is group/world writable')
    content = path.read_bytes()
    if len(content) == 0 or len(content) > 65536:
        raise ValueError('Policy source must be nonempty and no larger than 64KiB')
    if b'\x00' in content:
        raise ValueError('Policy source contains a null byte')
    return content


def check_unit():
    # Check the systemd unit already installed by the prior patch.
    if not UNIT.is_file() or UNIT.is_symlink():
        raise ValueError('Dedicated Anubis unit is missing')
    text = UNIT.read_text()
    for token in ('DynamicUser=yes', 'User=isipwaf', 'Group=nginx',
                  'RuntimeDirectory=isip-waf-anubis',
                  'EnvironmentFile=/etc/isip-waf/anubis.env',
                  'ExecStart=/usr/bin/anubis'):
        if token not in text:
            raise ValueError('Installed unit is missing required property: ' + token)
    if not CONFIG_ROOT.is_dir() or CONFIG_ROOT.is_symlink():
        raise ValueError('Expected protected /etc/isip-waf directory missing')


def render_env():
    # Configure the final loopback TLS target and exact WAF socket identity.
    entries = (
        'BIND_NETWORK=unix',
        'BIND=' + SOCKET,
        'SOCKET_MODE=0660',
        'TARGET=https://127.0.0.1:443',
        'TARGET_SNI=auto',
        'TARGET_INSECURE_SKIP_VERIFY=false',
        'POLICY_FNAME=/run/isip-waf-anubis/policy.yaml',
        'ED25519_PRIVATE_KEY_HEX_FILE=' + RUNTIME_KEY,
        'REDIRECT_DOMAINS=' + ','.join(HOSTS),
        'METRICS_BIND=127.0.0.1:0',
    )
    return ('# file: /etc/isip-waf/anubis.env\n'
            '# purpose: Approved deployment inputs still require runtime verification.\n'
            + '\n'.join(entries) + '\n# end of file\n').encode()


def render_dropin():
    # A root-only preparatory process copies the signing key for the allocated UID.
    return ('# file: /etc/systemd/system/isip-waf-anubis.service.d/10-isip-signing.conf\n'
            '# purpose: Provision dynamic-user private signing key at service startup.\n'
            '[Service]\n'
            'ExecStartPre=+/usr/bin/python3 ' + str(BOOTSTRAP) + '\n'
            '# end of file\n').encode()


def render_bootstrap():
    # Keep bootstrap as an independently checkable, fixed-program source file.
    return BOOTSTRAP_SOURCE.encode()


BOOTSTRAP_SOURCE = '''#!/usr/bin/env python3
#
# file: /usr/local/libexec/isip-waf-stage-anubis-key.py
#
# revision history:
# 20261113 (NE): Add dedicated DynamicUser runtime key provisioning.
#
# purpose: Copy one root-readable secret to a systemd-controlled runtime
#          directory, exclusively readable by the allocated dynamic user.
#------------------------------------------------------------------------------

import os
from pathlib import Path
import grp
import re
import stat
import sys

SOURCE = Path('/etc/isip-waf/anubis-signing.hex')
POLICY = Path('/etc/isip-waf/anubis-policy.yaml')
DEST = Path('/run/isip-waf-anubis')
NAME = 'signing.hex'


def main():
    # Require root and reject altered or missing signing-key source files.
    if os.geteuid() != 0:
        raise ValueError('Key provisioning requires root')
    metadata = SOURCE.lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0:
        raise ValueError('Signing-key source must be root-owned and regular')
    if stat.S_IMODE(metadata.st_mode) != 0o600:
        raise ValueError('Signing-key source must have mode 0600')
    key = SOURCE.read_bytes()
    if not re.fullmatch(rb'[0-9a-fA-F]{64}\\n?', key):
        raise ValueError('Signing-key source has invalid key format')
    policy_info = POLICY.lstat()
    if not stat.S_ISREG(policy_info.st_mode) or policy_info.st_uid != 0:
        raise ValueError('Anubis policy source must be root-owned and regular')
    policy = POLICY.read_bytes()
    if not policy or len(policy) > 65536:
        raise ValueError('Anubis policy source missing or too large')

    # Open the systemd-managed runtime directory without following links.
    descriptor = os.open(str(DEST), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        # Require a non-root owner and the configured nginx group and mode.
        directory = os.fstat(descriptor)
        if (directory.st_uid == 0 or directory.st_gid != grp.getgrnam('nginx').gr_gid
                or stat.S_IMODE(directory.st_mode) != 0o750):
            raise ValueError('Unexpected Anubis runtime directory owner or mode')

        # Install key and policy privately inside the systemd runtime directory.
        for filename, contents, mode in ((NAME, key, 0o600), ('policy.yaml', policy, 0o600)):
            pending = '.{}.pending.{}'.format(filename, os.getpid())
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
            handle = os.open(pending, flags, mode, dir_fd=descriptor)
            try:
                os.fchown(handle, directory.st_uid, directory.st_gid)
                os.fchmod(handle, mode)
                with os.fdopen(handle, 'wb') as stream:
                    stream.write(contents)
                    stream.flush()
                    os.fsync(stream.fileno())
                handle = -1
                os.replace(pending, filename, src_dir_fd=descriptor, dst_dir_fd=descriptor)
                os.fsync(descriptor)
            finally:
                if handle >= 0:
                    os.close(handle)
                try:
                    os.unlink(pending, dir_fd=descriptor)
                except FileNotFoundError:
                    pass
    finally:
        os.close(descriptor)


if __name__ == '__main__':
    try:
        main()
    except (OSError, KeyError, ValueError) as exc:
        sys.exit('[FAIL] ' + str(exc))

# end of file
'''


def output_inventory(policy):
    # Build deterministic contents; the signing key is never written to stdout.
    return {
        ENV: (render_env(), 0o600),
        POLICY: (policy, 0o644),
        BOOTSTRAP: (render_bootstrap(), 0o700),
        DROPIN: (render_dropin(), 0o644),
    }


def require_absent(inventory):
    # Never overwrite existing active environment or credential files.
    for path in list(inventory) + [KEY, RECEIPT]:
        if path.exists() or path.is_symlink():
            raise ValueError('Refusing to overwrite existing host file: ' + str(path))
        for ancestor in path.parents:
            if ancestor.is_symlink():
                raise ValueError('Symlink in destination parent chain: ' + str(ancestor))
    for directory in (UNIT_ROOT, BOOTSTRAP.parent):
        if directory.exists() and not directory.is_dir():
            raise ValueError('Invalid installation directory: ' + str(directory))


def create_exclusive(path, data, mode):
    # Write new host files without following symlinks or replacing any target.
    descriptor = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), mode)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(str(path), mode)
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def receipt_bytes(inventory, key):
    # Record content hashes without publishing the private signing key.
    record = {
        'schema': 'isip-waf-anubis-runtime-v1',
        'service': 'isip-waf-anubis.service',
        'installed_sha256': {str(path): digest(data) for path, (data, _) in inventory.items()},
        'key_sha256': digest(key),
        'runtime_tested': False,
        'production_approved': False,
    }
    return (json.dumps(record, indent=2, sort_keys=True) + '\n').encode()


def install(policy, apply):
    # Demand installed service identity and explicit operator-selected policy.
    check_unit()
    policy_data = safe_source(policy)
    inventory = output_inventory(policy_data)
    require_absent(inventory)
    for path, (_, mode) in inventory.items():
        print('[PLAN] {} (mode {:04o})'.format(path, mode))
    print('[PLAN] {} (mode 0600; generated cryptographically)'.format(KEY))
    print('[PLAN] {} (mode 0600; non-deployable receipt)'.format(RECEIPT))
    if not apply:
        print('[BLOCKED] Preview only; no host files or services changed')
        return
    if os.geteuid() != 0:
        raise ValueError('Installation requires root')

    # Track newly created files and directories for cleanup on partial failure.
    created = []
    directories = []
    try:
        for directory in (UNIT_ROOT, BOOTSTRAP.parent):
            if not directory.exists():
                directory.mkdir(mode=0o755, parents=False)
                directories.append(directory)
        signing_key = os.urandom(32).hex().encode() + b'\n'
        create_exclusive(KEY, signing_key, 0o600)
        created.append(KEY)
        for path, (data, mode) in inventory.items():
            create_exclusive(path, data, mode)
            created.append(path)
        create_exclusive(RECEIPT, receipt_bytes(inventory, signing_key), 0o600)
        created.append(RECEIPT)
        result = subprocess.run(['systemctl', 'daemon-reload'], stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, universal_newlines=True)
        if result.returncode:
            raise ValueError('systemd reload failed: ' + result.stderr[-1200:])
        verify()
        print('[PASS] Anubis active environment and DynamicUser private-key drop-in installed')
        print('[BLOCKED] Services not started, production policy not approved by this installer')
    except BaseException:
        for path in reversed(created):
            try:
                path.unlink()
            except OSError:
                pass
        for directory in reversed(directories):
            try:
                directory.rmdir()
            except OSError:
                pass
        raise


def verify():
    # Compare installed files and permission modes with the private receipt.
    check_unit()
    if not RECEIPT.is_file() or RECEIPT.is_symlink():
        raise ValueError('Anubis install receipt not found')
    record = json.loads(RECEIPT.read_text())
    if record.get('schema') != 'isip-waf-anubis-runtime-v1':
        raise ValueError('Wrong Anubis receipt schema')
    expected = record.get('installed_sha256', {})
    if set(expected) != set(str(path) for path in (ENV, POLICY, BOOTSTRAP, DROPIN)):
        raise ValueError('Unexpected runtime receipt file set')
    for path, mode in ((ENV, 0o600), (POLICY, 0o644), (BOOTSTRAP, 0o700), (DROPIN, 0o644), (KEY, 0o600)):
        metadata = path.lstat()
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0:
            raise ValueError('Missing or non-root-owned installed file: ' + str(path))
        if stat.S_IMODE(metadata.st_mode) != mode:
            raise ValueError('Wrong host file mode: ' + str(path))
        hash_value = record.get('key_sha256') if path == KEY else expected[str(path)]
        if digest(path.read_bytes()) != hash_value:
            raise ValueError('Host file checksum mismatch: ' + str(path))
    print('[PASS] Dedicated Anubis environment, policy, key and unit drop-in verified')
    print('[BLOCKED] No process test or production authorization implied')


# Display only installed policy content and its fingerprint.
#
def show():
    # Require the same root-owned regular policy expected by verification.
    #
    metadata = POLICY.lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0:
        raise ValueError('Installed policy must be root-owned and regular')
    content = safe_source(POLICY)

    # Label the installed copy explicitly because a running process may differ.
    #
    print('Installed policy: ' + str(POLICY))
    print('SHA256: ' + digest(content))
    print(content.decode('utf-8'), end='')



def main():
    parser = argparse.ArgumentParser(description='Install verified dedicated Anubis DynamicUser runtime inputs')
    sub = parser.add_subparsers(dest='command')
    prepare = sub.add_parser('install')
    prepare.add_argument('--policy', type=Path, required=True)
    prepare.add_argument('--apply', action='store_true')
    sub.add_parser('verify')
    sub.add_parser('show')
    args = parser.parse_args()
    if args.command is None:
        parser.error('a subcommand is required')
    if args.command == 'install':
        install(args.policy, args.apply)
    elif args.command == 'show':
        show()
    else:
        verify()


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        sys.exit('[FAIL] ' + str(exc))

# end of file
