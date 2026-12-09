#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: isip_waf/scripts/isip_waf_socket_stage.py
#
# revision history:
# 20261113 (NE): stage non-deployable DynamicUser/Unix-socket candidate.
#
# purpose: Clone an existing frontend draft into a new, non-deployable
# socket-based draft, without editing running services or protected releases.
#
# All changes are limited to a newly created candidate directory.
#
# Import only standard libraries.
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile

# Identify the repository relative to this helper.
ROOT = Path(__file__).resolve().parent.parent
STAGING = ROOT / 'staging' / 'production-cutover'
SOCKET = '/run/isip-waf-anubis/anubis.sock'
TCP_LINE = 'proxy_pass http://127.0.0.1:18924;'
UNIX_LINE = 'proxy_pass http://unix:' + SOCKET + ':;'
NAME = re.compile(r'frontend-candidate-[0-9]{4}\Z')
EXCLUDED = ('retired.example.test', 'www.retired.example.test')

# Compute reproducible file hashes.
def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

# Require a non-symlink candidate tree under the expected staging root.
def candidate(name, must_exist=True):
    if not NAME.fullmatch(name):
        raise ValueError('Invalid candidate identifier')
    if not STAGING.is_dir() or STAGING.is_symlink():
        raise ValueError('Staging root missing or linked')
    result = STAGING / name
    if result.is_symlink() or (must_exist and not result.is_dir()):
        raise ValueError('Missing or linked candidate: ' + name)
    if not must_exist and result.exists():
        raise ValueError('Refusing to overwrite existing candidate: ' + name)
    return result

# Refuse dangerous entries, including hidden links within the source tree.
def inspect_tree(path):
    for entry in path.rglob('*'):
        if entry.is_symlink() or not (entry.is_file() or entry.is_dir()):
            raise ValueError('Unexpected entry in candidate: ' + str(entry))

# Generate a draft unit file; never install it in systemd.
def unit_text():
    return '''# file: isip-waf-anubis.service.template
# revision history:
# 20261113 (NE): non-deployable DynamicUser Unix-socket service draft.
# purpose: REVIEW ONLY; do not install or enable before security review.
[Unit]
Description=ISIP Anubis WAF (unapproved staged template)
After=network.target

[Service]
Type=simple
DynamicUser=yes
User=isip-waf-anubis
Group=nginx
RuntimeDirectory=isip-waf-anubis
RuntimeDirectoryMode=0750
EnvironmentFile=/etc/isip-waf/anubis.env
ExecStart=/usr/bin/anubis
Restart=on-failure
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes

[Install]
WantedBy=multi-user.target
# end of file
'''

# Produce a versioned file-hash inventory for static verification.
def write_sums(path):
    paths = sorted(p for p in path.rglob('*') if p.is_file()
                   and p.name not in ('SHA256SUMS', 'nginx.pid',
                                      'nginx-access.log', 'nginx-error.log'))
    (path / 'SHA256SUMS').write_text(''.join('{}  {}\n'.format(
        digest(p), p.relative_to(path).as_posix()) for p in paths))

# Verify source, staged design and immutable tested draft separation.
def verify(name):
    root = candidate(name)
    inspect_tree(root)
    config = (root / 'nginx' / 'nginx.conf').read_text()
    env = (root / 'anubis' / 'anubis.env.template').read_text()
    manifest = json.loads((root / 'manifest.json').read_text())
    if manifest.get('status') != 'non-deployable' or manifest.get('production_activation_allowed') is not False:
        raise ValueError('Candidate fails closed incorrectly')
    if manifest.get('frontend_transport') != 'unix' or manifest.get('anubis_bind') != 'unix:' + SOCKET:
        raise ValueError('Candidate does not record Unix transport')
    if TCP_LINE in config or config.count(UNIX_LINE) != 13:
        raise ValueError('Expected exactly 13 HTTPS Unix proxy routes')
    if any(domain in config or domain in env for domain in EXCLUDED):
        raise ValueError('Sold-domain isolation failed')
    if 'BIND_NETWORK=unix' not in env or 'BIND=' + SOCKET not in env:
        raise ValueError('Anubis socket environment mismatch')
    if 'SOCKET_MODE=0660' not in env or 'TARGET_INSECURE_SKIP_VERIFY=false' not in env:
        raise ValueError('Security environment missing')
    if 'DynamicUser=yes' not in (root / 'systemd' / 'isip-waf-anubis.service.template').read_text():
        raise ValueError('DynamicUser service draft missing')
    expected = {}
    for line in (root / 'SHA256SUMS').read_text().splitlines():
        match = re.fullmatch(r'([0-9a-f]{64})  ([^\s]+)', line)
        if not match or match.group(2) in expected:
            raise ValueError('Invalid or duplicated checksums')
        rel = Path(match.group(2))
        if rel.is_absolute() or '..' in rel.parts:
            raise ValueError('Unsafe checksum path')
        expected[match.group(2)] = match.group(1)
    actual = {p.relative_to(root).as_posix(): digest(p) for p in root.rglob('*')
              if p.is_file() and p.name not in ('SHA256SUMS', 'nginx.pid',
                                               'nginx-access.log', 'nginx-error.log')}
    if expected != actual:
        raise ValueError('Checksum mismatch or missing staged files')
    print('[PASS] Unix-socket candidate draft integrity: ' + str(root))
    print('[BLOCKED] systemd service not installed; real DynamicUser and Unix routing untested')

# Clone and stage strictly within an entirely new draft directory.
def stage(source, target):
    origin = candidate(source)
    dest = candidate(target, must_exist=False)
    inspect_tree(origin)
    config = (origin / 'nginx' / 'nginx.conf').read_text()
    env = (origin / 'anubis' / 'anubis.env.template').read_text()
    manifest = json.loads((origin / 'manifest.json').read_text())
    if config.count(TCP_LINE) != 13 or UNIX_LINE in config:
        raise ValueError('Source must have exactly 13 original Anubis TCP proxy routes')
    if env.count('BIND=127.0.0.1:18924') != 1:
        raise ValueError('Unexpected source Anubis environment')
    if manifest.get('status') != 'non-deployable':
        raise ValueError('Source candidate must be non-deployable')
    if any(domain in config or domain in env for domain in EXCLUDED):
        raise ValueError('Sold domain found in source')
    # Create an all-or-nothing temporary directory on the same filesystem.
    temp = Path(tempfile.mkdtemp(prefix='.isip-socket-draft-', dir=str(STAGING)))
    try:
        shutil.copytree(str(origin), str(temp), dirs_exist_ok=True)
        # Remove temporary runtime artifacts from the new immutable draft.
        for name in ('nginx.pid', 'nginx-access.log', 'nginx-error.log'):
            (temp / name).unlink(missing_ok=True)
        (temp / 'nginx' / 'nginx.conf').write_text(config.replace(TCP_LINE, UNIX_LINE))
        socket_env = env.replace('BIND=127.0.0.1:18924',
                                 'BIND_NETWORK=unix\nBIND=' + SOCKET + '\nSOCKET_MODE=0660')
        (temp / 'anubis' / 'anubis.env.template').write_text(socket_env)
        (temp / 'systemd').mkdir(exist_ok=True)
        (temp / 'systemd' / 'isip-waf-anubis.service.template').write_text(unit_text())
        # Keep all unresolved deployment prerequisites explicit.
        manifest['status'] = 'non-deployable'
        manifest['production_activation_allowed'] = False
        manifest['frontend_transport'] = 'unix'
        manifest['anubis_bind'] = 'unix:' + SOCKET
        manifest['derived_from'] = source
        manifest['candidate_id'] = target
        manifest['socket_stage_status'] = 'configuration-draft-only'
        blockers = manifest.get('blockers', [])
        if not isinstance(blockers, list):
            blockers = []
        for value in ('Real systemd DynamicUser socket integration not exercised',
                      'Real Nginx to Anubis Unix socket integration not exercised',
                      'Production backend firewall, Fail2Ban, Anubis policies and application paths unverified',
                      'Shared public listeners and sold-domain preservation unresolved',
                      'Production cutover requires explicit supervisor authorization'):
            if value not in blockers:
                blockers.append(value)
        manifest['blockers'] = blockers
        (temp / 'manifest.json').write_text(json.dumps(manifest, indent=2, sort_keys=True) + '\n')
        write_sums(temp)
        # Make the final destination visible only after all generation succeeds.
        os.rename(str(temp), str(dest))
    finally:
        if temp.exists():
            shutil.rmtree(temp)
    print('[PASS] Created non-deployable socket draft: ' + str(dest))
    verify(target)

# Dispatch only the two documented local file operations.
def main():
    if len(sys.argv) == 4 and sys.argv[1] == 'stage':
        stage(sys.argv[2], sys.argv[3])
        return 0
    if len(sys.argv) == 3 and sys.argv[1] == 'verify':
        verify(sys.argv[2])
        return 0
    print('Usage: isip_waf_socket_stage.py stage <source> <new> | verify <candidate>', file=sys.stderr)
    return 2

# Convert errors into a nonzero outcome without affecting the host.
if __name__ == '__main__':
    try:
        sys.exit(main())
    except (ValueError, OSError, KeyError, json.JSONDecodeError) as error:
        print('[FAIL] ' + str(error), file=sys.stderr)
        sys.exit(1)

# end of file
