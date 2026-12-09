#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: scripts/isip_waf_production_gate.py
#
# revision history:
# 20261111 (NE): introduce fail-closed production deployment gate.
#
# purpose:
# Verify the Apache-only checkpoint, frontend candidate, production
# service state and recovery prerequisites before permitting activation.
# This is a preflight only. It never changes production services.
#
#------------------------------------------------------------------------------

# Import standard libraries.
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

# Resolve the project without relying on the current directory.
PROJECT = Path(__file__).resolve().parent.parent
SCRIPTS = PROJECT / 'scripts'

# Identify the currently validated frontend candidate.
CANDIDATE = (
    PROJECT / 'staging/production-cutover/frontend-candidate-0005'
)

# Identify the existing protected recovery registry.
REGISTRY = Path('/var/lib/isip-waf/deployments/state.json')

# Identify the original Apache configuration.
APACHE = Path('/etc/httpd')

# Record safety requirements that are not yet implemented.
REQUIRED_IMPLEMENTATIONS = (
    'Executable Apache-only restoration',
    'Crash-safe deployment transaction',
    'Automatic failed-activation recovery',
    'Production service health verification',
    'Approved backend isolation and application policy',
)


# Print an explicit check result.
def report(kind, message):
    print('[{}] {}'.format(kind, message), flush=True)


# Stop when a mandatory check fails.
def require(condition, message):
    if not condition:
        raise RuntimeError(message)


# Import the existing checkpoint implementation.
def load_checkpoint():
    path = SCRIPTS / 'isip_waf_checkpoint.py'

    require(path.is_file() and not path.is_symlink(),
            'Checkpoint verifier unavailable')

    spec = importlib.util.spec_from_file_location(
        'isip_waf_gate_checkpoint', str(path)
    )

    require(spec is not None and spec.loader is not None,
            'Cannot load checkpoint verifier')

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    return module


# Run a command and require a successful result.
def checked_command(command, cwd=None):
    result = subprocess.run(
        command,
        cwd=str(cwd) if cwd else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        universal_newlines=True,
        timeout=45
    )

    require(result.returncode == 0,
            '{} failed: {}'.format(
                command[0], result.stdout[-1500:]
            ))

    return result.stdout.strip()


# Execute the production readiness gate.
def main():
    require(os.geteuid() == 0, 'Run with sudo')

    report('INFO', 'ISIP WAF production readiness gate')

    # Read the existing root-protected deployment registry.
    require(REGISTRY.is_file() and not REGISTRY.is_symlink(),
            'Recovery registry missing')

    # Use the registry's own authenticated reader.
    registry_script = SCRIPTS / 'isip_waf_recovery_targets.py'
    spec = importlib.util.spec_from_file_location(
        'isip_waf_gate_registry', str(registry_script)
    )

    registry_module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(registry_module)

    state = registry_module.read_state()

    require(state is not None, 'Recovery state unavailable')
    require(state['active_mode'] == 'apache-only',
            'Unexpected current deployment mode')

    report('PASS', 'Registered current mode: apache-only')

    # Verify the original protected Apache checkpoint.
    checkpoint = load_checkpoint()

    metadata = checkpoint.verify_checkpoint(
        checkpoint.CHECKPOINT_ROOT,
        state['apache_checkpoint']
    )

    require(metadata.get('source') == str(APACHE),
            'Checkpoint belongs to another server path')

    report('PASS', 'Original Apache checkpoint authenticated')

    # Confirm the checkpoint's current safety classification.
    require(metadata.get('restorable') is False,
            'Unexpected checkpoint recovery classification')

    report('INFO', 'Checkpoint is not marked production-restorable')

    # Authenticate all generated frontend candidate files.
    require(CANDIDATE.is_dir() and not CANDIDATE.is_symlink(),
            'Frontend candidate missing or linked')

    checked_command(
        ['/usr/bin/sha256sum', '-c', 'SHA256SUMS'],
        cwd=CANDIDATE
    )

    report('PASS', 'Candidate 0005 file integrity verified')

    # Require the candidate's actual manifest.
    manifest = json.loads(
        (CANDIDATE / 'manifest.json').read_text()
    )

    require(manifest.get('named_https_hosts') == 15,
            'Unexpected HTTPS host inventory')

    report('PASS', '15 named HTTPS hosts inventoried')

    # Validate Nginx without starting it.
    checked_command([
        '/usr/sbin/nginx',
        '-t',
        '-c', str(CANDIDATE / 'nginx/nginx.conf'),
        '-p', str(CANDIDATE) + '/'
    ])

    report('PASS', 'Candidate Nginx syntax verified')

    # Verify that production Apache remains active.
    active = checked_command([
        '/usr/bin/systemctl', 'is-active', 'httpd.service'
    ])

    require(active == 'active', 'Production Apache is not active')

    report('PASS', 'Production Apache service active')

    # Verify Apache's current configuration.
    checked_command(['/usr/sbin/httpd', '-t'])

    report('PASS', 'Current Apache configuration syntax valid')

    # Do not authorize activation using a non-deployable candidate.
    report('BLOCKED', 'Candidate 0005 is still non-deployable')

    # Identify every missing production implementation.
    for requirement in REQUIRED_IMPLEMENTATIONS:
        report('BLOCKED', requirement)

    # Clearly distinguish valid prerequisites from deployability.
    report('INFO', 'No production configuration or service modified')

    return 2


# Report unexpected failures distinctly from unmet safety gates.
if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as error:
        report('FAIL', str(error))
        sys.exit(1)

# end of file
