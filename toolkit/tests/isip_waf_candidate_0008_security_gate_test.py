#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: tests/isip_waf_candidate_0008_security_gate_test.py
#
# revision history:
# 20261113 (NE): initial fail-closed Unix-socket and namespace security regression gate.
#
# purpose: Run the previously verified candidate-0008 DynamicUser Unix-socket
#          Apache-TLS rehearsal and candidate-0006 namespace Fail2Ban/ACL rehearsal.
#          Save independently hashed evidence for each test, without claiming
#          that they ran in one common network namespace.
#
# safety: Does not write production configuration, start production services,
#         or install host firewall rules. Requires root because each of the
#         established tests needs controlled service identities and namespaces.
#         The existing child tests retain responsibility for their cleanup.
#
# Import standard library components.
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

# Resolve the project root from the installed test path.
ROOT = Path(__file__).resolve().parents[1]

# Define the existing, tested integration scripts and their required evidence.
CASES = (
    (
        'dynamicuser_unix_apache_tls',
        'isip_waf_candidate_0008_apache_tls_test.py',
        (
            '[PASS] Candidate 0008 integrity and 13 protected socket routes verified',
            '[PASS] nginx accessed real DynamicUser Anubis and reached Apache TLS',
            '[PASS] apache denied by real Anubis socket permissions',
            '[PASS] 13/13 verified Apache TLS response comparisons',
            '[PASS] Transient Anubis stop:',
            '[INFO] Disposable Apache stopped',
            '[INFO] Disposable Nginx stopped',
        ),
    ),
    (
        'private_namespace_fail2ban_backend_acl',
        'isip_waf_candidate_0006_runtime_test.py',
        (
            '[PASS] 26/26 isolated full-chain vs Apache response comparisons',
            '[PASS] Backend TLS restricted to disposable Anubis UID',
            '[PASS] Private Fail2Ban automatically banned attacker',
            '[PASS] Banned client denied TCP; benign client still reaches WAF',
            '[PASS] Fail2Ban unban removed rule and restored HTTPS',
            '[PASS] Production Fail2Ban MainPID unchanged',
            '[PASS] Production Apache MainPID unchanged',
        ),
    ),
)

# Read the exact running PID through systemd's read-only interface.
def main_pid(unit):
    # Query without changing the service state.
    result = subprocess.run(
        ['systemctl', 'show', unit, '-p', 'MainPID', '--value'],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        timeout=10,
    )
    # Refuse missing or malformed service state.
    if result.returncode != 0 or not re.fullmatch(r'\d+', result.stdout.strip()):
        raise RuntimeError('Cannot read protected service PID for {}'.format(unit))
    # Return the numeric process identifier, including zero for inactive services.
    return int(result.stdout.strip())

# Compute the hash of a real file without trusting a claimed digest.
def sha256(path):
    # Stream bytes to avoid loading large test logs into memory.
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(65536), b''):
            digest.update(chunk)
    return digest.hexdigest()

# Run the established test once and retain its exact console output.
def run_case(name, script_name, required, directory):
    # Require a regular, non-symlink source under the expected project tests folder.
    script = ROOT / 'tests' / script_name
    if not script.is_file() or script.is_symlink():
        raise RuntimeError('Missing or linked regression source: {}'.format(script))
    # Create a separate evidence log before invoking the test.
    logfile = directory / (name + '.log')
    # Run synchronously, never in the background.
    with logfile.open('wb') as output:
        try:
            result = subprocess.run(
                [sys.executable, '-u', str(script)],
                cwd=str(ROOT),
                stdout=output,
                stderr=subprocess.STDOUT,
                timeout=240,
            )
            code = result.returncode
        except subprocess.TimeoutExpired:
            # A timeout is a failure, not an approval to deploy.
            # The child is terminated by subprocess.run; inspect child cleanup.
            code = 124
    # Keep logs available even when a test fails.
    content = logfile.read_text(errors='replace')
    # Report exactly which expected checkpoints were absent.
    missing = [item for item in required if item not in content]
    # Preserve each regression source identity in the results.
    status = ('PASS' if code == 0 and not missing and '[FAIL]' not in content
              else 'FAIL')
    # Print concise status while keeping the full log for diagnostics.
    print('[{}] {} exit={} missing_markers={}'.format(
        status, name, code, len(missing)), flush=True)
    if status != 'PASS':
        # Display a bounded error excerpt without hiding the evidence file.
        print(content[-1800:], flush=True)
    # Build a machine-readable report with independently verified hashes.
    return {
        'name': name,
        'status': status,
        'exit_code': code,
        'missing_markers': missing,
        'source_path': str(script.relative_to(ROOT)),
        'source_sha256': sha256(script),
        'log_file': logfile.name,
        'log_sha256': sha256(logfile),
    }

# Start the gate only from an explicitly privileged terminal.
def main():
    # Verify that the script is running with administrative test permissions.
    if os.geteuid() != 0:
        print('[BLOCKED] Run this disposable regression gate with sudo')
        return 2
    # Do not let a group or other user read raw evidence by default.
    os.umask(0o077)
    # Require a real project layout, not an arbitrary working directory.
    if not (ROOT / 'staging/production-cutover/frontend-candidate-0008').is_dir():
        print('[BLOCKED] Candidate 0008 directory not found')
        return 2
    # Identify production services before any child test starts.
    protected = ('httpd.service', 'fail2ban.service')
    before = {unit: main_pid(unit) for unit in protected}
    # Create uniquely named private evidence that cannot overwrite old runs.
    directory = Path(tempfile.mkdtemp(prefix='isip-waf-0008-security-', dir='/var/tmp'))
    print('[INFO] Evidence directory: {}'.format(directory), flush=True)
    reports = []
    failure = None
    # Attempt each case regardless of earlier failure for consolidated evidence.
    try:
        for name, script_name, required in CASES:
            try:
                reports.append(run_case(name, script_name, required, directory))
            except Exception as error:
                failure = str(error)
                print('[FAIL] {}: {}'.format(name, error), flush=True)
                # A missing source or launch error is not a test result.
                reports.append({'name': name, 'status': 'FAIL', 'error': str(error)})
    finally:
        # Check the live service state even after a failed test.
        after = {unit: main_pid(unit) for unit in protected}
    # Store evidence of unchanged service identities.
    unchanged = before == after
    report = {
        'schema': 'isip-waf-security-gate-v1',
        'timestamp_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'candidate': 'frontend-candidate-0008',
        'deployment_status': 'non-deployable',
        'scope': 'two separate disposable regressions; not one integrated enforcement environment',
        'production_service_pids_before': before,
        'production_service_pids_after': after,
        'protected_pids_unchanged': unchanged,
        'cases': reports,
        'remaining_blockers': [
            'Fail2Ban must be demonstrated against candidate-0008 Unix-socket frontend in one isolated environment',
            'Backend firewall ownership must be demonstrated with candidate-0008 DynamicUser in one isolated environment',
            'Production Anubis policies and application-path acceptance remain incomplete',
            'Live deployment and rollback are not authorized or implemented',
        ],
    }
    # Do not mark the gate passed unless all cases and PID checks pass.
    passed = (len(reports) == len(CASES) and
              all(item['status'] == 'PASS' for item in reports) and unchanged and
              failure is None)
    report['status'] = 'PASS' if passed else 'FAIL'
    # Write the report after all probes complete, including on test failure.
    result_path = directory / 'result.json'
    result_path.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print('[{}] Protected production service PIDs unchanged: {}'.format(
        'PASS' if unchanged else 'FAIL', unchanged), flush=True)
    print('[{}] Evidence: {}'.format(report['status'], result_path), flush=True)
    print('[LIMITATION] Fail2Ban and backend ACL are verified in a separate candidate-0006 namespace,')
    print('             NOT yet combined with candidate-0008 DynamicUser Unix routing.')
    return 0 if passed else 1

# Execute the local test driver with a bounded exit code.
if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        print('[FAIL] {}'.format(error))
        sys.exit(1)

# end of file
