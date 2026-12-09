#!/usr/bin/env python
# Public reference export: identifiers and deployment pins normalized.
#
# file: isip_waf/scripts/isip_waf_inspect_production.py
#
# revision history:
# 20261106 (NE): add machine-readable evidence, release verification, and diagnostics.
# 20261106 (NE): initial read-only production compatibility inspection.
#
# Collect metadata about live listeners, service states, Apache virtual hosts,
# and an independently verified WAF release. Never modify production services.
# An optional JSON report is written only within the project's staging tree.
#------------------------------------------------------------------------------

# import standard libraries
#
import argparse
import datetime
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

# derive paths from the installed script location
#
ROOT = Path(__file__).resolve().parent.parent
RELEASES = ROOT / 'releases'
VERIFIER = ROOT / 'scripts' / 'isip_waf_release_verify.sh'
REPORTS = ROOT / 'staging' / 'production-inspection'

# define required deployment gates
#
GATES = (
    'Virtual-host and route parity',
    'TLS certificate and private-key accessibility',
    'Anubis runtime configuration and credential handling',
    'End-to-end proxy behavior',
    'Downloads, APIs, and scripted client compatibility',
    'Audited privileged deployment mechanism',
    'Previous-release rollback rehearsal',
    'Apache-only recovery rehearsal',
    'Supervisor-approved maintenance authorization',
)

# execute a fixed command without shell interpretation
#
def run_command(arguments):
    if not shutil.which(arguments[0]):
        return {'ok': False, 'reason': 'executable unavailable', 'code': None,
                'stdout': '', 'stderr': ''}
    try:
        result = subprocess.run(arguments, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, universal_newlines=True,
                                timeout=10, check=False)
    except subprocess.TimeoutExpired:
        return {'ok': False, 'reason': 'command timed out', 'code': None,
                'stdout': '', 'stderr': ''}
    except OSError:
        return {'ok': False, 'reason': 'command execution failed', 'code': None,
                'stdout': '', 'stderr': ''}
    return {'ok': result.returncode == 0, 'reason': '', 'code': result.returncode,
            'stdout': result.stdout, 'stderr': result.stderr}

# recognize a likely Apache diagnostic without exposing raw configuration
#
def apache_error_category(output):
    message = (output.get('stderr', '') + '\n' + output.get('stdout', '')).lower()
    if 'permission denied' in message or 'could not open' in message:
        return 'permission or file-access restriction'
    if 'syntax error' in message or 'invalid command' in message:
        return 'configuration parsing error'
    if 'no such file' in message or 'not found' in message:
        return 'missing dependency or configuration file'
    if 'address already in use' in message:
        return 'listener or configuration conflict'
    return 'unclassified command failure; inspect locally with apachectl -S'

# append a report item and print only its safe summary
#
def record(report, category, level, message, details=None):
    entry = {'level': level, 'message': message}
    if details is not None:
        entry['details'] = details
    report['sections'][category].append(entry)
    print('[{}] {}'.format(level.upper(), message))

# inspect listening sockets without claiming their owners
#
def inspect_listeners(report):
    print('\nPUBLIC-PORT LISTENERS\n----------------------------------------')
    result = run_command(['ss', '-H', '-lnt'])
    if not result['ok']:
        record(report, 'listeners', 'unknown', 'TCP listener inventory unavailable.',
               {'reason': result['reason'] or 'nonzero exit', 'exit_code': result['code']})
        return
    addresses = {'80': [], '443': []}
    for line in result['stdout'].splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        address = parts[3]
        for port in addresses:
            if address.endswith(':' + port):
                addresses[port].append(address)
    for port in ('80', '443'):
        values = addresses[port]
        record(report, 'listeners', 'observed',
               'TCP port {}: {} listener address(es).'.format(port, len(values)),
               {'port': int(port), 'listener_count': len(values)})
    record(report, 'listeners', 'unknown',
           'Socket ownership and production virtual-host routing are not established.')

# inspect both the systemd load state and service activity
#
def inspect_services(report):
    print('\nSERVICE UNITS\n----------------------------------------')
    for unit in ('httpd.service', 'nginx.service',
                 'maintainer3@example.test'):
        result = run_command(['systemctl', 'show', '--no-pager',
                              '--property=LoadState,ActiveState,SubState', unit])
        values = {}
        for line in result['stdout'].splitlines():
            key, separator, value = line.partition('=')
            if separator and key in ('LoadState', 'ActiveState', 'SubState'):
                values[key] = value.strip()
        active = values.get('ActiveState', '')
        loaded = values.get('LoadState', '')
        if result['ok'] and active in ('active', 'inactive', 'failed',
                                       'activating', 'deactivating'):
            record(report, 'services', 'observed',
                   '{}: {} (load: {}).'.format(unit, active, loaded or 'unknown'),
                   {'unit': unit, 'active_state': active,
                    'load_state': loaded, 'sub_state': values.get('SubState', '')})
        else:
            record(report, 'services', 'unknown',
                   '{}: service status unavailable.'.format(unit),
                   {'unit': unit, 'exit_code': result['code'],
                    'reason': result['reason'] or 'unrecognized service state'})
    record(report, 'services', 'unknown',
           'Unit state does not establish ownership of listeners or manual processes.')

# inspect Apache metadata; do not print stderr or raw virtual-host names
#
def inspect_apache(report):
    print('\nAPACHE VIRTUAL HOSTS\n----------------------------------------')
    binary = shutil.which('apachectl') or shutil.which('httpd')
    if not binary:
        record(report, 'apache', 'unknown', 'Apache inspection executable unavailable.')
        return
    result = run_command([binary, '-S'])
    if not result['ok']:
        category = (apache_error_category(result) if result['code'] is not None
                    else result['reason'])
        record(report, 'apache', 'unknown',
               'Apache -S could not complete: {}.'.format(category),
               {'exit_code': result['code'], 'reason_category': category})
        return
    # Some Apache versions emit -S diagnostics on stderr even on success.
    # Count only conventional namevhost rows and avoid inferring full parity.
    combined = result['stdout'] + '\n' + result['stderr']
    count = len(re.findall(r'^\s*port\s+\d+\s+namevhost\s+', combined,
                           flags=re.MULTILINE))
    record(report, 'apache', 'observed',
           'Apache -S completed; {} namevhost rows recognized.'.format(count),
           {'recognized_namevhost_rows': count})
    record(report, 'apache', 'unknown',
           'Namevhost row count does not certify full host, route, or TLS parity.')

# verify the release using the authoritative existing verifier
#
def inspect_release(report, release_id):
    print('\nRELEASE COMPATIBILITY\n----------------------------------------')
    base = RELEASES / release_id
    manifest_path = base / 'manifest.json'
    if base.is_symlink() or not base.is_dir() or manifest_path.is_symlink() or not manifest_path.is_file():
        record(report, 'release', 'blocked', 'Release directory or manifest missing/linked.')
        return
    try:
        metadata = json.loads(manifest_path.read_text())
    except (OSError, ValueError):
        record(report, 'release', 'blocked', 'Release manifest unreadable or invalid.')
        return
    if not isinstance(metadata, dict):
        record(report, 'release', 'blocked', 'Release manifest is not an object.')
        return
    if metadata.get('schema') != 'isip-waf-release-v1' or metadata.get('release_id') != release_id:
        record(report, 'release', 'blocked', 'Release metadata identity/schema mismatch.')
        return
    status = metadata.get('status')
    record(report, 'release', 'observed',
           'Release {} status: {}.'.format(release_id, status),
           {'release_id': release_id, 'status': status,
            'candidate': metadata.get('candidate')})
    if not VERIFIER.is_file() or VERIFIER.is_symlink():
        record(report, 'release', 'blocked', 'Trusted release verifier unavailable.')
    else:
        result = run_command(['bash', str(VERIFIER), release_id])
        if result['ok']:
            record(report, 'release', 'observed',
                   'Independent release integrity verification passed.',
                   {'verification_exit_code': 0})
        else:
            record(report, 'release', 'blocked',
                   'Independent release integrity verification failed.',
                   {'verification_exit_code': result['code'],
                    'reason': result['reason'] or 'verifier refused release'})
    if status != 'non-deployable':
        record(report, 'release', 'blocked',
               'Unexpected release status; inspection never grants deployability.')
    else:
        record(report, 'release', 'blocked',
               'Release is explicitly non-deployable.')
    dependencies = metadata.get('unresolved_dependencies')
    if not isinstance(dependencies, list) or not dependencies:
        record(report, 'release', 'blocked', 'Release dependency inventory unavailable.')
    else:
        for item in dependencies:
            if isinstance(item, str) and item.strip():
                record(report, 'release', 'blocked', 'Unresolved: ' + item)
            else:
                record(report, 'release', 'blocked', 'Malformed release dependency entry.')

# preserve explicit unverified requirements instead of assuming readiness
#
def inspect_gates(report):
    print('\nPRODUCTION CERTIFICATION GATES\n----------------------------------------')
    for gate in GATES:
        record(report, 'gates', 'unknown', 'Not certified: ' + gate)

# write an optional local evidence document without following symlinks
#
def write_report(report, release_id):
    stage = ROOT / 'staging'
    if not stage.is_dir() or stage.is_symlink() or REPORTS.is_symlink():
        raise ValueError('unsafe or missing staging directory')
    REPORTS.mkdir(mode=0o700, exist_ok=True)
    target = REPORTS / (release_id + '.json')
    if target.is_symlink() or (target.exists() and not target.is_file()):
        raise ValueError('unsafe report destination')
    handle = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', dir=str(REPORTS),
                                         prefix='.inspection-', delete=False) as output:
            handle = Path(output.name)
            json.dump(report, output, indent=2, sort_keys=True)
            output.write('\n')
        os.chmod(str(handle), 0o600)
        os.replace(str(handle), str(target))
        handle = None
    finally:
        if handle is not None and handle.exists():
            handle.unlink()
    return target

# execute a read-only inspection, with optional staging-only evidence output
#
def main():
    parser = argparse.ArgumentParser(description='Read-only WAF production compatibility inventory')
    parser.add_argument('release_id', nargs='?', default='release-0001')
    parser.add_argument('--write-json', action='store_true',
                        help='write a private JSON report under staging/production-inspection')
    args = parser.parse_args()
    if os.geteuid() == 0:
        print('[ERROR] Run as the unprivileged WAF project user.', file=sys.stderr)
        return 1
    if not re.fullmatch(r'release-[A-Za-z0-9_-]+', args.release_id):
        print('[ERROR] Invalid release identifier.', file=sys.stderr)
        return 1
    report = {
        'schema': 'isip-waf-production-inspection-v1',
        'release_id': args.release_id,
        'generated_at_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'result': 'blocked',
        'read_only_system_inspection': True,
        'production_activation_authorized': False,
        'sections': {'listeners': [], 'services': [], 'apache': [], 'release': [], 'gates': []},
    }
    print('\nISIP WAFctl PRODUCTION COMPATIBILITY\n----------------------------------------')
    print('[INFO] No service or production configuration changes will be made.')
    inspect_listeners(report)
    inspect_services(report)
    inspect_apache(report)
    inspect_release(report, args.release_id)
    inspect_gates(report)
    entries = [entry for section in report['sections'].values() for entry in section]
    report['summary'] = {
        'blocker_entries': sum(item['level'] == 'blocked' for item in entries),
        'unverified_entries': sum(item['level'] == 'unknown' for item in entries),
        'observed_entries': sum(item['level'] == 'observed' for item in entries),
    }
    print('\nPRODUCTION COMPATIBILITY SUMMARY\n----------------------------------------')
    print('Deployment blocker entries: {}'.format(report['summary']['blocker_entries']))
    print('Unverified entries: {}'.format(report['summary']['unverified_entries']))
    if args.write_json:
        try:
            destination = write_report(report, args.release_id)
        except (OSError, ValueError) as error:
            print('[ERROR] Could not store staging evidence: {}.'.format(type(error).__name__),
                  file=sys.stderr)
            return 1
        print('[INFO] Private JSON evidence: {}'.format(destination))
    print('[BLOCKED] Production activation is not authorized.')
    return 2

# main entry point
#
if __name__ == '__main__':
    sys.exit(main())

# end of file
