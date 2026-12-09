#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: scripts/isip_waf_live_adapter.py
#
# revision history:
# 20261113 (NE): Redirect protected HTTP and verify distinct cutover responses.
# 20261113 (NE): Recover interrupted cutovers at every recorded phase.
# 20261113 (NE): Require complete, hash-verified recovery material before live changes.
# 20261113 (NE): Fix public-IP probes, runtime Nginx staging, rollback, and
#                fail-closed cutover validation.
# 20261113 (NE): Add a gated, reversible host-service cutover adapter.
#
# purpose: Execute a real Apache-to-private, Anubis/Nginx-to-public transition
# only with an explicitly supplied, individually pinned host migration plan.
# The adapter records recoverable intent BEFORE every destructive operation.
# No production change is possible with the incomplete generated bundle alone.
# It never edits sold-domain virtual-host files, firewall rules, or Fail2Ban.
#-----------------------------------------------------------------------------

import argparse
import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile

PROJECT = Path(__file__).resolve().parent.parent
STATE = Path('/var/lib/isip-waf/live-cutover')
PLAN = Path('/etc/isip-waf/live-cutover-plan.json')
PROTECTED = ('publisher.example.test', 'www.research.example.test', 'research.example.test',
             'www.publisher.example.test', 'conference.example.test', 'images.example.test',
             'www.conference.example.test', 'www.images.example.test',
             'www.git.example.test', 'git.example.test',
             'data.example.test', 'www.data.example.test', 'admin.example.test')
EXCLUDED = ('retired.example.test', 'www.retired.example.test')
ACTIVE_NGINX = Path('/etc/isip-waf/nginx.conf')
STAGED_NGINX = Path('/etc/isip-waf/nginx.next.conf')
STAGE_RECEIPT = Path('/etc/isip-waf/host-migration-stage-receipt.json')
ACTIVE_ANUBIS = Path('/etc/isip-waf/anubis.env')
BUNDLE_PATTERN = re.compile(r'cutover-[A-Za-z0-9_-]+\Z')

# Match every durable phase to the operations needed to recover it.
PRE_CHANGE_PHASES = ('preparing', 'backups_recorded', 'nginx_backup_recorded',
                     'recovery_material_verified')
LIVE_PHASES = ('apache_change_started', 'apache_private_started',
               'nginx_config_change_started', 'anubis_started', 'nginx_started',
               'committed', 'recovery_required')


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def time_now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def no_links(path):
    for item in (path,) + tuple(path.parents):
        if item.is_symlink():
            raise ValueError('Symlink prohibited: {}'.format(item))


def safe_read(path):
    no_links(path)
    return path.read_bytes()


def atomic_write(path, content, mode):
    no_links(path)
    fd, temporary = tempfile.mkstemp(prefix='.isip-live-', dir=str(path.parent))
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, str(path))
        directory = os.open(str(path.parent), os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0))
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def journal_write(path, record):
    atomic_write(path, (json.dumps(record, sort_keys=True, indent=2) + '\n').encode(), 0o600)


def journal_read(path):
    if not path.exists():
        return None
    no_links(path)
    if stat.S_IMODE(path.stat().st_mode) != 0o600:
        raise ValueError('Insecure journal permissions')
    return json.loads(path.read_text())


def call(*args):
    return subprocess.run(list(args), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          universal_newlines=True, timeout=90, check=False)


def checked(*args):
    result = call(*args)
    if result.returncode:
        raise RuntimeError('Command failed: {}\n{}'.format(' '.join(args), result.stdout[-3000:]))
    return result.stdout


def render_frontend(staged, public_ip):
    # Replace the exact HTTP fallback while preserving the staged HTTPS vhosts.
    marker = '    # Reject unknown TLS hostnames pending default-host review.'
    first, separator, tls = staged.partition(marker)
    if not separator or first.count('proxy_pass http://127.0.0.1:80;') != 1:
        raise ValueError('Unexpected staged HTTP layout')
    start = first.index('    # Preserve all existing Apache HTTP virtual hosts.')
    prefix = first[:start]
    names = ' '.join(PROTECTED)
    return (prefix + '    server {\n'
            '        listen %s:80 default_server;\n'
            '        server_name _;\n'
            '        return 404;\n'
            '    }\n\n'
            '    server {\n'
            '        listen %s:80;\n'
            '        server_name %s;\n'
            '        return 308 https://$host$request_uri;\n'
            '    }\n\n' % (public_ip, public_ip, names) + separator + tls)


def apache_probes(probes):
    # Preserve the journal format used by existing Apache-only rollback.
    return [dict(probe, expected_status=probe['apache_status']) for probe in probes]


def valid_plan(bundle):
    if not BUNDLE_PATTERN.fullmatch(bundle):
        raise ValueError('Unsafe bundle identifier')
    if not PLAN.is_file() or PLAN.is_symlink():
        raise ValueError('Missing approved /etc/isip-waf/live-cutover-plan.json')
    if stat.S_IMODE(PLAN.stat().st_mode) & 0o022:
        raise ValueError('Production plan is group/world writable')
    plan = json.loads(safe_read(PLAN))
    if plan.get('schema') != 'isip-waf-host-handoff-v1' or plan.get('bundle') != bundle:
        raise ValueError('Wrong plan version or bundle identity')
    if plan.get('authorization') != 'APPROVED_FOR_LIVE_CHANGE':
        raise ValueError('Live authorization missing')
    if not plan.get('approved_by') or not re.fullmatch(r'[A-Za-z0-9_-]{4,64}', str(plan.get('approved_change_id', ''))):
        raise ValueError('Named change authorization or safe change ID is missing')
    if sorted(plan.get('protected_hosts', [])) != sorted(PROTECTED):
        raise ValueError('Protected host inventory mismatch')
    if sorted(plan.get('excluded_hosts', [])) != sorted(EXCLUDED):
        raise ValueError('Sold-domain exclusions mismatch')
    if plan.get('sold_domain_config_policy') != 'NEVER_MODIFY':
        raise ValueError('Sold-domain configuration protection missing')
    if plan.get('migration') != 'host-migration-0008':
        raise ValueError('Wrong pinned Apache migration ID')
    public_ip = plan.get('public_ip')
    if public_ip != '198.51.100.11':
        raise ValueError('Approved public listener IP is missing or changed')
    if plan.get('sold_domain_public_behavior') != 'EXPLICITLY_ACCEPTED_NONWAF_ROUTING_CHANGE':
        raise ValueError('Sold-host public listener consequence has not been explicitly accepted')
    if plan.get('apache_service') != 'httpd':
        raise ValueError('Unexpected Apache service')
    if plan.get('nginx_service') != 'isip-waf-nginx' or plan.get('anubis_service') != 'isip-waf-anubis':
        raise ValueError('Unexpected WAF services')
    if plan.get('backend_access_controls_verified') is not True or not plan.get('application_approval_record'):
        raise ValueError('Backend access or application acceptance evidence missing')
    changes = plan.get('apache_changes', [])
    if not changes or len(changes) > 10:
        raise ValueError('Explicit Apache migration files required')
    expected_apache = {'/etc/httpd/conf/httpd.conf', '/etc/httpd/conf.d/ssl.conf'}
    if {entry.get('live') for entry in changes} != expected_apache:
        raise ValueError('Only the two verified Apache listener files may change')
    seen = set()
    for change in changes:
        source = Path(change['live'])
        staged = Path(change['private_replacement'])
        if source in seen:
            raise ValueError('Duplicate Apache migration path')
        seen.add(source)
        if not str(source).startswith('/etc/httpd/') or not source.is_file():
            raise ValueError('Apache live migration file must be under /etc/httpd')
        if staged == source or not staged.is_file() or not str(staged).startswith('/etc/isip-waf/apache/'):
            raise ValueError('Stage Apache private replacements under /etc/isip-waf/apache/')
        if not re.fullmatch('[a-f0-9]{64}', change['original_sha256']):
            raise ValueError('Invalid original pin')
        if digest(source) != change['original_sha256'] or digest(staged) != change['replacement_sha256']:
            raise ValueError('Apache input changed since approval')
        old = safe_read(source).lower()
        new = safe_read(staged).lower()
        if any(host.encode() in old or host.encode() in new for host in EXCLUDED):
            raise ValueError('Refusing to edit Apache file containing a sold-domain vhost')
        if b'listen' not in old or b'listen' not in new:
            raise ValueError('Apache change does not appear to contain listener directives')
    # The staged Nginx file is the ONLY approved replacement of installed
    # /etc/isip-waf/nginx.conf, and its integrity must be pinned in the plan.
    receipt = json.loads(safe_read(STAGE_RECEIPT))
    if receipt.get('migration') != 'host-migration-0008':
        raise ValueError('Migration staging receipt missing or mismatched')
    if not STAGED_NGINX.is_file() or STAGED_NGINX.is_symlink():
        raise ValueError('Pinned next Nginx file missing')
    if digest(STAGED_NGINX) != receipt.get('staged_sha256', {}).get(str(STAGED_NGINX)):
        raise ValueError('Staged Nginx differs from staging receipt')
    if plan.get('nginx_next_sha256') != digest(STAGED_NGINX):
        raise ValueError('Approved Nginx replacement checksum is missing or changed')
    nginx_text = safe_read(STAGED_NGINX).decode('utf-8')
    if any(domain in nginx_text for domain in EXCLUDED):
        raise ValueError('Sold hosts must remain excluded from Nginx')
    if not all('server_name ' + host + ';' in nginx_text for host in PROTECTED):
        raise ValueError('Staged Nginx host scope incomplete')
    if not re.search(r'listen\s+198\.51\.100\.11:443\s+ssl', nginx_text):
        raise ValueError('Nginx does not target public TLS listener')
    if re.search(r'listen\s+(?:\*|0\.0\.0\.0):443', nginx_text):
        raise ValueError('Wildcard TLS listener not allowed')
    # Pin the exact rendered frontend independently of the original stage receipt.
    rendered = render_frontend(nginx_text, public_ip).encode('utf-8')
    if plan.get('nginx_frontend_sha256') != hashlib.sha256(rendered).hexdigest():
        raise ValueError('Approved rendered frontend checksum is missing or changed')
    # Final secrets, policy and service requirements must be operator-supplied.
    env_text = safe_read(ACTIVE_ANUBIS).decode('utf-8') if ACTIVE_ANUBIS.is_file() else ''
    if 'TARGET=https://127.0.0.1:443' not in env_text or 'TARGET_INSECURE_SKIP_VERIFY=false' not in env_text:
        raise ValueError('Anubis runtime TLS target or verification unapproved')
    if 'REDIRECT_DOMAINS=' not in env_text or 'REDIRECT_DOMAINS=\n' in env_text:
        raise ValueError('REDIRECT_DOMAINS missing from active Anubis env')
    probes = plan.get('healthchecks', [])
    if sorted(x.get('hostname', '') for x in probes) != sorted(PROTECTED):
        raise ValueError('Exactly one approved HTTPS probe per protected host required')
    for probe in probes:
        if probe.get('path', '/') != '/':
            raise ValueError('Root probe required for each protected host')
        if probe.get('scheme') != 'https' or type(probe.get('expected_status')) is not int or not (100 <= probe['expected_status'] <= 599):
            raise ValueError('Invalid HTTPS health contract')
        if type(probe.get('apache_status')) is not int or not (100 <= probe['apache_status'] <= 599):
            raise ValueError('Missing or invalid Apache baseline status')
    # Verify that the files installed by Patch 2 have not changed.
    sys.path.insert(0, str(PROJECT / 'scripts'))
    import isip_waf_install_cutover
    isip_waf_install_cutover.validate_bundle(bundle)
    receipt = Path('/etc/isip-waf/install-receipt.json')
    if not receipt.is_file():
        raise ValueError('Patch 2 installation receipt missing')
    data = json.loads(receipt.read_text())
    if data.get('bundle') != bundle:
        raise ValueError('Installed bundle mismatch')
    for path, checksum in data.get('installed_sha256', {}).items():
        if digest(Path(path)) != checksum:
            raise ValueError('Installed unit/config hash differs: ' + path)
    env_path = Path('/etc/isip-waf/anubis.env')
    no_links(env_path)
    if not env_path.is_file():
        raise ValueError('Approved active Anubis env not installed')
    if stat.S_IMODE(env_path.stat().st_mode) != 0o600:
        raise ValueError('Active Anubis env must be mode 0600')
    if not env_path.stat().st_mode & stat.S_IRUSR:
        raise ValueError('Anubis env unreadable')
    # A live operation is never authorized by populating the draft plan alone.
    # Its approval record must be supplied separately by the responsible operator.
    if not plan.get('authorization_record_path'):
        raise ValueError('Separate cutover authorization record missing')
    approval = Path(plan['authorization_record_path'])
    if not approval.is_absolute() or not str(approval).startswith('/etc/isip-waf/approvals/'):
        raise ValueError('Authorization evidence must be in protected approval directory')
    auth = json.loads(safe_read(approval))
    if auth.get('approved_change_id') != plan['approved_change_id'] or auth.get('bundle') != bundle:
        raise ValueError('Cutover authorization evidence does not match change')
    if auth.get('authorization') != 'APPROVED_FOR_LIVE_CHANGE' or not auth.get('approved_by'):
        raise ValueError('Authorization evidence missing signoff')
    return plan


def probe_all(probes, public_ip):
    for item in probes:
        host = item['hostname']
        # Prefer local TLS/SNI verification without touching public DNS.
        url = 'https://{}{}'.format(host, item.get('path', '/'))
        response = checked('curl', '--compressed', '--noproxy', '*', '--silent', '--show-error', '--max-time', '10',
                           '--resolve', '{}:443:{}'.format(host, public_ip),
                           '--output', '/dev/null', '--write-out', '%{http_code}', url)
        if response.strip() != str(item['expected_status']):
            raise RuntimeError('Health probe {} expected {}, observed {}'.format(
                host, item['expected_status'], response.strip()))


def locked_state():
    no_links(STATE)
    STATE.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(str(STATE), 0o700)
    handle = os.open(str(STATE / '.lock'), os.O_CREAT | os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    return handle


def journal_step(record, value):
    record['phase'] = value
    record['updated_at'] = time_now()
    journal_write(STATE / 'current.json', record)



def verify_recovery_material(record):
    # A successful backup means exactly two Apache originals and one Nginx
    # original, all present, regular, non-symlinked, and hash-pinned.
    apache = record.get('apache_changes', [])
    if len(apache) != 2:
        raise ValueError('Recovery requires exactly two Apache backups')
    if {item.get('live') for item in apache} != {
            '/etc/httpd/conf/httpd.conf', '/etc/httpd/conf.d/ssl.conf'}:
        raise ValueError('Apache backup inventory is incomplete or unexpected')
    nginx = record.get('nginx_original')
    if not isinstance(nginx, dict):
        raise ValueError('Recovery requires a complete original Nginx backup')
    entries = apache + [nginx]
    for entry in entries:
        backup = Path(entry['backup'])
        no_links(backup)
        if not backup.is_file() or backup.is_symlink():
            raise ValueError('Missing or unsafe recovery backup: {}'.format(backup))
        if not re.fullmatch('[a-f0-9]{64}', entry['original_sha256']):
            raise ValueError('Invalid recovery backup digest')
        if digest(backup) != entry['original_sha256']:
            raise ValueError('Recovery backup digest mismatch: {}'.format(backup))
        if not isinstance(entry.get('mode'), int) or not 0 <= entry['mode'] <= 0o777:
            raise ValueError('Invalid recovery restoration mode')
    return True


def restore(record):
    # Never stop services or write live files if backups cannot be verified.
    try:
        verify_recovery_material(record)
    except (OSError, KeyError, ValueError) as exc:
        return ['Recovery material invalid; host services left unchanged: {}'.format(exc)]
    errors = []
    # Stop the dedicated services first; leave any unrelated nginx service alone.
    for service in ('isip-waf-nginx', 'isip-waf-anubis'):
        try:
            result = call('systemctl', 'stop', service)
        except (OSError, subprocess.TimeoutExpired) as exc:
            errors.append('Failed to stop {}: {}'.format(service, exc))
            continue
        if result.returncode:
            errors.append('Failed to stop {}: {}'.format(service, result.stdout[-500:]))
    # Restore the exact installed pre-cutover Nginx configuration too.
    # Preserve it even when the deployment never reached Nginx startup.
    nginx_original = record.get('nginx_original')
    if nginx_original:
        try:
            original = safe_read(Path(nginx_original['backup']))
            if hashlib.sha256(original).hexdigest() != nginx_original['original_sha256']:
                raise RuntimeError('Original Nginx backup hash mismatch')
            atomic_write(ACTIVE_NGINX, original, nginx_original['mode'])
        except (OSError, ValueError, RuntimeError) as exc:
            errors.append('Nginx restore: ' + str(exc))
    # Restore all original Apache configuration files from persistent copies.
    for change in record['apache_changes']:
        live = Path(change['live'])
        backup = Path(change['backup'])
        try:
            content = safe_read(backup)
            if hashlib.sha256(content).hexdigest() != change['original_sha256']:
                raise RuntimeError('Recovery backup checksum changed')
            atomic_write(live, content, int(change['mode']))
        except (OSError, ValueError, RuntimeError) as exc:
            errors.append(str(exc))
    if not errors:
        try:
            checked('/usr/sbin/httpd', '-t')
            checked('systemctl', 'restart', 'httpd')
            checked('systemctl', 'is-active', '--quiet', 'httpd')
            if record.get('preflight_probes') and record.get('public_ip'):
                probe_all(record['preflight_probes'], record['public_ip'])
        except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
            errors.append(str(exc))
    return errors


def activate(bundle):
    if os.geteuid() != 0:
        raise ValueError('Requires root')
    lock = locked_state()
    try:
        # Validate pinned inputs while holding the live transaction lock.
        plan = valid_plan(bundle)
        journal = STATE / 'current.json'
        old = journal_read(journal)
        if old is not None and old.get('phase') not in ('rolled_back', 'recovered'):
            raise ValueError('An activation or recovery transaction already exists')
        checked('systemctl', 'is-active', '--quiet', 'httpd')
        # Refuse cutover if standalone WAF services were already running.
        for service in ('isip-waf-nginx', 'isip-waf-anubis'):
            if call('systemctl', 'is-active', '--quiet', service).returncode == 0:
                raise ValueError('Dedicated WAF service unexpectedly already active')
        # Validate the replacement rather than the original, installed Nginx file.
        frontend = render_frontend(safe_read(STAGED_NGINX).decode('utf-8'), plan['public_ip']).encode('utf-8')
        if hashlib.sha256(frontend).hexdigest() != plan['nginx_frontend_sha256']:
            raise ValueError('Rendered frontend changed after plan validation')
        # systemd normally creates this directory only when starting Nginx.
        checked('/usr/bin/install', '-d', '-o', 'root', '-g', 'root',
                '-m', '0755', '/run/isip-waf-nginx')
        with tempfile.NamedTemporaryFile(prefix='frontend-', dir=str(STATE)) as candidate:
            candidate.write(frontend)
            candidate.flush()
            checked('/usr/sbin/nginx', '-t', '-c', candidate.name)
        checked('/usr/sbin/httpd', '-t')
        # Compare currently served Apache hosts before making any changes.
        #
        baseline = apache_probes(plan['healthchecks'])
        probe_all(baseline, plan['public_ip'])
        record = {'schema': 'isip-waf-executable-cutover-v1', 'bundle': bundle,
                  'phase': 'preparing', 'created_at': time_now(), 'apache_changes': [],
                  'approved_change_id': plan['approved_change_id'],
                  'public_ip': plan['public_ip'], 'preflight_probes': baseline}
        # Preserve prior recovery copies and allow another attempt under the same change.
        backup_dir = Path(tempfile.mkdtemp(prefix='backup-' + plan['approved_change_id'] + '-',
                                           dir=str(STATE)))
        journal_write(journal, record)
        try:
            for idx, item in enumerate(plan['apache_changes']):
                source = Path(item['live'])
                original = safe_read(source)
                backup = backup_dir / ('apache-original-{}'.format(idx))
                atomic_write(backup, original, 0o600)
                record['apache_changes'].append({'live': str(source), 'backup': str(backup),
                                                  'mode': stat.S_IMODE(source.stat().st_mode),
                                                  'original_sha256': digest(source)})
                journal_step(record, 'backups_recorded')
            # Preserve the installed Nginx file and pin the pre-cutover state.
            nginx_backup = backup_dir / 'nginx-original'
            atomic_write(nginx_backup, safe_read(ACTIVE_NGINX), 0o600)
            record['nginx_original'] = {
                'backup': str(nginx_backup), 'original_sha256': digest(ACTIVE_NGINX),
                'mode': stat.S_IMODE(ACTIVE_NGINX.stat().st_mode)}
            verify_recovery_material(record)
            journal_step(record, 'recovery_material_verified')
            # Record intent before replacing even the first live Apache file.
            journal_step(record, 'apache_change_started')
            for item in plan['apache_changes']:
                source = Path(item['live'])
                atomic_write(source, safe_read(Path(item['private_replacement'])),
                             stat.S_IMODE(source.stat().st_mode))
            checked('/usr/sbin/httpd', '-t')
            checked('systemctl', 'restart', 'httpd')
            checked('systemctl', 'is-active', '--quiet', 'httpd')
            journal_step(record, 'apache_private_started')
            # Install the pinned candidate config before starting Nginx.
            journal_step(record, 'nginx_config_change_started')
            atomic_write(ACTIVE_NGINX, frontend,
                         stat.S_IMODE(ACTIVE_NGINX.stat().st_mode))
            checked('/usr/sbin/nginx', '-t', '-c', str(ACTIVE_NGINX))
            checked('systemctl', 'daemon-reload')
            checked('systemctl', 'start', 'isip-waf-anubis')
            checked('systemctl', 'is-active', '--quiet', 'isip-waf-anubis')
            # Require socket access and challenge delivery before public startup.
            import subprocess as readiness_subprocess
            import time as readiness_time
            readiness_deadline = readiness_time.monotonic() + 30
            readiness_last = 'No readiness response'
            while True:
                readiness_result = readiness_subprocess.run(
                    ['/usr/sbin/runuser', '-u', 'nginx', '--',
                     '/usr/bin/curl', '--noproxy', '*',
                     '--unix-socket', '/run/isip-waf-anubis/anubis.sock',
                     '--connect-timeout', '1', '--max-time', '2',
                     '-sS', '-o', '/dev/null', '-w', '%{http_code}',
                     '-H', 'X-Forwarded-Proto: https',
                     '-H', 'X-Real-IP: 127.0.0.1',
                     '-H', 'X-Forwarded-For: 127.0.0.1',
                     'http://publisher.example.test/'],
                    stdout=readiness_subprocess.PIPE,
                    stderr=readiness_subprocess.PIPE,
                    universal_newlines=True, timeout=4)
                if (readiness_result.returncode == 0 and
                        readiness_result.stdout.strip() == '429'):
                    break
                readiness_last = 'exit={} HTTP={} {}'.format(
                    readiness_result.returncode,
                    readiness_result.stdout.strip(),
                    readiness_result.stderr.strip())
                if readiness_time.monotonic() >= readiness_deadline:
                    raise RuntimeError('Anubis readiness failed: ' + readiness_last)
                readiness_time.sleep(0.25)
            journal_step(record, 'anubis_started')
            checked('systemctl', 'start', 'isip-waf-nginx')
            checked('systemctl', 'is-active', '--quiet', 'isip-waf-nginx')
            journal_step(record, 'nginx_started')
            probe_all(plan['healthchecks'], plan['public_ip'])
            journal_step(record, 'committed')
            print('[PASS] Real cutover activated and verified: {}'.format(bundle))
        except BaseException as exc:
            # If no live file was touched, do not stop or restart any services.
            # Interrupted backup preparation is resolved by retaining the
            # unchanged Apache-only runtime and closing the transaction.
            if record.get('phase') in PRE_CHANGE_PHASES:
                journal_step(record, 'recovered')
                raise RuntimeError('Backup preparation failed before host changes: {}'.format(exc))
            journal_step(record, 'recovery_required')
            failures = restore(record)
            journal_step(record, 'recovered' if not failures else 'recovery_required')
            if failures:
                raise RuntimeError('Cutover failed; RECOVERY INCOMPLETE: {}'.format('; '.join(failures)))
            raise RuntimeError('Cutover failed; Apache-only restored: {}'.format(exc))
    finally:
        os.close(lock)


def rollback():
    if os.geteuid() != 0:
        raise ValueError('Requires root')
    lock = locked_state()
    try:
        record = journal_read(STATE / 'current.json')
        phase = record.get('phase') if record else None
        # Close interrupted backup preparation without service operations.
        if phase in PRE_CHANGE_PHASES:
            journal_step(record, 'recovered')
            print('[PASS] Closed interrupted cutover preparation before live changes')
            return
        if phase not in LIVE_PHASES:
            raise ValueError('No eligible live activation transaction to restore')
        journal_step(record, 'recovery_required')
        failures = restore(record)
        journal_step(record, 'rolled_back' if not failures else 'recovery_required')
        if failures:
            raise RuntimeError('Apache-only recovery requires intervention: {}'.format('; '.join(failures)))
        print('[PASS] Apache/Nginx configuration restored and Apache-only health probes verified')
        print('[LIMITATION] Sold-domain external DNS and user workflows require independent verification')
    finally:
        os.close(lock)


def main():
    parser = argparse.ArgumentParser(description='Guarded real WAF service-switch adapter')
    parser.add_argument('operation', choices=('activate', 'rollback', 'check', 'render-frontend'))
    parser.add_argument('bundle', nargs='?')
    args = parser.parse_args()
    if args.operation == 'render-frontend':
        # Render the receipt-pinned stage file for inspection and private rehearsal.
        receipt = json.loads(safe_read(STAGE_RECEIPT))
        staged = safe_read(STAGED_NGINX)
        if hashlib.sha256(staged).hexdigest() != receipt['staged_sha256'][str(STAGED_NGINX)]:
            raise ValueError('Staged Nginx differs from staging receipt')
        sys.stdout.write(render_frontend(staged.decode('utf-8'), '198.51.100.11'))
    elif args.operation == 'check':
        valid_plan(args.bundle)
        print('[PASS] Pinned live migration plan and installed bundle verified')
    elif args.operation == 'activate':
        activate(args.bundle)
    else:
        rollback()


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, RuntimeError, KeyError, json.JSONDecodeError, subprocess.TimeoutExpired) as exc:
        print('[BLOCKED] {}'.format(exc), file=sys.stderr)
        sys.exit(2)

# end of file
