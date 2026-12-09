#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: isip_waf/tests/isip_waf_listener_handoff_test.py
#
# revision history:
# 20261110 (NE): exercise isolated Apache/WAF listener handoff and rollback.
#
# purpose:
# Rehearse a genuine listener-ownership transition in a private network
# namespace: Apache-only -> Nginx -> Anubis -> Apache -> Apache-only.
# Use only disposable configuration, processes, firewall-independent loopback,
# and synthetic content. Never alter production service or firewall state.
#------------------------------------------------------------------------------

# Import standard libraries.
import http.client
import os
from pathlib import Path
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time

# Reuse the existing transaction journal implementation.
#
sys.path.insert(
    0,
    str(Path(__file__).resolve().parent.parent / 'scripts')
)

import isip_waf_transaction_journal as transactions


# Identify installed executables.
HTTPD = '/usr/sbin/httpd'
NGINX = '/usr/sbin/nginx'
ANUBIS = '/usr/bin/anubis'
IP = '/usr/sbin/ip'
UNSHARE = '/usr/bin/unshare'
MODULES = '/usr/lib64/httpd/modules'
MARKER = 'ISIP_WAF_HANDOFF_OK'


# Refuse failed assertions.
def require(condition, message):
    if not condition:
        raise RuntimeError(message)


# Report successful observations.
def report(message):
    print('[PASS] ' + message, flush=True)


# Allocate a disposable loopback port.
def port():
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        return listener.getsockname()[1]


# Issue a bounded HTTP request.
def request(destination, path='/probe.txt', spoof=False):
    connection = http.client.HTTPConnection(
        '127.0.0.1', destination, timeout=2
    )

    headers = {
        'Host': 'rehearsal.invalid',
        'Connection': 'close',
    }

    # Exercise the proxy with a forged client IP header.
    if spoof:
        headers['X-Forwarded-For'] = '203.0.113.45'

    try:
        connection.request('GET', path, headers=headers)
        response = connection.getresponse()
        return (
            response.status,
            response.read(4096).decode('utf-8', 'replace'),
        )
    finally:
        connection.close()


# Verify the release identity reported by the active frontend.
def verify_release(destination, expected):
    # Open a new request to the frontend listener.
    connection = http.client.HTTPConnection(
        '127.0.0.1', destination, timeout=3
    )

    try:
        # Request the synthetic backend resource.
        connection.request(
            'GET',
            '/probe.txt',
            headers={'Host': 'rehearsal.invalid'},
        )

        # Read both the proxy identity and backend response.
        response = connection.getresponse()
        observed = response.getheader('X-ISIP-Release')
        body = response.read(4096).decode('utf-8', 'replace')

        # Require the selected release and working backend.
        require(
            response.status == 200
            and observed == expected
            and MARKER in body,
            'Expected {}, observed {} with HTTP {}'.format(
                expected, observed, response.status
            ),
        )

    finally:
        # Close the disposable request.
        connection.close()


# Wait for a real HTTP response with the test marker.
def wait_http(destination, process, expected, attempts=50):
    for attempt in range(attempts):
        require(
            process.poll() is None,
            'Service exited during startup'
        )

        try:
            status, body = request(destination)

            if status == 200 and MARKER in body:
                return

        except (OSError, http.client.HTTPException):
            pass

        time.sleep(0.1)

    raise RuntimeError(
        'Expected {} response did not arrive'.format(expected)
    )


# Stop only a subprocess created by this test.
def stop(process, label):
    if process is None:
        return

    if process.poll() is None:
        process.terminate()

        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=3)

    report(label + ' stopped')


# Construct an independent Apache configuration.
def apache_config(work, listener):
    conf = work / ('httpd-{}.conf'.format(listener))

    text = '''ServerRoot "{work}"
ServerName rehearsal.invalid
Listen 127.0.0.1:{listener}
PidFile "{work}/httpd-{listener}.pid"
ErrorLog "{work}/httpd-{listener}.log"
LogLevel warn
LoadModule mpm_event_module "{modules}/mod_mpm_event.so"
LoadModule unixd_module "{modules}/mod_unixd.so"
LoadModule authz_core_module "{modules}/mod_authz_core.so"
User apache
Group apache
DocumentRoot "{work}/public"
<Directory "{work}/public">
    Require all granted
</Directory>
'''.format(
        work=work,
        listener=listener,
        modules=MODULES,
    )

    # Write only to the disposable workspace.
    conf.write_text(text)

    # Validate the independent Apache configuration.
    result = subprocess.run(
        [HTTPD, '-t', '-f', str(conf)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        universal_newlines=True,
        timeout=8,
    )

    require(
        result.returncode == 0,
        'Apache syntax: ' + result.stdout[-1000:],
    )

    return conf


# Construct the disposable Nginx frontend.
def nginx_config(work, listener, sock, version):
    conf = work / ('nginx-{}.conf'.format(version))

    text = '''user nginx;
worker_processes 1;
pid {work}/nginx.pid;
error_log {work}/nginx-error.log warn;
events {{ worker_connections 64; }}
http {{
    access_log off;
    client_body_temp_path {work}/client;
    proxy_temp_path {work}/proxy;
    fastcgi_temp_path {work}/fastcgi;
    uwsgi_temp_path {work}/uwsgi;
    scgi_temp_path {work}/scgi;

    server {{
        listen 127.0.0.1:{listener};
        server_name rehearsal.invalid;
        add_header X-ISIP-Release {version} always;

        location / {{
            proxy_pass http://unix:{sock}:;
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-Forwarded-Proto $scheme;
        }}
    }}
}}
'''.format(
        work=work,
        listener=listener,
        sock=sock,
        version=version,
    )

    # Write the disposable frontend configuration.
    conf.write_text(text)

    # Validate the actual installed Nginx binary.
    result = subprocess.run(
        [
            NGINX,
            '-t',
            '-c', str(conf),
            '-p', str(work) + '/',
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        universal_newlines=True,
        timeout=8,
    )

    require(
        result.returncode == 0,
        'Nginx syntax: ' + result.stdout[-1000:],
    )

    return conf


# Execute the full rehearsal inside a private network namespace.
def run_child():
    # Refuse to run the test inside the host network namespace.
    require(
        os.readlink('/proc/self/ns/net') !=
        os.readlink('/proc/1/ns/net'),
        'Refusing rehearsal outside isolated network namespace',
    )

    # Bring up only the namespace's independent loopback interface.
    subprocess.run(
        [IP, 'link', 'set', 'lo', 'up'],
        check=True,
        timeout=5,
    )

    # Restrict newly created files by default.
    os.umask(0o077)

    # Prepare one disposable workspace.
    with tempfile.TemporaryDirectory(
        prefix='isip-waf-handoff-'
    ) as scratch:

        work = Path(scratch)

        # Let Apache's unprivileged worker traverse these paths.
        work.chmod(0o755)

        # Initialize the transaction journal in private scratch storage.
        #
        journal_dir = work / 'transaction-journal'
        journal_dir.mkdir(mode=0o700)

        journal = transactions.Journal(journal_dir)
        journal.locked(journal.initialize)

        report('Disposable Apache-only transaction journal initialized')

        # Prepare synthetic website content.
        public = work / 'public'
        public.mkdir(mode=0o755)
        public.chmod(0o755)

        # Create the exact test resources.
        for name in ('probe.txt', 'robots.txt'):
            item = public / name
            item.write_text(MARKER + '\n')
            item.chmod(0o644)

        # Prepare disposable Nginx temporary directories.
        for name in (
            'client', 'proxy', 'fastcgi', 'uwsgi', 'scgi'
        ):
            (work / name).mkdir(mode=0o700)

        # Allocate private frontend and backend endpoints.
        front = port()
        backend = port()

        require(front != backend, 'Port collision')

        # Prepare two distinct Apache listener configurations.
        primary = apache_config(work, front)
        private = apache_config(work, backend)

        # Prepare the real Anubis Unix socket.
        sock = work / 'anubis.sock'

        # Prepare disposable Nginx.
        nginx_previous_conf = nginx_config(
            work, front, sock, 'release-A'
        )
        nginx_candidate_conf = nginx_config(
            work, front, sock, 'release-B'
        )

        # Create a narrowly scoped disposable Anubis policy.
        policy = work / 'policy.yaml'

        policy.write_text('''bots:
  - name: allowed-disposable-probe
    expression: 'path == "/probe.txt" || path == "/robots.txt"'
    action: ALLOW
  - name: challenge-everything-else
    expression: "true"
    action: CHALLENGE
    challenge:
      algorithm: fast
      difficulty: 2
status_codes:
  CHALLENGE: 429
''')

        # Configure Anubis with disposable endpoints only.
        environment = os.environ.copy()

        environment.update({
            'BIND_NETWORK': 'unix',
            'BIND': str(sock),
            'SOCKET_MODE': '0600',
            'TARGET': 'http://127.0.0.1:{}'.format(backend),
            'POLICY_FNAME': str(policy),
            'METRICS_BIND': '127.0.0.1:0',
        })

        # Track only the processes created by this test.
        primary_proc = None
        backend_proc = None
        nginx_proc = None
        anubis_proc = None

        # Keep service diagnostics in the disposable workspace.
        with (work / 'apache.out').open('wb') as a_log, \
                (work / 'backend.out').open('wb') as b_log, \
                (work / 'anubis.out').open('wb') as s_log, \
                (work / 'nginx.out').open('wb') as n_log:

            try:
                # Phase 1: Start Apache on the frontend listener.
                primary_proc = subprocess.Popen(
                    [HTTPD, '-X', '-f', str(primary)],
                    stdout=a_log,
                    stderr=subprocess.STDOUT,
                )

                # Verify the Apache-only baseline.
                wait_http(
                    front,
                    primary_proc,
                    'Apache-only baseline',
                )

                report(
                    'Apache-only owned disposable frontend listener '
                    'and served HTTP 200'
                )

                # Record WAF release-A activation before listener handoff.
                #
                journal.locked(
                    lambda: journal.begin('waf', 'release-A', 'checkpoint-test')
                )

                # Phase 2: Stop Apache to vacate the frontend listener.
                stop(primary_proc, 'Apache-only frontend')
                primary_proc = None

                # Start the separate Apache backend instance.
                backend_proc = subprocess.Popen(
                    [HTTPD, '-X', '-f', str(private)],
                    stdout=b_log,
                    stderr=subprocess.STDOUT,
                )

                # Verify private backend connectivity.
                wait_http(
                    backend,
                    backend_proc,
                    'private Apache backend',
                )

                report(
                    'Apache backend served HTTP 200 '
                    'on private loopback port'
                )

                # Start the installed Anubis binary.
                anubis_proc = subprocess.Popen(
                    [ANUBIS],
                    env=environment,
                    cwd=str(work),
                    stdout=s_log,
                    stderr=subprocess.STDOUT,
                )

                # Wait for Anubis to create its Unix socket.
                for attempt in range(60):
                    require(
                        anubis_proc.poll() is None,
                        'Anubis exited during startup',
                    )

                    if sock.exists():
                        break

                    time.sleep(0.1)

                # Verify the socket and its permissions.
                require(
                    sock.is_socket(),
                    'Anubis Unix socket was not created',
                )

                # Resolve the installed Nginx worker group.
                import grp
                import pwd

                # Require the expected system identities.
                nginx_user = pwd.getpwnam('nginx')
                nginx_group = grp.getgrnam('nginx')

                # Refuse unexpected socket ownership.
                require(
                    sock.stat().st_uid == os.geteuid()
                    and not sock.is_symlink(),
                    'Unexpected Anubis socket owner or type',
                )

                # Authorize only the Nginx group.
                os.chown(
                    str(sock),
                    -1,
                    nginx_group.gr_gid,
                )

                # Preserve owner access and grant Nginx group access.
                os.chmod(str(sock), 0o660)

                # Verify the final socket authorization.
                info = sock.stat()

                require(
                    stat.S_IMODE(info.st_mode) == 0o660
                    and info.st_gid == nginx_group.gr_gid,
                    'Anubis socket authorization incorrect',
                )

                print(
                    '[PASS] Anubis socket mode=0660 group=nginx',
                    flush=True,
                )

                # Phase 3: Start Nginx on the former Apache listener.
                nginx_proc = subprocess.Popen(
                    [
                        NGINX,
                        '-c', str(nginx_previous_conf),
                        '-p', str(work) + '/',
                        '-g', 'daemon off;',
                    ],
                    stdout=n_log,
                    stderr=subprocess.STDOUT,
                )

                # Verify the complete WAF request path.
                wait_http(
                    front,
                    nginx_proc,
                    'Nginx -> Anubis -> Apache',
                )

                report(
                    'Same listener now served '
                    'Nginx -> real Anubis -> Apache HTTP 200'
                )

                # Confirm the initially active WAF release.
                verify_release(front, 'release-A')

                # Commit only after actual release-A verification.
                #
                journal.locked(lambda: journal.commit(True))

                report(
                    'Initial WAF release-A verified through HTTP'
                )

                # Record candidate activation before replacing release-A.
                #
                journal.locked(
                    lambda: journal.begin('waf', 'release-B', 'checkpoint-test')
                )

                # Activate the candidate WAF frontend configuration.
                stop(nginx_proc, 'WAF release-A frontend')
                nginx_proc = None

                nginx_proc = subprocess.Popen(
                    [
                        NGINX,
                        '-c', str(nginx_candidate_conf),
                        '-p', str(work) + '/',
                        '-g', 'daemon off;',
                    ],
                    stdout=n_log,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                )

                # Require both the candidate identity and backend response.
                wait_http(
                    front, nginx_proc, 'WAF release-B'
                )

                verify_release(front, 'release-B')

                # Simulate abrupt candidate termination while pending.
                #
                if (
                    len(sys.argv) == 3
                    and sys.argv[2] == '--inject-candidate-crash'
                ):

                    # Confirm the candidate is currently serving requests.
                    #
                    require(
                        nginx_proc.poll() is None,
                        'Candidate exited before crash injection',
                    )

                    verify_release(front, 'release-B')

                    # Require the journal to remain uncommitted.
                    #
                    pending = journal.locked(journal.read)

                    require(
                        pending['phase'] == 'pending'
                        and pending['active_release'] == 'release-A'
                        and pending['pending']['target_release'] == 'release-B',
                        'Candidate transaction is not pending',
                    )

                    report('Candidate running with uncommitted transaction')

                    # Confirm the process owns its independent process group.
                    #
                    candidate_pid = nginx_proc.pid

                    require(
                        os.getpgid(candidate_pid) == candidate_pid,
                        'Candidate is not in an isolated process group',
                    )

                    # Abruptly terminate only the disposable candidate group.
                    #
                    os.killpg(candidate_pid, signal.SIGKILL)

                    # Require its master process to exit.
                    #
                    nginx_proc.wait(timeout=5)

                    require(
                        nginx_proc.returncode == -signal.SIGKILL,
                        'Candidate was not terminated by SIGKILL',
                    )

                    nginx_proc = None

                    report('Candidate Nginx terminated by SIGKILL')

                    # Wait for the disposable frontend socket to be released.
                    #
                    listener_released = False

                    for attempt in range(40):

                        # Check whether the listener is still reachable.
                        #
                        with socket.socket() as probe:
                            probe.settimeout(0.2)

                            result = probe.connect_ex(
                                ('127.0.0.1', front)
                            )

                        if result != 0:
                            listener_released = True
                            break

                        time.sleep(0.1)

                    require(
                        listener_released,
                        'Candidate frontend listener was not released',
                    )

                    report('Crashed candidate listener released')

                    # Simulate a fresh controller reopening durable state.
                    #
                    restarted = transactions.Journal(journal_dir)
                    observed = restarted.locked(restarted.read)

                    require(
                        observed['phase'] == 'pending'
                        and observed['active_release'] == 'release-A'
                        and observed['pending']['target_release'] == 'release-B',
                        'Pending transaction lost after candidate crash',
                    )

                    report('Pending transaction survived journal reopen')

                    # Block another activation while recovery is outstanding.
                    #
                    try:
                        restarted.locked(
                            lambda: restarted.begin(
                                'waf',
                                'release-C',
                                'checkpoint-test',
                            )
                        )
                    except RuntimeError:
                        report('New activation blocked during recovery')
                    else:
                        raise RuntimeError(
                            'Overlapping activation was accepted'
                        )

                    # Persist the requirement to recover.
                    #
                    restarted.locked(restarted.require_recovery)

                    # Confirm the recovery state survives another reopen.
                    #
                    recovery_controller = transactions.Journal(
                        journal_dir
                    )

                    recovery_state = recovery_controller.locked(
                        recovery_controller.read
                    )

                    require(
                        recovery_state['phase'] == 'recovery-required',
                        'Recovery-required journal state was lost',
                    )

                    report('Recovery-required state persisted')

                    # Restart the previously verified release.
                    #
                    nginx_proc = subprocess.Popen(
                        [
                            NGINX,
                            '-c', str(nginx_previous_conf),
                            '-p', str(work) + '/',
                            '-g', 'daemon off;',
                        ],
                        stdout=n_log,
                        stderr=subprocess.STDOUT,
                    )

                    # Verify the real HTTP response and release identity.
                    #
                    wait_http(
                        front,
                        nginx_proc,
                        'recovered release-A',
                    )

                    verify_release(front, 'release-A')

                    # Require supporting services to remain alive.
                    #
                    require(
                        backend_proc.poll() is None
                        and anubis_proc.poll() is None,
                        'Backend or Anubis failed during recovery',
                    )

                    report('Previous release-A restored and verified')

                    # Commit recovery after the external HTTP verification.
                    #
                    recovery_controller.locked(
                        lambda: recovery_controller.complete_recovery(True)
                    )

                    # Validate the final durable transaction state.
                    #
                    final_state = recovery_controller.locked(
                        recovery_controller.read
                    )

                    require(
                        final_state['phase'] == 'healthy'
                        and final_state['active_mode'] == 'waf'
                        and final_state['active_release'] == 'release-A'
                        and final_state['pending'] is None
                        and final_state['generation'] == 5,
                        'Crash recovery journal has unexpected state',
                    )

                    report('Candidate crash recovery committed')
                    report('Final previous release-A verified')

                    # Use the existing finally block for normal cleanup.
                    #
                    return

                # Deliberately reject candidate health when requested.
                #
                if (
                    len(sys.argv) == 3
                    and sys.argv[2] in ('--inject-candidate-failure', '--inject-candidate-crash')
                ):

                    # Require a genuine negative release-identity result.
                    #
                    try:
                        verify_release(front, 'release-injected-unhealthy')
                    except RuntimeError:
                        report('Injected candidate verification failure detected')
                    else:
                        raise RuntimeError(
                            'Candidate health injection did not fail'
                        )

                    # Confirm the interrupted candidate is not committed.
                    #
                    pending = journal.locked(journal.read)

                    require(
                        pending['phase'] == 'pending'
                        and pending['active_release'] == 'release-A'
                        and pending['pending']['target_release'] == 'release-B',
                        'Failed candidate unexpectedly committed',
                    )

                    report('Unverified candidate remains pending')

                    # Persist the recovery-required state before restoration.
                    #
                    journal.locked(journal.require_recovery)

                    # Reopen the journal to verify durable recovery intent.
                    #
                    restarted = transactions.Journal(journal_dir)
                    recovery_state = restarted.locked(restarted.read)

                    require(
                        recovery_state['phase'] == 'recovery-required',
                        'Recovery intent not preserved',
                    )

                    report('Recovery-required state survived journal reopen')

                    # Stop only the disposable candidate Nginx process.
                    #
                    stop(nginx_proc, 'Rejected candidate frontend')
                    nginx_proc = None

                    # Restart the previously verified WAF release.
                    #
                    nginx_proc = subprocess.Popen(
                        [
                            NGINX,
                            '-c', str(nginx_previous_conf),
                            '-p', str(work) + '/',
                            '-g', 'daemon off;',
                        ],
                        stdout=n_log,
                        stderr=subprocess.STDOUT,
                    )

                    # Require actual recovery of the previous release.
                    #
                    wait_http(
                        front,
                        nginx_proc,
                        'recovered WAF release-A',
                    )

                    verify_release(front, 'release-A')

                    require(
                        backend_proc.poll() is None
                        and anubis_proc.poll() is None,
                        'Backend or Anubis stopped during recovery',
                    )

                    report('Previous release-A restored after failure')

                    # Commit recovery only after real HTTP verification.
                    #
                    restarted.locked(
                        lambda: restarted.complete_recovery(True)
                    )

                    # Confirm that the failed candidate was never committed.
                    #
                    final_state = restarted.locked(restarted.read)

                    require(
                        final_state['phase'] == 'healthy'
                        and final_state['active_mode'] == 'waf'
                        and final_state['active_release'] == 'release-A'
                        and final_state['pending'] is None
                        and final_state['generation'] == 5,
                        'Failed candidate recovery journal invalid',
                    )

                    report('Failed candidate rejected and recovery committed')
                    report('Final active release-A verified')

                    # Existing finally block cleans up disposable processes.
                    #
                    return

                # Commit only after release-B responds correctly.
                #
                journal.locked(lambda: journal.commit(True))

                report(
                    'Candidate WAF release-B activated and verified'
                )

                # Record previous-release rollback before switching listeners.
                #
                journal.locked(
                    lambda: journal.begin('waf', 'release-A', 'checkpoint-test')
                )

                # Roll back from the candidate to the previous WAF.
                stop(nginx_proc, 'WAF release-B frontend')
                nginx_proc = None

                nginx_proc = subprocess.Popen(
                    [
                        NGINX,
                        '-c', str(nginx_previous_conf),
                        '-p', str(work) + '/',
                        '-g', 'daemon off;',
                    ],
                    stdout=n_log,
                    stderr=subprocess.STDOUT,
                )

                # Confirm that the actual previous release is active.
                wait_http(
                    front, nginx_proc, 'previous WAF release'
                )

                verify_release(front, 'release-A')

                # Commit verified restoration of the previous WAF release.
                #
                journal.locked(lambda: journal.commit(True))

                report(
                    'Rollback previous restored WAF release-A'
                )

                # Apache is still the running private backend.
                require(
                    backend_proc.poll() is None,
                    'Apache backend stopped during WAF rollback',
                )

                report(
                    'Previous-WAF rollback preserved Apache backend'
                )

                # Verify connectivity with a forged forwarding header.
                status, body = request(front, spoof=True)

                require(
                    status == 200 and MARKER in body,
                    'WAF proxy request with forged XFF failed',
                )

                report(
                    'WAF request with forged XFF completed; '
                    'sanitization is configured'
                )

                # Record Apache-only recovery before shutting down the WAF.
                #
                journal.locked(
                    lambda: journal.begin('apache-only', None, 'checkpoint-test')
                )

                # Phase 4: Stop the disposable WAF frontend.
                stop(nginx_proc, 'Disposable Nginx frontend')
                nginx_proc = None

                # Stop the disposable Anubis instance.
                stop(anubis_proc, 'Disposable Anubis')
                anubis_proc = None

                # Stop the private Apache backend.
                stop(backend_proc, 'Disposable Apache backend')
                backend_proc = None

                # Restart Apache on its original frontend listener.
                primary_proc = subprocess.Popen(
                    [HTTPD, '-X', '-f', str(primary)],
                    stdout=a_log,
                    stderr=subprocess.STDOUT,
                )

                # Verify Apache-only service recovery.
                wait_http(
                    front,
                    primary_proc,
                    'Apache-only rollback',
                )

                report(
                    'Rollback restored Apache ownership '
                    'of original disposable listener'
                )

                report(
                    'Apache-only returned HTTP 200 '
                    'after WAF shutdown'
                )

                report(
                    'Isolated service-switch '
                    'and rollback rehearsal passed'
                )

                # Commit only after Apache-only HTTP verification.
                #
                journal.locked(lambda: journal.commit(True))

                # Require a clean, completed transaction journal.
                #
                final_state = journal.locked(journal.read)

                require(
                    final_state['phase'] == 'healthy'
                    and final_state['active_mode'] == 'apache-only'
                    and final_state['active_release'] is None
                    and final_state['generation'] == 8,
                    'Final Apache-only transaction state is invalid',
                )

                report('Four real handoff transactions journaled and committed')
                report('Final Apache-only journal state verified')

                # Preserve explicit test limitations.
                print(
                    '[BLOCKED] Real virtual hosts, TLS, Fail2Ban, '
                    'systemd and production files untested',
                    flush=True,
                )

            except Exception:
                # Print bounded diagnostic information on failure.
                for log_name in (
                    'apache.out',
                    'backend.out',
                    'anubis.out',
                    'nginx.out',
                    'nginx-error.log',
                ):
                    candidate = work / log_name

                    if candidate.is_file():
                        print(
                            '[DIAGNOSTIC] {}: {}'.format(
                                log_name,
                                candidate.read_text(
                                    errors='replace'
                                )[-1200:],
                            ),
                            flush=True,
                        )

                raise

            finally:
                # Reap only this test's subprocesses.
                for child, label in (
                    (nginx_proc, 'Nginx'),
                    (anubis_proc, 'Anubis'),
                    (backend_proc, 'backend Apache'),
                    (primary_proc, 'frontend Apache'),
                ):
                    stop(child, label)


# Create the isolated namespace and run the child test.
def main():
    # Namespace creation requires privileged execution.
    require(
        os.geteuid() == 0,
        'Run with sudo for private network namespace',
    )

    # Verify necessary executables exist.
    for tool in (
        HTTPD, NGINX, ANUBIS, IP, UNSHARE
    ):
        require(
            os.path.isfile(tool)
            and os.access(tool, os.X_OK),
            'Required executable unavailable: ' + tool,
        )

    # Dispatch the isolated child.
    if (
        sys.argv[1:2] == ['--namespace-child']
        and (
            len(sys.argv) == 2
            or (
                len(sys.argv) == 3
                and sys.argv[2] in ('--inject-candidate-failure', '--inject-candidate-crash')
            )
        )
    ):
        run_child()
        return

    # Reject unsupported arguments.
    require(
        (
            len(sys.argv) == 1
            or (
                len(sys.argv) == 2
                and sys.argv[1] in ('--inject-candidate-failure', '--inject-candidate-crash')
            )
        ),
        'Usage: sudo python3 {} [--inject-candidate-failure|--inject-candidate-crash]'.format(
            sys.argv[0]
        ),
    )

    # Create the disposable network namespace.
    result = subprocess.run(
        [
            UNSHARE,
            '--net',
            '--',
            sys.executable,
            os.path.realpath(__file__),
            '--namespace-child',
            *(
                [sys.argv[1]]
                if len(sys.argv) == 2
                else []
            ),
        ],
        timeout=90,
    )

    # Require successful isolated execution.
    require(
        result.returncode == 0,
        'Isolated service-switch rehearsal failed',
    )

    # Confirm normal namespace exit.
    report(
        'Private network namespace exited; '
        'host listeners unchanged'
    )


# Report failures without masking subprocess errors.
if __name__ == '__main__':
    try:
        main()
    except (
        OSError,
        RuntimeError,
        subprocess.SubprocessError,
    ) as error:
        print(
            '[FAIL] {}'.format(error),
            file=sys.stderr,
            flush=True,
        )
        sys.exit(1)

# end of file
