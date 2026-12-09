#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: tests/isip_waf_fail2ban_auto_enforcement_test.py
#
# purpose: Prove native Nginx rate-limit logs automatically trigger a private
#          Fail2Ban jail and isolated firewall enforcement, then verify unban.
#          All services, listeners, and rules are disposable test resources.
#
# safety: Root is used only to create a distinct network namespace and run
#         disposable services there. Never touch production Fail2Ban sockets,
#         configuration, host listeners, or host firewall rules.
#
# limitations: Thresholds are test-only. Does not certify production policy,
#              public interfaces, service persistence, or legitimate traffic.
#
# revision history:
# 20261110 (NE): integrate real Nginx events, independent client, and unban.
# 20261107 (NE): initial synthetic automatic enforcement rehearsal.
#

# Import standard-library modules.
import os
import pwd
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

# Declare the isolated addresses and jail identifiers.
SERVER_IP = '127.0.0.1'
ABUSIVE_IP = '127.0.0.2'
BENIGN_IP = '127.0.0.3'
FORGED_IP = '203.0.113.77'
JAIL = 'isip-waf-nginx-rate-probe'
ZONE = 'isip_waf_rate_probe'
MARKER = b'ISIP_WAF_NATIVE_NGINX_FAIL2BAN_OK\n'

# Fail with an explicit diagnostic, never a misleading security PASS.
def fail(message):
    raise RuntimeError(message)

# Execute a bounded command and preserve diagnostics.
def run(argv, timeout=15, check=True):
    result = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            universal_newlines=True, timeout=timeout)
    if check and result.returncode:
        fail('Command failed: {}\n{}'.format(' '.join(argv),
                                             (result.stdout + result.stderr)[-2500:]))
    return result

# Allocate an ephemeral port inside the test namespace.
def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind((SERVER_IP, 0))
        return listener.getsockname()[1]

# Submit an HTTP request with a particular kernel-assigned source address.
def request(port, source, headers=None):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(1.5)
    try:
        sock.bind((source, 0))
        sock.connect((SERVER_IP, port))
        lines = [b'GET /probe.txt HTTP/1.1', b'Host: test.invalid',
                 b'Connection: close']
        for key, value in (headers or {}).items():
            lines.append(('{}: {}'.format(key, value)).encode('ascii'))
        sock.sendall(b'\r\n'.join(lines) + b'\r\n\r\n')
        data = b''
        while len(data) < 65536:
            part = sock.recv(4096)
            if not part:
                break
            data += part
        first = data.split(b'\r\n', 1)[0]
        match = re.match(br'HTTP/1\.[01] (\d{3}) ', first)
        return (int(match.group(1)) if match else None), data
    except (OSError, socket.timeout):
        return None, b''
    finally:
        sock.close()

# Verify that a client can reach Nginx and receive the actual marker.
def reachable(port, source):
    status, body = request(port, source)
    return status == 200 and MARKER in body

# Wait for a specific backend reachability outcome.
def wait_reachability(port, source, expected, attempts=28):
    for index in range(attempts):
        if reachable(port, source) == expected:
            return True
        time.sleep(0.2)
    return False

# Write a restricted test-owned file.
def write(path, contents, mode=0o600):
    path.write_text(contents)
    path.chmod(mode)

# Build the private, test-only Nginx configuration and static response.
def configure_nginx(work, port):
    nginx_dir = work / 'nginx'
    nginx_dir.mkdir(mode=0o755)
    # Apply directory traversal permissions explicitly despite root umask.
    nginx_dir.chmod(0o755)
    # Locate the disposable document root.
    public = nginx_dir / 'public'
    # Create the disposable document root.
    public.mkdir(mode=0o755)
    # Allow the unprivileged Nginx worker to traverse it.
    public.chmod(0o755)
    (public / 'probe.txt').write_bytes(MARKER)
    (public / 'probe.txt').chmod(0o644)
    for name in ('client_body', 'proxy', 'fastcgi', 'uwsgi', 'scgi'):
        (nginx_dir / name).mkdir(mode=0o755)
    config = nginx_dir / 'nginx.conf'
    error_log = nginx_dir / 'error.log'
    error_log.touch(mode=0o644)
    text = (
        'worker_processes 1;\n'
        'pid {root}/nginx.pid;\n'
        'error_log {log} error;\n'
        'events {{ worker_connections 128; }}\n'
        'http {{\n'
        '  access_log off;\n'
        '  client_body_temp_path {root}/client_body;\n'
        '  proxy_temp_path {root}/proxy;\n'
        '  fastcgi_temp_path {root}/fastcgi;\n'
        '  uwsgi_temp_path {root}/uwsgi;\n'
        '  scgi_temp_path {root}/scgi;\n'
        '  limit_req_zone $binary_remote_addr zone={zone}:1m rate=1r/s;\n'
        '  limit_req_log_level error;\n'
        '  limit_req_status 429;\n'
        '  server {{\n'
        '    listen {host}:{port};\n'
        '    server_name test.invalid;\n'
        '    location / {{\n'
        '      root {public};\n'
        '      limit_req zone={zone} burst=1 nodelay;\n'
        '    }}\n'
        '  }}\n'
        '}}\n'
    ).format(root=nginx_dir, log=error_log, zone=ZONE, host=SERVER_IP,
             port=port, public=public)
    write(config, text, 0o644)
    run(['/usr/sbin/nginx', '-t', '-c', str(config), '-p', str(nginx_dir) + '/',
         '-e', str(nginx_dir / 'bootstrap.log')])
    return config, error_log, nginx_dir

# Build a private Fail2Ban instance that watches only the actual Nginx log.
def configure_fail2ban(work, port, error_log):
    root = work / 'fail2ban'
    root.mkdir(mode=0o700)
    (root / 'filter.d').mkdir(mode=0o700)
    (root / 'action.d').mkdir(mode=0o700)
    control = root / 'fail2ban.sock'
    pidfile = root / 'fail2ban.pid'
    log = root / 'fail2ban.log'
    write(root / 'fail2ban.conf',
          '[Definition]\nloglevel = INFO\nlogtarget = {}\n'
          'socket = {}\npidfile = {}\ndbfile = None\nallowipv6 = no\n'
          .format(log, control, pidfile))
    # Match only native rate-limit error records for our exact Nginx zone.
    pattern = (
        r'^\s*\[error\]\s+\d+#\d+:\s+\*\d+\s+'
        r'limiting requests, excess: [0-9.]+ by zone "' + ZONE + r'", '
        r'client: <HOST>, server: [^,]+, request: "[^"]*", host: "[^"]*"\s*$'
    )
    write(root / 'filter.d' / 'waf-native-rate.conf',
          '[Definition]\nfailregex = {}\nignoreregex =\n'.format(pattern))
    action = (
        '[Definition]\nactionstart =\nactionstop =\nactioncheck =\n'
        'actionban = /usr/sbin/iptables -w -I INPUT 1 -s <ip> '
        '-d {host} -p tcp --dport {port} -j REJECT\n'
        'actionunban = /usr/sbin/iptables -w -D INPUT -s <ip> '
        '-d {host} -p tcp --dport {port} -j REJECT\n'
    ).format(host=SERVER_IP, port=port)
    write(root / 'action.d' / 'waf-port-probe.conf', action)
    jail = (
        '[DEFAULT]\nbackend = polling\nfindtime = 60\nbantime = 600\n'
        'maxretry = 5\nignoreself = false\nignoreip =\nusedns = no\n'
        '[{jail}]\nenabled = true\nfilter = waf-native-rate\n'
        'logpath = {log}\naction = waf-port-probe\n'
    ).format(jail=JAIL, log=error_log)
    write(root / 'jail.conf', jail)
    base = ['/usr/bin/fail2ban-client', '-c', str(root), '-s', str(control),
            '-p', str(pidfile)]
    run(base + ['-t'], timeout=20)
    return base, log

# Keep the Nginx master and any workers confined to the disposable instance.
def stop_nginx(process):
    if process is None:
        return
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
    print('[PASS] Disposable Nginx master reaped', flush=True)

# Execute all network and firewall activity inside a separate namespace.
def namespace_main(parent_namespace):
    current = os.readlink('/proc/self/ns/net')
    host = os.readlink('/proc/1/ns/net')
    if current == host or current == parent_namespace:
        fail('Refusing to operate in host or parent network namespace')
    run(['/usr/sbin/ip', 'link', 'set', 'lo', 'up'])
    with tempfile.TemporaryDirectory(prefix='isip_waf_native_f2b_') as directory:
        work = Path(directory)
        work.chmod(0o755)
        port = free_port()
        config, error_log, nginx_dir = configure_nginx(work, port)
        nginx_process = None
        f2b_started = False
        base = None
        cleanup_errors = []
        try:
            # Run Nginx with only the test-owned configuration and listener.
            nginx_process = subprocess.Popen(
                ['/usr/sbin/nginx', '-c', str(config), '-p', str(nginx_dir) + '/',
                 '-e', str(nginx_dir / 'bootstrap.log'), '-g', 'daemon off;'],
                stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
            for index in range(40):
                if nginx_process.poll() is not None:
                    fail('Disposable Nginx exited before startup')
                if reachable(port, BENIGN_IP):
                    break
                time.sleep(0.1)
            else:
                # Preserve the actual HTTP status and response before cleanup.
                status, response = request(port, BENIGN_IP)

                # Read the disposable Nginx error log.
                diagnostic = error_log.read_text(errors='replace')

                # Distinguish HTTP errors from connection failures.
                fail(
                    'Benign client could not reach disposable Nginx.'
                    '\nHTTP status: {}'
                    '\nResponse: {}'
                    '\nNginx process return code: {}'
                    '\nNginx error log:\n{}'.format(
                        status,
                        repr(response[:800]),
                        nginx_process.poll(),
                        diagnostic[-4000:],
                    )
                )
            print('[PASS] Baseline benign client reached real disposable Nginx', flush=True)
            base, f2b_log = configure_fail2ban(work, port, error_log)
            # Schedule cleanup even if daemon startup returns an error.
            f2b_started = True
            run(base + ['start'], timeout=30)
            run(base + ['status', JAIL])
            before = run(base + ['get', JAIL, 'banip'])
            if ABUSIVE_IP in before.stdout.split():
                fail('Abusive IP was banned before any requests')
            # Forge forwarded headers, but kernel-observed source stays 127.0.0.2.
            statuses = []
            for index in range(35):
                status, body = request(port, ABUSIVE_IP,
                                       {'X-Forwarded-For': FORGED_IP,
                                        'X-Real-IP': FORGED_IP})
                statuses.append(status)
            if 429 not in statuses:
                fail('Real Nginx failed to issue rate-limit responses: {}'.format(statuses))
            # Demand multiple genuine native rate-limit entries from Nginx.
            native_lines = [line for line in error_log.read_text(errors='replace').splitlines()
                            if 'limiting requests' in line and
                            'by zone "{}"'.format(ZONE) in line]
            if len(native_lines) < 5:
                fail('Fewer than five native Nginx rate-limit events generated')
            if not all('client: {},'.format(ABUSIVE_IP) in line for line in native_lines):
                fail('Native Nginx event client differs from kernel source IP')
            print('[PASS] Real Nginx produced {} rate-limit events for {}'.format(
                len(native_lines), ABUSIVE_IP), flush=True)
            # Poll the separate Fail2Ban daemon, not production services.
            for index in range(100):
                state = run(base + ['get', JAIL, 'banip'])
                if ABUSIVE_IP in state.stdout.split():
                    break
                time.sleep(0.25)
            else:
                fail('Native Nginx events did not trigger a ban: ' +
                     f2b_log.read_text(errors='replace')[-2000:])
            print('[PASS] Native Nginx log automatically triggered Fail2Ban', flush=True)
            # Never let a forged header ban an unrelated client.
            state = run(base + ['get', JAIL, 'banip'])
            if FORGED_IP in state.stdout.split() or BENIGN_IP in state.stdout.split():
                fail('Unrelated or forged client was banned')
            # Verify both the actual firewall rule and packet-level blocking.
            rule = ['/usr/sbin/iptables', '-w', '-C', 'INPUT', '-s', ABUSIVE_IP,
                    '-d', SERVER_IP, '-p', 'tcp', '--dport', str(port), '-j', 'REJECT']
            run(rule)
            if not wait_reachability(port, ABUSIVE_IP, False):
                fail('Banned source still reaches disposable Nginx')
            print('[PASS] Real Fail2Ban rule blocked the offending TCP client', flush=True)
            # Benign clients should remain able to connect after a rate-limit cooldown.
            time.sleep(1.3)
            if not wait_reachability(port, BENIGN_IP, True):
                fail('Benign control client lost access')
            print('[PASS] Benign control client remained reachable', flush=True)
            # Explicit unban must remove the rule and restore connectivity.
            run(base + ['set', JAIL, 'unbanip', ABUSIVE_IP])
            if run(rule, check=False).returncode == 0:
                fail('Firewall rule still present after unban')
            if not wait_reachability(port, ABUSIVE_IP, True):
                fail('Original client did not recover after unban')
            print('[PASS] Unban removed firewall rule and restored access', flush=True)
            print('[BLOCKED] Production jail, rate thresholds, and host firewall untested',
                  flush=True)
            return 0
        finally:
            if f2b_started and base is not None:
                stopped = run(base + ['stop'], timeout=15, check=False)
                if stopped.returncode:
                    cleanup_errors.append('Private Fail2Ban stop failed: ' +
                                          (stopped.stdout + stopped.stderr)[-500:])
                else:
                    print('[PASS] Private Fail2Ban stopped', flush=True)
            stop_nginx(nginx_process)
            if cleanup_errors:
                fail('; '.join(cleanup_errors))

# Require entry into a new network namespace via the parent process.
def main():
    if len(sys.argv) == 3 and sys.argv[1] == '--namespace-child':
        return namespace_main(sys.argv[2])
    if len(sys.argv) != 1:
        fail('Unexpected arguments; internal namespace mode is not for manual use')
    if not sys.platform.startswith('linux') or os.geteuid() != 0:
        fail('Run on Linux with sudo after reviewing source')
    for executable in ('unshare', 'ip', 'iptables', 'nginx', 'fail2ban-client'):
        if not shutil.which(executable):
            fail('Required executable missing: ' + executable)
    parent = os.readlink('/proc/self/ns/net')
    result = run(['/usr/bin/unshare', '--net', '--fork', '--', sys.executable,
                  os.path.realpath(__file__), '--namespace-child', parent],
                 timeout=120, check=False)
    if result.stdout:
        print(result.stdout, end='')
    if result.stderr:
        print(result.stderr[-3000:], file=sys.stderr)
    if result.returncode:
        fail('Namespace test returned {}'.format(result.returncode))
    print('[PASS] Namespace exited; isolated firewall discarded')
    return 0

# Report test failures clearly and avoid false PASS statuses.
if __name__ == '__main__':
    try:
        sys.exit(main())
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as error:
        print('[FAIL] {}'.format(error), file=sys.stderr, flush=True)
        sys.exit(1)

# end of file
