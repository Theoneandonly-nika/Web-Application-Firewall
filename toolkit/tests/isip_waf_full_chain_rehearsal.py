#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: tests/isip_waf_full_chain_rehearsal.py
#
# revision history:
# 20261111 (NE): initial three-process production-candidate rehearsal.
#
# purpose:
# Exercise real Nginx, Anubis, and Apache with 13 verified HTTPS hosts.
# Use only disposable loopback listeners and temporary configurations.
# Preserve existing production services and configurations.
#

# Import standard libraries.
import os
import re
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
from pathlib import Path

# Reuse our validated integration helpers.
import isip_waf_anubis_apache_tls_test as integration

# Define the Apache helper.
apache = integration.apache

# Define the existing candidate.
PROJECT = Path(__file__).resolve().parent.parent
CANDIDATE = PROJECT / 'staging/production-cutover/frontend-candidate-0005'

# Define disposable frontend ports.
FRONT_HTTP = 18082
FRONT_HTTPS = 18444


# Replace one required configuration directive.
def replace_directive(content, pattern, replacement):
    updated, count = re.subn(
        pattern, replacement, content, flags=re.MULTILINE
    )

    if count != 1:
        raise RuntimeError(
            'Expected one occurrence of {}, found {}'.format(
                pattern, count
            )
        )

    return updated


# Create a private, disposable frontend configuration.
def prepare_nginx(root):
    original = (CANDIDATE / 'nginx/nginx.conf').read_text()


    # Remap production HTTP to loopback.
    content = original.replace(
        'listen 198.51.100.11:80',
        'listen 127.0.0.1:{}'.format(FRONT_HTTP)
    )

    if content == original:
        raise RuntimeError('Production HTTP listener not found')

    # Remap every production HTTPS listener to loopback.
    count = content.count('listen 443 ssl')

    if count != 16:
        raise RuntimeError(
            'Expected 16 HTTPS listeners, found {}'.format(count)
        )

    content = content.replace(
        'listen 443 ssl',
        'listen 127.0.0.1:{} ssl'.format(FRONT_HTTPS)
    )

    # Relocate process state and logs to the temporary directory.
    content = replace_directive(
        content,
        r'^\s*pid\s+[^;]+;',
        'pid "{}";'.format(root / 'nginx.pid')
    )

    content = replace_directive(
        content,
        r'^\s*error_log\s+[^;]+;',
        'error_log "{}" warn;'.format(root / 'nginx-error.log')
    )

    content = replace_directive(
        content,
        r'^\s*access_log\s+[^;]+;',
        'access_log "{}";'.format(root / 'nginx-access.log')
    )

    # Verify that every listener is bound to loopback.
    listeners = re.findall(
        r'^\s*listen\s+(\S+)',
        content,
        re.MULTILINE
    )

    allowed = {
        '127.0.0.1:{}'.format(FRONT_HTTP),
        '127.0.0.1:{}'.format(FRONT_HTTPS)
    }

    if len(listeners) != 17 or set(listeners) != allowed:
        raise RuntimeError(
            'Unexpected Nginx listeners: {}'.format(listeners)
        )

    # Preserve the generated candidate; write only into scratch.
    config = root / 'nginx.conf'
    config.write_text(content)

    # Validate the remapped configuration.
    command = [
        '/usr/sbin/nginx',
        '-t',
        '-c', str(config),
        '-p', str(root) + '/'
    ]

    subprocess.run(command, check=True)

    return config


# Test a real hostname-verified request through frontend TLS.
def request_frontend(host):
    context = ssl.create_default_context()

    with socket.create_connection(
        ('127.0.0.1', FRONT_HTTPS), timeout=8
    ) as connection:
        with context.wrap_socket(
            connection, server_hostname=host
        ) as tls:
            request = (
                'GET / HTTP/1.1\r\n'
                'Host: {}\r\n'
                'User-Agent: ISIP-WAF-Rehearsal\r\n'
                'Connection: close\r\n'
                '\r\n'
            ).format(host)

            tls.sendall(request.encode('ascii'))

            response = tls.recv(4096)

            if not response:
                raise RuntimeError('Empty frontend response')

            return integration.parse_status(response)


# Start a disposable process with its own process group.
def start_process(command, log_path):
    with log_path.open('wb') as log:
        return subprocess.Popen(
            command,
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True
        )


# Read recent diagnostic output.
def show_log(path):
    if path.exists():
        print('[INFO] {}:'.format(path.name))
        print(path.read_text(errors='replace')[-4000:])


# Run the complete rehearsal.
def main():
    if os.geteuid() != 0:
        raise RuntimeError('Run with sudo')

    # Verify candidate integrity before using its configuration.
    subprocess.run(
        ['sha256sum', '-c', 'SHA256SUMS'],
        cwd=str(CANDIDATE),
        check=True
    )

    # Refuse any preexisting listener on our test ports.
    ports = (
        apache.HTTP_PORT,
        apache.HTTPS_PORT,
        integration.ANUBIS_PORT,
        integration.METRICS_PORT,
        FRONT_HTTP,
        FRONT_HTTPS
    )

    for port in ports:
        if apache.port_in_use(port):
            raise RuntimeError(
                'Port {} already occupied'.format(port)
            )

    # Use the same 13 verified hosts as our previous rehearsal.
    hosts = apache.get_hosts()

    # Create a root-private test environment.
    with tempfile.TemporaryDirectory(
        prefix='isip-waf-full-chain-'
    ) as directory:
        root = Path(directory)

        # Allow Nginx workers to traverse the scratch directory.
        root.chmod(0o755)

        # Prepare disposable Apache and Nginx configurations.
        apache.prepare(root)
        nginx_config = prepare_nginx(root)

        # Use an ALLOW-only policy strictly for routing validation.
        policy = root / 'allow-only.yaml'
        policy.write_text(
            'bots:\n'
            '  - name: isolated-routing-test\n'
            '    path_regex: ".*"\n'
            '    action: ALLOW\n'
        )

        # Establish process log locations.
        logs = {
            'apache': root / 'apache-startup.log',
            'anubis': root / 'anubis-startup.log',
            'nginx': root / 'nginx-startup.log'
        }

        # Track every process we create.
        processes = []

        try:
            # Start the isolated Apache backend.
            backend = start_process(
                [
                    '/usr/sbin/httpd',
                    '-d', str(root),
                    '-f', str(root / 'conf/httpd.conf'),
                    '-DFOREGROUND'
                ],
                logs['apache']
            )

            processes.append(backend)
            apache.wait_for_start(backend)

            print('[PASS] Apache backend started')

            # Start real Anubis with authenticated backend TLS.
            anubis = start_process(
                [
                    '/usr/bin/anubis',
                    '-bind', '127.0.0.1:{}'.format(
                        integration.ANUBIS_PORT
                    ),
                    '-metrics-bind', '127.0.0.1:{}'.format(
                        integration.METRICS_PORT
                    ),
                    '-target', integration.BACKEND,
                    '-target-sni', 'auto',
                    '-target-insecure-skip-verify=false',
                    '-policy-fname', str(policy),
                    '-use-remote-address'
                ],
                logs['anubis']
            )

            processes.append(anubis)

            integration.wait_for_listener(
                anubis, integration.ANUBIS_PORT
            )

            print('[PASS] Anubis started')

            # Start Nginx with the remapped candidate configuration.
            nginx = start_process(
                [
                    '/usr/sbin/nginx',
                    '-c', str(nginx_config),
                    '-p', str(root) + '/',
                    '-g', 'daemon off;'
                ],
                logs['nginx']
            )

            processes.append(nginx)

            integration.wait_for_listener(nginx, FRONT_HTTPS)
            integration.wait_for_listener(nginx, FRONT_HTTP)

            print('[PASS] Nginx frontend started')

            # Compare direct Apache and full-chain HTTP status codes.
            failures = []

            for host in hosts:
                try:
                    expected = integration.direct_request(host)
                    actual = request_frontend(host)

                    if actual != expected:
                        raise RuntimeError(
                            'Apache HTTP {} vs full-chain HTTP {}'.format(
                                expected, actual
                            )
                        )

                    print(
                        '[PASS] {} | HTTP {}'.format(host, actual)
                    )

                except Exception as error:
                    failures.append(host)

                    print(
                        '[FAIL] {} | {}'.format(host, error)
                    )

            if failures:
                raise RuntimeError(
                    '{} of {} full-chain checks failed'.format(
                        len(failures), len(hosts)
                    )
                )

            print(
                '[PASS] All {} full-chain HTTP checks passed'.format(
                    len(hosts)
                )
            )

        except Exception:
            # Print logs before the temporary files are removed.
            for path in logs.values():
                show_log(path)

            show_log(root / 'nginx-error.log')

            raise

        finally:
            # Stop Nginx, then Anubis, then Apache.
            for process in reversed(processes):
                apache.stop_process(process)

            print('[INFO] Disposable processes stopped')

    print('[PASS] Full-chain rehearsal completed')
    print('[INFO] Production services were not restarted')

    return 0


# Execute the test and report any failure.
if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as error:
        print('[FAIL] {}'.format(error), file=sys.stderr)
        sys.exit(1)

# end of file
