#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: tests/isip_waf_nginx_apache_integration_test.py
#
# revision history:
# 20261106 (NE): first isolated 15-host Nginx-to-Apache HTTPS rehearsal.
#
# Rehearse the generated Nginx frontend (with temporary substitutions)
# against a disposable Apache backend that uses the real primary names.
# Anubis is intentionally bypassed. No production services are changed.
# Python 3.6 compatible.
#------------------------------------------------------------------------------

# import standard libraries
#
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

# centralize project, executable and loopback settings
#
ROOT = Path(__file__).resolve().parent.parent
BASE = ROOT / 'staging/production-cutover'
BACKEND = BASE / 'draft-0002'
FRONTEND = BASE / 'frontend-draft-0002'
HOST = '127.0.0.1'
APACHE_PORT = 18443
NGINX_PORT = 19443
EXPECTED_HOSTS = 15
MODULES = Path('/usr/lib64/httpd/modules')
HTTPD = shutil.which('httpd')
NGINX = shutil.which('nginx')
CURL = shutil.which('curl')
OPENSSL = shutil.which('openssl')

# report a controlled failure
#
def fail(message):
    raise RuntimeError(message)

# calculate the digest of an artifact
#
def sha256(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1048576), b''):
            digest.update(chunk)
    return digest.hexdigest()

# verify complete artifact inventories without invoking a shell
#
def verify_package(folder, expected):
    if folder.is_symlink() or not folder.is_dir():
        fail('Missing or linked draft: ' + str(folder))
    inventory = folder / 'SHA256SUMS'
    if inventory.is_symlink() or not inventory.is_file():
        fail('Missing draft SHA256SUMS: ' + str(folder))
    actual = {}
    for line in inventory.read_text().splitlines():
        match = re.fullmatch(r'([0-9a-f]{64})  ([A-Za-z0-9_./-]+)', line)
        if match is None:
            fail('Invalid checksum entry in ' + str(folder))
        fingerprint, name = match.groups()
        if name in actual:
            fail('Duplicate checksum entry: ' + name)
        actual[name] = fingerprint
    if set(actual) != set(expected):
        fail('Unexpected artifact inventory: ' + str(folder))
    for name, fingerprint in actual.items():
        path = folder / name
        if path.is_symlink() or not path.is_file() or sha256(path) != fingerprint:
            fail('Artifact changed or missing: ' + str(path))
    print('[PASS] Verified draft integrity: ' + folder.name)

# obtain the 15 primary names from the verified backend draft
#
def backend_names():
    text = (BACKEND / 'proposed/virtualhost.conf').read_text()
    text = '\n'.join(line for line in text.splitlines()
                     if not line.lstrip().startswith('#'))
    blocks = re.findall(r'<VirtualHost\s+\*:18443\s*>(.*?)</VirtualHost\s*>',
                        text, re.I | re.S)
    if len(blocks) != EXPECTED_HOSTS:
        fail('Unexpected number of backend HTTPS blocks')
    hosts = []
    for block in blocks:
        found = re.findall(r'^\s*ServerName\s+([A-Za-z0-9.-]+)\s*$',
                           block, re.I | re.M)
        if len(found) != 1:
            fail('Ambiguous backend ServerName')
        hosts.append(found[0].lower())
    if len(set(hosts)) != EXPECTED_HOSTS:
        fail('Duplicate backend primary names')
    return hosts

# check mandatory tools, input agreement, and ports
#
def preflight():
    if os.geteuid() == 0:
        fail('Run as the non-root project user')
    if BASE.is_symlink() or not BASE.is_dir():
        fail('Cutover staging directory unavailable')
    for name, binary in [('httpd', HTTPD), ('nginx', NGINX),
                         ('curl', CURL), ('openssl', OPENSSL)]:
        if not binary:
            fail('Missing executable: ' + name)
    for module in ('mod_mpm_event.so', 'mod_unixd.so', 'mod_authz_core.so',
                   'mod_socache_shmcb.so', 'mod_ssl.so'):
        if not (MODULES / module).is_file():
            fail('Missing Apache module: ' + module)
    verify_package(BACKEND, (
        'manifest.json', 'original/httpd.conf', 'original/ssl.conf',
        'original/virtualhost.conf', 'proposed/httpd.conf',
        'proposed/ssl.conf', 'proposed/virtualhost.conf'))
    verify_package(FRONTEND, (
        'manifest.json', 'routing-inventory.json',
        'nginx/nginx.conf', 'anubis/anubis.env.template'))
    backend = backend_names()
    inventory = json.loads((FRONTEND / 'routing-inventory.json').read_text())
    if not isinstance(inventory, list) or len(inventory) != EXPECTED_HOSTS:
        fail('Unexpected frontend routing inventory')
    front_names = [entry['hostname'].lower() for entry in inventory]
    if front_names != backend:
        fail('Frontend and backend hostname inventories differ')
    for port in (APACHE_PORT, NGINX_PORT):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(1)
            if sock.connect_ex((HOST, port)) == 0:
                fail('Listener already active on port {}'.format(port))
    result = subprocess.run(['ss', '-H', '-lnt'], stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, universal_newlines=True)
    if result.returncode != 0:
        fail('Cannot verify listener availability')
    for line in result.stdout.splitlines():
        fields = line.split()
        if len(fields) >= 4 and fields[3].rsplit(':', 1)[-1] in (
                str(APACHE_PORT), str(NGINX_PORT)):
            fail('Port is already listening: ' + fields[3])
    print('[PASS] 15 backend/frontend hostnames agree; test ports are free')
    return backend

# generate a disposable self-signed TLS certificate and key
#
def certificate(work):
    crt, key = work / 'test.crt', work / 'test.key'
    proc = subprocess.run([OPENSSL, 'req', '-x509', '-newkey', 'rsa:2048',
                           '-sha256', '-nodes', '-days', '1',
                           '-subj', '/CN=localhost', '-keyout', str(key),
                           '-out', str(crt)], stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, universal_newlines=True)
    if proc.returncode != 0:
        fail('Disposable certificate generation failed')
    key.chmod(0o600)
    return crt, key

# build an isolated Apache 15-host HTTPS test backend
#
def apache_config(work, names, crt, key):
    logs, sites = work / 'apache-logs', work / 'sites'
    logs.mkdir(mode=0o700)
    sites.mkdir(mode=0o700)
    lines = [
        'ServerRoot "{}"'.format(work),
        'ServerName localhost',
        'Listen {}:{} https'.format(HOST, APACHE_PORT),
        'PidFile "{}/httpd.pid"'.format(logs),
        'ErrorLog "{}/error_log"'.format(logs),
        'LogLevel warn',
        'LoadModule mpm_event_module "{}/mod_mpm_event.so"'.format(MODULES),
        'LoadModule unixd_module "{}/mod_unixd.so"'.format(MODULES),
        'LoadModule authz_core_module "{}/mod_authz_core.so"'.format(MODULES),
        'LoadModule socache_shmcb_module "{}/mod_socache_shmcb.so"'.format(MODULES),
        'LoadModule ssl_module "{}/mod_ssl.so"'.format(MODULES),
        'SSLSessionCache "shmcb:{}/sslcache(512000)"'.format(logs),
        '<Directory />', '    Require all denied', '</Directory>']
    for index, name in enumerate(names, 1):
        site = sites / 'site-{:02d}'.format(index)
        site.mkdir(mode=0o700)
        (site / 'index.html').write_text('ISIP_WAF_PROXY_{:02d}_OK\n'.format(index))
        lines.extend([
            '<Directory "{}">'.format(site),
            '    Require all granted', '</Directory>',
            '<VirtualHost {}:{}>'.format(HOST, APACHE_PORT),
            '    ServerName {}'.format(name),
            '    SSLEngine on',
            '    SSLCertificateFile "{}"'.format(crt),
            '    SSLCertificateKeyFile "{}"'.format(key),
            '    DocumentRoot "{}"'.format(site),
            '</VirtualHost>'])
    path = work / 'apache.conf'
    path.write_text('\n'.join(lines) + '\n')
    return path

# replace directives only when their exact expected count is present
#
def replace_directive(text, name, value, count):
    pattern = r'^[ \t]*' + re.escape(name) + r'[ \t]+[^;\r\n]*;[ \t]*$'
    updated, actual = re.subn(pattern, lambda _: value, text, flags=re.M)
    if actual != count:
        fail('{} substitutions expected {}, found {}'.format(name, count, actual))
    return updated

# adapt a COPY of the generated Nginx frontend for Apache-only proxying
#
def nginx_config(work, crt, key):
    text = (FRONTEND / 'nginx/nginx.conf').read_text()
    text = replace_directive(text, 'pid',
                             'pid {};'.format(work / 'nginx.pid'), 1)
    text = replace_directive(text, 'error_log',
                             'error_log {} warn;'.format(work / 'nginx-error.log'), 1)
    text = replace_directive(text, 'access_log', 'access_log off;', 1)
    text = replace_directive(text, 'ssl_certificate',
                             '        ssl_certificate {};'.format(crt), EXPECTED_HOSTS)
    text = replace_directive(text, 'ssl_certificate_key',
                             '        ssl_certificate_key {};'.format(key), EXPECTED_HOSTS)
    proxy = ('            proxy_pass https://{}:{};\n'
             '            proxy_ssl_server_name on;\n'
             '            proxy_ssl_name $host;\n'
             '            proxy_ssl_verify off;').format(HOST, APACHE_PORT)
    text = replace_directive(text, 'proxy_pass', proxy, EXPECTED_HOSTS)
    for kind in ('client_body', 'proxy', 'fastcgi', 'uwsgi', 'scgi'):
        (work / ('tmp_' + kind)).mkdir(mode=0o700)
    temporary = ''.join('    {}_temp_path {};\n'.format(
        kind, work / ('tmp_' + kind)) for kind in
        ('client_body', 'proxy', 'fastcgi', 'uwsgi', 'scgi'))
    text, count = re.subn(r'^(http\s*\{)[ \t]*$',
                          lambda match: match.group(1) + '\n' + temporary,
                          text, count=1, flags=re.M)
    if count != 1:
        fail('Nginx http context not found')
    path = work / 'nginx.conf'
    path.write_text(text)
    print('[PASS] Generated frontend adapted using disposable TLS and direct Apache proxy')
    return path

# run the syntax test for a disposable configuration
#
def check(command, label):
    result = subprocess.run(command, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, universal_newlines=True)
    if result.returncode != 0:
        print(result.stderr[-2500:])
        fail(label + ' syntax test failed')
    if '[warn]' in result.stderr or '[emerg]' in result.stderr:
        print(result.stderr[-2500:])
        fail(label + ' emitted a warning')
    print('[PASS] ' + label + ' syntax test accepted without warnings')

# confirm each hostname returns the right upstream marker via Nginx
#
def verify_requests(processes, names):
    for index, name in enumerate(names, 1):
        expected = 'ISIP_WAF_PROXY_{:02d}_OK'.format(index)
        for attempt in range(25):
            if any(proc.poll() is not None for proc in processes):
                fail('A rehearsal process exited unexpectedly')
            result = subprocess.run([
                CURL, '--silent', '--show-error', '--insecure', '--noproxy', '*',
                '--connect-timeout', '1', '--max-time', '3',
                '--resolve', '{}:{}:{}'.format(name, NGINX_PORT, HOST),
                '--write-out', '\n%{http_code}',
                'https://{}:{}/index.html'.format(name, NGINX_PORT)
            ], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                universal_newlines=True)
            body, sep, status = result.stdout.rpartition('\n')
            if (result.returncode == 0 and sep and status.strip() == '200'
                    and body.strip() == expected):
                print('[PASS] Nginx -> Apache {:02d}: {}'.format(index, name))
                break
            time.sleep(0.2)
        else:
            print('[INFO] Last curl error: ' + result.stderr[-250:])
            print('[INFO] Last response status: ' + status[-20:])
            fail('Proxy routing failed for ' + name)
    print('[PASS] All 15 hostnames reached their unique Apache backend')

# stop only process groups started by this test
#
def stop(process):
    if process is None:
        return
    if process.poll() is None:
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait()

# coordinate startup, verification, and independent cleanup
#
def main():
    names = preflight()
    work = Path(tempfile.mkdtemp(prefix='nginx-apache.', dir=str(BASE)))
    apache = None
    nginx = None
    logs = []
    success = False
    try:
        crt, key = certificate(work)
        apache_conf = apache_config(work, names, crt, key)
        nginx_conf = nginx_config(work, crt, key)
        check([HTTPD, '-t', '-f', str(apache_conf)], 'Apache')
        check([NGINX, '-t', '-e', str(work / 'bootstrap.log'),
               '-p', str(work) + '/', '-c', str(nginx_conf)], 'Nginx')
        for name in ('apache-stdout.log', 'nginx-stdout.log'):
            logs.append((work / name).open('w'))
        apache = subprocess.Popen([HTTPD, '-X', '-f', str(apache_conf)],
                                  stdout=logs[0], stderr=subprocess.STDOUT,
                                  start_new_session=True)
        nginx = subprocess.Popen([NGINX, '-e', str(work / 'bootstrap.log'),
                                  '-p', str(work) + '/', '-c', str(nginx_conf),
                                  '-g', 'daemon off; master_process off;'],
                                 stdout=logs[1], stderr=subprocess.STDOUT,
                                 start_new_session=True)
        verify_requests((apache, nginx), names)
        success = True
    finally:
        stop(nginx)
        stop(apache)
        for stream in logs:
            stream.close()
        if success:
            shutil.rmtree(str(work))
            print('[PASS] Both rehearsal processes stopped; temporary credentials deleted')
        else:
            # Retain readable diagnostics but never retain disposable private keys.
            key = work / 'test.key'
            if key.exists():
                key.unlink()
            print('[INFO] Failure diagnostics retained privately: ' + str(work))
            for name in ('apache-stdout.log', 'nginx-stdout.log',
                         'nginx-error.log', 'apache-logs/error_log'):
                path = work / name
                if path.is_file():
                    print('[INFO] {}:\n{}'.format(name, path.read_text(
                        errors='replace')[-1500:]))
        print('[INFO] No production service or configuration was intentionally changed')
    print('[PASS] Isolated generated-frontend -> disposable-Apache test complete')
    print('[BLOCKED] Anubis, real Apache application config and Fail2Ban still untested')
    return 0

# execute the test
#
if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, RuntimeError, ValueError, KeyError) as error:
        print('[FAIL] ' + str(error))
        sys.exit(1)

# end of file
