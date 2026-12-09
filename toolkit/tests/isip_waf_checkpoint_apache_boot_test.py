#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: /home/example-user/isip_waf/tests/isip_waf_checkpoint_apache_boot_test.py
#
# revision history:
#
# 20261107 (NE): initial checkpoint-derived Apache isolated boot rehearsal
#
# Reconstruct the saved Apache module configuration, boot a separate real
# Apache inside a disposable network namespace, and verify an HTTP request.
#
# This test DOES NOT restore or start the original production vhosts.
# Original service, ports, firewall, files and TLS assets remain untouched.
#
import argparse
import importlib.util
import os
import pathlib
import pwd
import re
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import tempfile
import time

# Locate the installed checkpoint engine without hardcoding the account.
PROJECT = pathlib.Path(__file__).resolve().parent.parent
ENGINE = PROJECT / 'scripts' / 'isip_waf_checkpoint.py'
HTTPD = '/usr/sbin/httpd'
IP = '/usr/sbin/ip'
UNSHARE = '/usr/bin/unshare'
HOST = '127.0.0.1'
MARKER = b'ISIP_WAF_CHECKPOINT_APACHE_BOOT_OK\n'
CHECKPOINT_ID = re.compile(r'^checkpoint-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}$')

# Report stable test outcomes.
def report(kind, value):
    print('[{}] {}'.format(kind, value), flush=True)

# Abort on unexpected states without pretending they are passes.
def require(value, message):
    if not value:
        raise RuntimeError(message)

# Run a bounded subprocess and surface meaningful diagnostics.
def checked(args, timeout=15):
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            universal_newlines=True, timeout=timeout, check=False)
    require(result.returncode == 0, '{} failed: {}'.format(' '.join(args), result.stdout[-2500:]))
    return result.stdout

# Load the source checkpoint verifier and reject missing dependencies.
def load_engine():
    require(ENGINE.is_file() and not ENGINE.is_symlink(), 'Checkpoint engine missing or linked')
    spec = importlib.util.spec_from_file_location('isip_waf_checkpoint_engine', str(ENGINE))
    require(spec is not None and spec.loader is not None, 'Cannot load checkpoint verifier')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

# Read the verified module configuration from the archived production snapshot.
def reconstruct_modules(engine, checkpoint_id, work):
    engine.verify_checkpoint(engine.CHECKPOINT_ROOT, checkpoint_id)
    root = engine.CHECKPOINT_ROOT / checkpoint_id
    destination = work / 'modules-config'
    destination.mkdir(mode=0o700)
    count = 0
    with tarfile.open(str(root / 'apache.tar'), 'r:') as archive:
        for member in archive.getmembers():
            if not member.name.startswith('httpd/conf.modules.d/'):
                continue
            # Identify the archived module-directory entry.
            relative = member.name[len('httpd/conf.modules.d/'):]
            # Skip only the normal directory entry and its regular README file.
            if relative == '' and member.isdir():
                continue
            # Ignore documentation without extracting or executing it.
            if relative == 'README' and member.isfile():
                continue
            # Reject any other entry that is not a flat .conf filename.
            require(re.fullmatch(r'[A-Za-z0-9_.-]+\.conf', relative) is not None,
                    'Unexpected module configuration entry: ' + member.name)
            require(member.isfile(), 'Module configuration is not a regular file')
            stream = archive.extractfile(member)
            require(stream is not None, 'Failed to read a saved module configuration')
            contents = stream.read(1024 * 1024 + 1)
            require(len(contents) <= 1024 * 1024, 'Oversized module configuration')
            (destination / relative).write_bytes(contents)
            os.chmod(str(destination / relative), 0o644)
            count += 1
    require(count > 0, 'Checkpoint has no Apache module configuration files')
    os.chmod(str(destination), 0o755)
    return destination, count

# Reserve an ephemeral port in this namespace only.
def ephemeral_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((HOST, 0))
        return sock.getsockname()[1]

# Create a production-safe Apache configuration using restored module loads.
def create_config(work, module_dir, port):
    docroot = work / 'www'
    runtime = work / 'runtime'
    docroot.mkdir(mode=0o755)
    runtime.mkdir(mode=0o755)
    os.chmod(str(docroot), 0o755)
    os.chmod(str(runtime), 0o755)
    (docroot / 'index.html').write_bytes(MARKER)
    os.chmod(str(docroot / 'index.html'), 0o644)
    config = work / 'test-httpd.conf'
    directives = [
        'ServerRoot "/etc/httpd"',
        'ServerName checkpoint-rehearsal.invalid',
        'ServerTokens Prod',
        'Listen {}:{}'.format(HOST, port),
        'PidFile "{}"'.format(runtime / 'httpd.pid'),
        'ErrorLog "{}"'.format(runtime / 'error.log'),
        'LogLevel warn',
        'IncludeOptional "{}/*.conf"'.format(module_dir),
        'User apache',
        'Group apache',
        'DocumentRoot "{}"'.format(docroot),
        '<Directory "{}">'.format(docroot),
        '    Require all granted',
        '    Options -Indexes -ExecCGI -FollowSymLinks',
        '    AllowOverride None',
        '</Directory>',
        'DirectoryIndex index.html',
        'TypesConfig /etc/mime.types',
        'EnableSendfile Off',
        'EnableMMAP Off',
    ]
    config.write_text('\n'.join(directives) + '\n')
    os.chmod(str(config), 0o644)
    return config

# Verify a genuine response from a real TCP listener.
def http_probe(port):
    with socket.create_connection((HOST, port), timeout=2) as client:
        client.settimeout(2)
        client.sendall(b'GET /index.html HTTP/1.0\r\nHost: checkpoint-rehearsal.invalid\r\n\r\n')
        response = b''
        while len(response) < 16384:
            part = client.recv(4096)
            if not part:
                break
            response += part
    require(response.startswith(b'HTTP/1.1 200 ') or response.startswith(b'HTTP/1.0 200 '),
            'Unexpected Apache response: {!r}'.format(response[:150]))
    require(MARKER in response, 'Apache served unexpected document content')

# Start only the disposable server and stop its entire process group.
def boot_rehearsal(checkpoint_id):
    require(os.geteuid() == 0, 'Isolated Apache boot rehearsal requires root')
    engine = load_engine()
    require(engine.CHECKPOINT_ROOT.is_dir(), 'Protected checkpoint storage not found')
    require(CHECKPOINT_ID.fullmatch(checkpoint_id), 'Invalid checkpoint identifier')
    # Never permit the internal mode to start an Apache listener in the host namespace.
    require(os.stat('/proc/self/ns/net').st_ino != os.stat('/proc/1/ns/net').st_ino,
            'Refusing to run without a separate network namespace')
    # Only the child process enters this network namespace.
    checked([IP, 'link', 'set', 'lo', 'up'])
    require(pwd.getpwnam('apache').pw_uid != 0, 'Apache worker identity invalid')
    with tempfile.TemporaryDirectory(prefix='isip_waf_checkpoint_boot_') as temporary:
        work = pathlib.Path(temporary)
        # Only non-secret copied module configuration is accessible to workers.
        os.chmod(str(work), 0o755)
        module_dir, count = reconstruct_modules(engine, checkpoint_id, work)
        report('PASS', 'Checkpoint archive verified and {} module configurations reconstructed'.format(count))
        port = ephemeral_port()
        config = create_config(work, module_dir, port)
        checked([HTTPD, '-t', '-f', str(config)])
        report('PASS', 'Checkpoint-derived Apache module configuration passed syntax')
        process = None
        try:
            log = open(str(work / 'supervisor.log'), 'wb')
            try:
                process = subprocess.Popen([HTTPD, '-D', 'FOREGROUND', '-f', str(config)],
                                           stdout=log, stderr=subprocess.STDOUT,
                                           start_new_session=True)
            finally:
                log.close()
            last_error = ''
            for _ in range(50):
                if process.poll() is not None:
                    break
                try:
                    http_probe(port)
                    report('PASS', 'Recovered-module Apache started and served HTTP 200 on isolated loopback')
                    report('BLOCKED', 'Original virtual hosts, TLS, certificates and applications were not booted')
                    report('BLOCKED', 'Production service restoration and cutover rollback remain untested')
                    return
                except (OSError, RuntimeError) as exc:
                    last_error = str(exc)
                    time.sleep(0.1)
            output = (work / 'supervisor.log').read_text(errors='replace')[-2800:]
            raise RuntimeError('Apache did not become healthy: {}\n{}'.format(last_error, output))
        finally:
            if process is not None and process.poll() is None:
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=5)
            report('PASS', 'Disposable Apache supervisor stopped; scratch cleanup follows')

# Only the named internal mode can run in the namespace.
def main():
    parser = argparse.ArgumentParser(description='Rehearse Apache boot using checkpoint module configuration')
    parser.add_argument('checkpoint_id')
    parser.add_argument('--inside-isolated-namespace', action='store_true')
    args = parser.parse_args()
    require(CHECKPOINT_ID.fullmatch(args.checkpoint_id), 'Invalid checkpoint identifier')
    require(os.geteuid() == 0, 'Use sudo for checkpoint boot rehearsal')
    if not args.inside_isolated_namespace:
        require(pathlib.Path(UNSHARE).is_file(), 'unshare unavailable')
        result = subprocess.run([UNSHARE, '--net', '--fork', sys.executable,
                                 str(pathlib.Path(__file__).resolve()), args.checkpoint_id,
                                 '--inside-isolated-namespace'], check=False)
        require(result.returncode == 0, 'Isolated namespace exited with status {}'.format(result.returncode))
        report('PASS', 'Isolated network namespace exited; no host listeners modified')
    else:
        boot_rehearsal(args.checkpoint_id)

# Provide a clear nonzero failure code.
if __name__ == '__main__':
    try:
        main()
    except (RuntimeError, OSError, ValueError, subprocess.TimeoutExpired, tarfile.TarError) as exc:
        report('FAIL', str(exc))
        sys.exit(1)

# end of file
