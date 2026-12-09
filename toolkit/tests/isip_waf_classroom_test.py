#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
# file: tests/isip_waf_classroom_test.py
# revision history:
# 20261125 (NE): Private real-Nginx classroom and bulk-budget regression test.
# purpose: Non-root, loopback-only processes; no production data or services.
# Python 3.6 compatible. This is a limits test, not an Apache/Anubis test.

from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import shutil
import socket
from socketserver import ThreadingMixIn
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'scripts'))
import isip_waf_classroom as policy

DATA = (b'ISIP_CLASSROOM_TEST_ONLY\n' * 60000)[:1276235]
EXPECTED = hashlib.sha256(DATA).hexdigest()
RELEASE = threading.Event()
CONDITION = threading.Condition()
HELD = 0


class Backend(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    request_queue_size = 256


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        global HELD
        if '/hold' in self.path:
            with CONDITION:
                HELD += 1
                CONDITION.notify_all()
            try:
                if not RELEASE.wait(90):
                    self.send_error(504)
                    return
            finally:
                with CONDITION:
                    HELD -= 1
                    CONDITION.notify_all()
        payload = DATA if '/resources/data/' in self.path else b'classroom asset\n'
        self.send_response(200)
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


def request(port, path, ip='127.0.0.1', host='research.example.test'):
    connection = http.client.HTTPConnection(
        '127.0.0.1', port, timeout=20, source_address=(ip, 0))
    try:
        connection.request('GET', path, headers={'Host': host})
        response = connection.getresponse()
        body = response.read()
        return response.status, body
    finally:
        connection.close()


def wait_held(number):
    until = time.monotonic() + 15
    with CONDITION:
        while HELD < number:
            left = until - time.monotonic()
            if left <= 0:
                raise RuntimeError('Did not establish {} held bulk requests; got {}'.format(number, HELD))
            CONDITION.wait(min(left, .2))


def student(port, index):
    began = time.monotonic()
    paths = ['/courses/exam/index.html', '/images/exam-logo.png',
             '/courses/exam/style.css', '/courses/exam/app.js',
             '/courses/exam/resources/data/exam.zip']
    for path in paths:
        status, body = request(port, path)
        if status != 200:
            raise RuntimeError('Student {}: HTTP {} for {}'.format(index, status, path))
        if '/resources/data/' in path and hashlib.sha256(body).hexdigest() != EXPECTED:
            raise RuntimeError('Classroom dataset checksum mismatch')
    return time.monotonic() - began


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def fixture_check():
    # Match the observed thirteen-route layout and verify scoped changes.
    hosts = list(policy.HOSTS) + ['fixture{}.invalid'.format(i) for i in range(11)]
    fixture = 'events {}\nhttp {\n'
    for host in hosts:
        fixture += '''    server {
        server_name %s;
        location / {
            limit_req zone=isip_waf_requests burst=40 nodelay;
            limit_conn isip_waf_clients 16;
            limit_conn isip_waf_total 128;
            proxy_pass http://unix:/run/isip-waf-anubis/anubis.sock:;
        }
    }
''' % host
    fixture += '}\n'
    rendered = policy.render(fixture)
    assert rendered.count('limit_req zone=isip_waf_requests burst=40 nodelay;') == 11
    assert rendered.count('limit_req zone=isip_classroom_browse_rate burst=600 delay=120;') == 2
    assert rendered.count('limit_conn isip_waf_total 128;') == 13
    for host in hosts[2:]:
        original_block = fixture.split('server_name ' + host + ';')[1].split('    server {')[0]
        new_block = rendered.split('server_name ' + host + ';')[1].split('    server {')[0]
        assert original_block == new_block
    try:
        policy.render(rendered)
    except ValueError:
        pass
    else:
        raise RuntimeError('Repeated rendering should be refused')
    print('[PASS] Renderer changes only two target hosts; thirteen overall caps retained', flush=True)


def main():
    if os.geteuid() == 0:
        raise RuntimeError('Run this test as the ordinary project user, without sudo')
    nginx = shutil.which('nginx') or '/usr/sbin/nginx'
    if not Path(nginx).is_file():
        raise RuntimeError('Nginx executable not found')
    fixture_check()
    backend = Backend(('127.0.0.1', 0), Handler)
    threading.Thread(target=backend.serve_forever, daemon=True).start()
    frontend = None
    executor = ThreadPoolExecutor(max_workers=100)
    work = Path(tempfile.mkdtemp(prefix='isip-classroom-test-'))
    os.chmod(str(work), 0o700)
    port = free_port()
    report = {'scope': 'private Nginx limits only', 'live_services_changed': False}
    try:
        location = policy.REQUEST + '\n' + policy.CONNECTION
        config = '''worker_processes 1;
pid "%s/nginx.pid";
error_log "%s/error.log" warn;
events { worker_connections 1024; }
http {
    access_log off;
    client_body_temp_path "%s/client";
    proxy_temp_path "%s/proxy";
    fastcgi_temp_path "%s/fastcgi";
    uwsgi_temp_path "%s/uwsgi";
    scgi_temp_path "%s/scgi";
    limit_conn_zone $hostname zone=isip_waf_total:1m;
%s
    server {
        listen 127.0.0.1:%d;
        server_name research.example.test www.research.example.test;
        location / {
%s
            limit_conn isip_waf_total 128;
            limit_req_status 429;
            limit_conn_status 429;
            proxy_buffering off;
            proxy_read_timeout 90s;
            proxy_pass http://127.0.0.1:%d;
        }
    }
}
''' % (work, work, work, work, work, work, work, policy.HTTP, port, location, backend.server_port)
        path = work / 'nginx.conf'
        path.write_text(config)
        checked = subprocess.run([nginx, '-e', str(work / 'startup-error.log'), '-t', '-p', str(work) + '/', '-c', str(path)],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 universal_newlines=True)
        if checked.returncode:
            raise RuntimeError('Private syntax test failed: ' + checked.stderr)
        log = (work / 'process.log').open('w')
        frontend = subprocess.Popen([nginx, '-e', str(work / 'startup-error.log'), '-p', str(work) + '/', '-c', str(path),
                                     '-g', 'daemon off;'], stdout=log, stderr=log)
        for _ in range(100):
            if frontend.poll() is not None:
                raise RuntimeError('Private Nginx exited; inspect ' + str(work))
            try:
                with socket.create_connection(('127.0.0.1', port), timeout=.1):
                    break
            except OSError:
                time.sleep(.05)
        else:
            raise RuntimeError('Private Nginx did not become ready')

        # Hold bulk requests until the assertions finish; no large data transfer.
        held = [executor.submit(request, port, '/projects/datasets/data/hold') for _ in range(16)]
        wait_held(16)
        if request(port, '/projects/datasets/data/hold')[0] != 429:
            raise RuntimeError('Seventeenth bulk request was not rejected')
        held += [executor.submit(request, port, '/projects/datasets/data/hold',
                                 '127.0.0.2', 'www.research.example.test') for _ in range(16)]
        wait_held(32)
        if request(port, '/projects/datasets/data/hold', '127.0.0.3')[0] != 429:
            raise RuntimeError('Thirty-third aggregate bulk request was not rejected')
        print('[PASS] Bulk caps: 16 per IP and 32 across both ISIP hostnames', flush=True)

        began = time.monotonic()
        students = [executor.submit(student, port, index) for index in range(60)]
        times = [future.result(timeout=30) for future in students]
        report.update({'students_same_ip': 60, 'requests_per_student': 5,
                       'bulk_held_during_class': 32,
                       'class_seconds': round(time.monotonic()-began, 3),
                       'slowest_student_seconds': round(max(times), 3)})
        print('[PASS] 60 same-IP students: 300 HTTP 200 responses; 60 dataset checksums', flush=True)
        if request(port, '/courses/exam/index.html', '127.0.0.3')[0] != 200:
            raise RuntimeError('Independent client access failed')
        print('[PASS] Independent client can browse while bulk requests remain held', flush=True)
        RELEASE.set()
        for future in held:
            if future.result(timeout=10)[0] != 200:
                raise RuntimeError('Held request did not complete cleanly')
        if request(port, '/projects/datasets/data/after-release', '127.0.0.3')[0] != 200:
            raise RuntimeError('Download capacity did not recover')
        report['status'] = 'passed'
        print('[PASS] Bulk capacity recovers after requests complete', flush=True)
        print('[RESULT] ' + json.dumps(report, sort_keys=True), flush=True)
        print('[LIMITATION] No real Apache/Anubis/TLS, HTTP/2, authentication or exam application tested', flush=True)
    finally:
        RELEASE.set()
        if frontend is not None:
            if frontend.poll() is None:
                frontend.terminate()
                try:
                    frontend.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    frontend.kill()
                    frontend.wait()
            log.close()
        executor.shutdown(wait=True)
        backend.shutdown()
        backend.server_close()
        (work / 'result.json').write_text(json.dumps(report, indent=2) + '\n')
        print('[PRIVATE TEST FILES] ' + str(work), flush=True)


if __name__ == '__main__':
    try:
        main()
    except (Exception, KeyboardInterrupt) as error:
        raise SystemExit('[FAIL] ' + str(error))
# end of file
