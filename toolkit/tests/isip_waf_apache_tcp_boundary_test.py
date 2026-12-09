#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: /home/example-user/isip_waf/tests/isip_waf_apache_tcp_boundary_test.py
#
# purpose: Rehearse loopback TCP access control in a separate network namespace.
#
# safety: This program requires root, but refuses to change iptables unless
#         it is running inside a different network namespace from its parent.
#         It creates no host firewall rules and starts no production services.
#
# limitations: The responder is Python, not Apache. The authorized client
#              simulates an Anubis process with the nginx primary group.
#              The experiment proves a scoped firewall rule, not deployment.
#
# revision history:
# 20261107 (NE): initial isolated loopback TCP authorization rehearsal.
#
# import standard library modules.
import argparse
import grp
import inspect
import json
import os
import pwd
import shutil
import socket
import socketserver
import subprocess
import sys
import threading

# define the selected loopback host.
HOST = '127.0.0.1'

# define the source header used to test forged identity claims.
FORGED_IP = '203.0.113.77'

# describe unexpected failures clearly.
def fail(message):
    raise RuntimeError(message)

# execute a subprocess without using a shell.
def command(arguments, timeout=8):
    result = subprocess.run(arguments, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, universal_newlines=True,
                            timeout=timeout)
    # fail when a system command is rejected.
    if result.returncode != 0:
        fail('{}: {}'.format(' '.join(arguments), result.stderr.strip()))
    # return the output for inspection.
    return result.stdout.strip()

# serve a minimal fixed response without trusting HTTP headers.
class Handler(socketserver.BaseRequestHandler):
    # handle one bounded HTTP request.
    def handle(self):
        # prevent a stalled request from blocking shutdown indefinitely.
        self.request.settimeout(3)
        # read enough data for this fixed request.
        request = self.request.recv(4096)
        # skip an empty connection.
        if not request:
            return
        # return an unambiguous test marker.
        body = b'ISIP_WAF_TCP_BOUNDARY_OK'
        # assemble the test response.
        response = (b'HTTP/1.1 200 OK\r\nContent-Length: ' +
                    str(len(body)).encode('ascii') +
                    b'\r\nConnection: close\r\n\r\n' + body)
        # transmit the response.
        self.request.sendall(response)

# allow repeated experiments to use a local listener.
class Server(socketserver.ThreadingTCPServer):
    # keep the listener local to the namespace.
    allow_reuse_address = True
    # do not wait for individual handlers during shutdown.
    daemon_threads = True

# perform one connection attempt as a dedicated test identity.
def probe_child(port):
    # make an outgoing TCP connection to the disposable backend.
    try:
        # use a bounded connection timeout.
        with socket.create_connection((HOST, port), timeout=2) as client:
            # send a forged header to distinguish reachability from identity.
            request = ('GET / HTTP/1.1\r\nHost: test.invalid\r\n'
                       'X-Forwarded-For: {}\r\n'
                       'Connection: close\r\n\r\n').format(FORGED_IP)
            # submit the test request.
            client.sendall(request.encode('ascii'))
            # read one response chunk.
            response = client.recv(4096)
        # check the exact server marker.
        return {'connected': b'ISIP_WAF_TCP_BOUNDARY_OK' in response,
                'error': ''}
    # report rejected connections without treating them as script crashes.
    except OSError as error:
        # retain the operating system reason.
        return {'connected': False, 'error': '{}: {}'.format(
            type(error).__name__, str(error))}

# discard privileged credentials in the child before probing.
def drop_privileges(username):
    # read the account from the operating-system user database.
    account = pwd.getpwnam(username)
    # avoid inheriting supplementary privileged groups.
    os.setgroups([])
    # set the target account primary group.
    os.setgid(account.pw_gid)
    # set the target account user ID.
    os.setuid(account.pw_uid)

# run a probe under an existing service user.
def probe_as(username, port):
    # Build a standalone probe without requiring access to this file.
    probe_code = (
        'import json\n'
        'import socket\n'
        'import sys\n'
        'HOST = {!r}\n'.format(HOST) +
        'FORGED_IP = {!r}\n'.format(FORGED_IP) +
        inspect.getsource(probe_child) +
        '\nprint(json.dumps(probe_child(int(sys.argv[1]))))\n'
    )

    # Execute the probe after dropping to the selected service identity.
    result = subprocess.run(
        [sys.executable, '-c', probe_code, str(port)],
        preexec_fn=lambda: drop_privileges(username),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        timeout=6
    )
    # distinguish missing probe execution from denied TCP access.
    if result.returncode != 0:
        fail('Probe as {} failed: {}'.format(username, result.stderr))
    # decode the unprivileged result.
    return json.loads(result.stdout)

# execute the actual firewall test inside the new namespace.
def namespace_test(parent_namespace):
    # refuse all network modifications in the host namespace.
    current_namespace = os.readlink('/proc/self/ns/net')
    # identify the system manager namespace as an additional safety reference.
    init_namespace = os.readlink('/proc/1/ns/net')
    # check both the caller and system manager before any firewall change.
    if current_namespace in (parent_namespace, init_namespace):
        fail('Refusing firewall changes: network namespace was not isolated')
    # report the isolated namespace boundary.
    print('[PASS] Separate network namespace established', flush=True)
    # bring up only the isolated loopback interface.
    command(['ip', 'link', 'set', 'lo', 'up'])
    # verify that both accounts exist.
    allowed = pwd.getpwnam('nginx')
    # confirm the authorized group identity.
    group_id = grp.getgrnam('nginx').gr_gid
    # avoid false assumptions about the service account primary group.
    if allowed.pw_gid != group_id:
        fail('nginx user primary group differs from nginx group')
    # verify that the rejected account is a different group.
    rejected = pwd.getpwnam('apache')
    # fail closed when the two accounts are not distinct.
    if rejected.pw_gid == group_id:
        fail('apache currently has the authorized primary group')
    # create a backend visible only inside the isolated namespace.
    server = Server((HOST, 0), Handler)
    # obtain a kernel-allocated, non-production TCP port.
    port = server.server_address[1]
    # launch the listener in a local thread.
    thread = threading.Thread(target=server.serve_forever)
    # mark the thread as non-blocking during interpreter termination.
    thread.daemon = True
    # start serving test connections.
    thread.start()
    # always close the test listener.
    try:
        # confirm the test has a meaningful baseline before enforcement.
        for username in ('nginx', 'apache'):
            # test both identities without any added firewall rule.
            result = probe_as(username, port)
            # reject any unexpected baseline denial.
            if not result['connected']:
                fail('Baseline connection for {} failed: {}'.format(
                    username, result['error']))
        # report that the baseline is valid.
        print('[PASS] Baseline: nginx and apache both reach isolated TCP backend',
              flush=True)
        # add a narrowly scoped OUTPUT rule in this namespace only.
        command(['iptables', '-I', 'OUTPUT', '1', '-o', 'lo', '-d', HOST,
                 '-p', 'tcp', '--dport', str(port), '-m', 'owner',
                 '!', '--gid-owner', str(group_id), '-j', 'REJECT',
                 '--reject-with', 'tcp-reset'])
        # ensure the authorized group retains access after enforcement.
        authorized = probe_as('nginx', port)
        # reject an unexpected authorized denial.
        if not authorized['connected']:
            fail('nginx group was incorrectly blocked: {}'.format(
                authorized['error']))
        # report the authorized connectivity result.
        print('[PASS] nginx group reached TCP backend after OUTPUT filtering',
              flush=True)
        # check the unauthorized apache account.
        unauthorized = probe_as('apache', port)
        # fail if an unauthorized client can still reach the backend.
        if unauthorized['connected']:
            fail('apache bypassed restricted TCP backend')
        # confirm a genuine connection error was captured.
        if not unauthorized['error']:
            fail('apache probe lacked connection-denial evidence')
        # report the enforced denial.
        print('[PASS] apache identity denied direct TCP backend access',
              flush=True)
        # record what the isolation test did not establish.
        print('[BLOCKED] Real Apache and DynamicUser Anubis not exercised',
              flush=True)
        # identify limitations of group-based network authorization.
        print('[INFO] Other nginx-group processes would also be authorized',
              flush=True)
        # make clear that spoofed HTTP headers are irrelevant after denial.
        print('[PASS] Unauthorized client could not inject forged forwarding headers',
              flush=True)
        # confirm successful isolated enforcement.
        print('[PASS] Isolated TCP access-control rehearsal completed',
              flush=True)
    # clean up the disposable server; namespace rules disappear on exit.
    finally:
        # stop serving.
        server.shutdown()
        # close the TCP listening socket.
        server.server_close()
        # join the handler thread.
        thread.join(timeout=3)

# select the privileged launcher or unprivileged probe.
def main():
    # parse only explicitly supported arguments.
    parser = argparse.ArgumentParser()
    # mark the child probe request.
    parser.add_argument('--probe', action='store_true')
    # mark the isolated namespace execution.
    parser.add_argument('--namespace', action='store_true')
    # pass the parent network namespace identity.
    parser.add_argument('--parent-namespace', default='')
    # pass the dynamic test TCP port.
    parser.add_argument('--port', type=int, default=0)
    # obtain validated arguments.
    args = parser.parse_args()
    # execute a child identity probe.
    if args.probe:
        # return the probe results as JSON.
        print(json.dumps(probe_child(args.port)))
        # indicate successful probe execution even for a denied connection.
        return 0
    # execute only within a separate network namespace.
    if args.namespace:
        # require a caller-provided host namespace identity.
        if not args.parent_namespace:
            fail('Missing original namespace identity')
        # perform the isolated enforcement test.
        namespace_test(args.parent_namespace)
        # return the completed result.
        return 0
    # enforce explicit administrative review before namespace creation.
    if os.geteuid() != 0:
        fail('Root required: run only after reviewing this test')
    # validate required system tools before attempting the experiment.
    for executable in ('unshare', 'ip', 'iptables'):
        # abort if a prerequisite is missing.
        if shutil.which(executable) is None:
            fail('Missing required executable: {}'.format(executable))
    # retain the host namespace identity for the safety guard.
    parent_namespace = os.readlink('/proc/self/ns/net')
    # create a child network namespace that cannot modify host rules.
    result = subprocess.run(['unshare', '--net', '--fork', sys.executable,
                             os.path.realpath(__file__), '--namespace',
                             '--parent-namespace', parent_namespace],
                            timeout=30)
    # preserve any nonzero test outcome.
    if result.returncode != 0:
        fail('Isolated child failed with exit status {}'.format(
            result.returncode))
    # report the automatic namespace lifecycle.
    print('[PASS] Namespace exited; isolated firewall rules discarded')
    # return a successful test run.
    return 0

# handle execution and failures without a Python traceback for known errors.
if __name__ == '__main__':
    # run the entry point.
    try:
        # propagate a meaningful exit status.
        sys.exit(main())
    # display a concise failure result.
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
        # report unexpected environmental or assertion failures.
        print('[FAIL] {}'.format(error), file=sys.stderr)
        # report failure to the caller.
        sys.exit(1)

# end of file
