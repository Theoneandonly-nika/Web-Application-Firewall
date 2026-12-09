#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
# Test dependent-frontend restoration using disposable files and mocked services.
# No real systemctl operation is permitted.

import contextlib
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
from unittest.mock import patch

import isip_waf_policy_update_selftest as fixtures

updater = fixtures.updater


def helper_tests():
    state = {'running': False, 'operations': []}

    def systemctl(args, **kwargs):
        assert args[0] == 'systemctl'
        assert args[-1] == 'isip-waf-nginx.service'
        assert 0 < kwargs['timeout'] <= 60
        if args[1] == 'show':
            value = 'active' if state['running'] else 'inactive'
            return SimpleNamespace(returncode=0, stdout=value, stderr='')
        assert args[1] in ('start', 'stop')
        state['operations'].append(args[1])
        state['running'] = args[1] == 'start'
        return SimpleNamespace(returncode=0, stdout='', stderr='')

    with patch.object(updater.subprocess, 'run', side_effect=systemctl):
        assert not updater.frontend_active()
        updater.frontend_restore(False)
        assert not state['operations']
        updater.frontend_restore(True)
        updater.frontend_restore(False)
        assert state['operations'] == ['start', 'stop']
        assert not state['running']
    print('[PASS] Real frontend helpers use bounded, dedicated-unit operations')


def model(directory, running=True, frontend=True):
    source, state, original = fixtures.fixture(directory, running)
    state.update(frontend=frontend, frontend_ops=[], start_failures=0)
    anubis_command = updater.service_command

    def command(operation):
        anubis_command(operation)
        if operation in ('restart', 'stop'):
            state['frontend'] = False

    def restore(desired):
        if desired:
            state['frontend_ops'].append('start')
            if state['start_failures']:
                state['start_failures'] -= 1
                raise ValueError('Simulated frontend start failure')
            state['frontend'] = True
        elif state['frontend']:
            state['frontend_ops'].append('stop')
            state['frontend'] = False

    updater.service_command = command
    updater.frontend_active = lambda: state['frontend']
    updater.frontend_restore = restore
    return source, state, original


def pending(source):
    real_replace = updater.replace

    def interrupt(path, content, mode):
        real_replace(path, content, mode)
        if path == updater.PENDING:
            raise KeyboardInterrupt()

    updater.replace = interrupt
    try:
        try:
            updater.update(source, True)
        except KeyboardInterrupt:
            pass
        else:
            raise AssertionError('Expected simulated interruption')
    finally:
        updater.replace = real_replace


def main():
    helper_tests()
    cases = (
        'active', 'frontend-off', 'both-off', 'inconsistent',
        'health-failure', 'start-failure', 'recovery-failure',
        'interrupted', 'invalid-record', 'legacy-record',
    )
    for case in cases:
        with tempfile.TemporaryDirectory(prefix='isip-policy-frontend-') as directory:
            source, state, original = model(
                directory,
                running=case not in ('both-off', 'inconsistent'),
                frontend=case not in ('frontend-off', 'both-off'))
            with patch.object(
                updater.subprocess, 'run',
                side_effect=AssertionError('Unexpected external command')
            ), contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                if case == 'inconsistent':
                    fixtures.fails(lambda: updater.update(source, True))
                    assert not updater.PENDING.exists()
                    assert updater.runtime.POLICY.read_bytes() == original

                elif case in ('interrupted', 'invalid-record', 'legacy-record'):
                    pending(source)
                    record = json.loads(updater.PENDING.read_text())
                    assert record['frontend_active'] is True
                    state['frontend'] = False
                    if case == 'invalid-record':
                        record['frontend_active'] = 'yes'
                        updater.PENDING.write_text(json.dumps(record))
                        fixtures.fails(updater.recover)
                        assert updater.PENDING.exists()
                        assert not state['operations']
                    else:
                        if case == 'legacy-record':
                            del record['frontend_active']
                            updater.PENDING.write_text(json.dumps(record))
                        updater.recover()
                        assert not updater.PENDING.exists()
                        assert state['frontend'] == (case != 'legacy-record')
                        assert updater.runtime.POLICY.read_bytes() == original

                elif case in ('health-failure', 'start-failure', 'recovery-failure'):
                    state['fail_health'] = case == 'health-failure'
                    state['start_failures'] = {
                        'health-failure': 0,
                        'start-failure': 1,
                        'recovery-failure': 2,
                    }[case]
                    fixtures.fails(lambda: updater.update(source, True))
                    assert updater.runtime.POLICY.read_bytes() == original
                    if case == 'recovery-failure':
                        assert updater.PENDING.exists()
                        updater.recover()
                    assert state['frontend']
                    assert not updater.PENDING.exists()

                else:
                    updater.update(source, True)
                    assert state['frontend'] == (case == 'active')
                    assert not updater.PENDING.exists()
                    records = list(updater.HISTORY.glob('*.json'))
                    assert len(records) == 1
                    record = json.loads(records[0].read_text())
                    assert record['frontend_active'] == (case == 'active')

            print('[PASS] Frontend transaction fixture: ' + case)

    print('[PASS] Frontend fixtures completed; no host services operated')


if __name__ == '__main__':
    main()
