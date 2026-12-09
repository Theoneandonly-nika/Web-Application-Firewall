#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: tests/isip_waf_mini_patch_2_selftest.py
#
# revision history:
# 20261113 (NE): Add read-only Anubis runtime-generation negative tests.
#
# purpose: Test generated environment, privileged bootstrap, exact site scope
#          and private-file source safety without modifying host services.
#------------------------------------------------------------------------------

import importlib.util
from pathlib import Path
import tempfile
import os

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / 'scripts/isip_waf_prepare_active_anubis.py'


def main():
    # Load the real helper from the project scripts directory.
    spec = importlib.util.spec_from_file_location('isip_waf_prepare_active_anubis', str(SOURCE))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    # Check exact hostname scope and secure key location.
    environment = module.render_env().decode()
    assert environment.count('REDIRECT_DOMAINS=') == 1
    assert 'REDIRECT_DOMAINS=' + ','.join(module.HOSTS) in environment
    assert len(module.HOSTS) == len(set(module.HOSTS)) == 13
    assert 'retired.example.test' not in environment
    assert 'TARGET=https://127.0.0.1:443' in environment
    assert 'TARGET_INSECURE_SKIP_VERIFY=false' in environment
    assert 'POLICY_FNAME=/run/isip-waf-anubis/policy.yaml' in environment
    assert 'ED25519_PRIVATE_KEY_HEX_FILE=/run/isip-waf-anubis/signing.hex' in environment
    assert 'BIND=/run/isip-waf-anubis/anubis.sock' in environment
    assert 'SOCKET_MODE=0660' in environment
    print('[PASS] Exact 13-host environment, verified TLS and runtime private paths')

    # Verify bootstrap Python syntax without running privileged operations.
    compile(module.BOOTSTRAP_SOURCE, 'generated-bootstrap.py', 'exec')
    assert 'os.fchown' in module.BOOTSTRAP_SOURCE
    assert "('policy.yaml', policy, 0o600)" in module.BOOTSTRAP_SOURCE
    assert 'os.replace' in module.BOOTSTRAP_SOURCE
    assert 'ExecStartPre=+/usr/bin/python3' in module.render_dropin().decode()
    print('[PASS] DynamicUser root-bootstrap syntax and private key/policy delivery')

    # Reject group/world-writable policy and accept restricted regular input.
    with tempfile.TemporaryDirectory(prefix='isip-anubis-test-') as tmp:
        policy = Path(tmp) / 'policy.yaml'
        policy.write_text('bots:\n  - name: test\n    expression: "true"\n    action: CHALLENGE\n')
        policy.chmod(0o600)
        assert module.safe_source(policy)
        policy.chmod(0o666)
        try:
            module.safe_source(policy)
        except ValueError:
            print('[PASS] Writable policy source rejected')
        else:
            raise AssertionError('Unsafe policy source was accepted')

    print('[PASS] Mini-patch 2 static tests complete; no host files changed')


if __name__ == '__main__':
    main()

# end of file
