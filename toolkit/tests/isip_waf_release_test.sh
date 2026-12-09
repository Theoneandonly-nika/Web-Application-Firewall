#!/bin/bash
# Public reference export: identifiers and deployment pins normalized.
#
# file: isip_waf/tests/isip_waf_release_test.sh
#
# revision history:
#
# 20261106 (NE): record configuration-bound regression evidence
# 20261105 (NE): add lifecycle state safety regression
# 20261105 (NE): initial consolidated release regression runner
#
# Run the nine experimental WAFctl regression suites sequentially.
# Record configuration fingerprints before testing and after each suite.
# Capture actual suite exit codes and write a private JSON evidence record.
# This is test evidence, not an immutable release or deployment approval.
# Never modify production services or package credentials.
#------------------------------------------------------------------------------

# reject unset values and failed pipelines
#
set -uo pipefail

# create private files by default
#
umask 077

# resolve the project from this script rather than from the login shell
#
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)" || exit 1
#
ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)" || exit 1
#
STAGE="${ROOT}/staging/experiment-01"
#
TESTS="${ROOT}/tests"
#
WAFCTL="${ROOT}/scripts/isip_wafctl.sh"
#
STATE="${STAGE}/lifecycle/processes"
#
NGINX_CONF="${STAGE}/nginx.conf"
#
ANUBIS_ENV="${STAGE}/anubis.env"
#
POLICY="${ROOT}/config/candidates/experiment-01/anubis/policy.yaml"
#
LOG_DIR=""
#
PASSED=0
#
FAILED=0
#
CLEAN=0
#
STABLE=1
#
NGINX_BEFORE=""
#
ENV_BEFORE=""
#
POLICY_BEFORE=""

# preserve the original suite sequence
#
SUITES=(
    isip_waf_selftest.sh
    isip_waf_state_test.sh
    isip_waf_lifecycle_test.sh
    isip_waf_failure_test.sh
    isip_waf_crash_test.sh
    isip_waf_recovery_test.sh
    isip_waf_integration_test.sh
    isip_waf_https_integration_test.sh
    isip_waf_security_test.sh
)

# report errors without printing configuration contents
#
fail() {
    # display a diagnostic on standard error
    #
    printf '[FAIL] %s\n' "$1" >&2
}

# require a readable regular file that is not a symbolic link
#
regular_file() {
    # check the supplied file path
    #
    [[ -f "$1" && -r "$1" && ! -L "$1" ]]
}

# inspect the four experimental TCP listeners
#
listeners_present() {
    # fail closed if listener inspection fails
    #
    local inventory=""
    #
    inventory=$(ss -H -lnt \
        '( sport = :8084 or sport = :8445 or sport = :8926 or sport = :9093 )' \
        2>/dev/null) || return 0
    #
    [[ -n "$inventory" ]]
}

# verify no experimental lifecycle state or listeners remain
#
verify_stopped() {
    # hold the controller's status output
    #
    local status=""
    #
    [[ ! -e "$STATE" && ! -L "$STATE" ]] || return 1
    #
    ! listeners_present || return 1
    #
    status=$(bash "$WAFCTL" status experiment-01 2>&1) || return 1
    #
    [[ "$status" == *"Experiment stopped"* ]]
}

# calculate SHA-256 without displaying file contents
#
fingerprint() {
    # reject unavailable or symbolic-link inputs
    #
    regular_file "$1" || return 1
    #
    sha256sum -- "$1" | awk '{print $1}'
}

# compare all monitored files with the starting fingerprints
#
verify_fingerprints() {
    # collect the current three hashes
    #
    local nginx_now="" env_now="" policy_now=""
    #
    nginx_now=$(fingerprint "$NGINX_CONF") || return 1
    #
    env_now=$(fingerprint "$ANUBIS_ENV") || return 1
    #
    policy_now=$(fingerprint "$POLICY") || return 1
    #
    [[ "$nginx_now" == "$NGINX_BEFORE" &&
       "$env_now" == "$ENV_BEFORE" &&
       "$policy_now" == "$POLICY_BEFORE" ]]
}

# record a suite's actual execution status
#
record_suite() {
    # store the name, exit code and outcome in a private TSV file
    #
    printf '%s\t%s\t%s\n' "$1" "$2" "$3" >> "${LOG_DIR}/suite-results.tsv"
}

# validate prerequisites without changing runtime state
#
if [[ "$EUID" -eq 0 ]]; then
    # refuse privileged execution
    #
    fail 'Do not run release tests as root.'
    #
    exit 1
fi
#
if [[ ! -d "$STAGE" || -L "$STAGE" ]] ||
   ! regular_file "$WAFCTL"; then
    # reject missing or linked control paths
    #
    fail 'Experimental staging directory or controller unavailable.'
    #
    exit 1
fi
#
for utility in ss sha256sum awk python3 mktemp; do
    # require tools needed for safe assessment and evidence writing
    #
    command -v "$utility" >/dev/null 2>&1 || {
        fail "Required utility unavailable: $utility"
        exit 1
    }
done
#
if ! verify_stopped; then
    # never begin testing an active experiment
    #
    fail 'Experimental environment is not cleanly stopped.'
    #
    exit 1
fi
#
for suite in "${SUITES[@]}"; do
    # check every suite before executing any one of them
    #
    regular_file "${TESTS}/${suite}" || {
        fail "Missing or linked suite: $suite"
        exit 1
    }
    #
    bash -n "${TESTS}/${suite}" || {
        fail "Invalid suite syntax: $suite"
        exit 1
    }
done

# require the candidate-owned policy and staged runtime inputs
#
for file in "$NGINX_CONF" "$ANUBIS_ENV" "$POLICY"; do
    # refuse absent or symbolic-link configuration files
    #
    regular_file "$file" || {
        fail "Required configuration unavailable: $file"
        exit 1
    }
done

# confirm exactly one policy reference points to the candidate-owned policy
#
if ! awk -v expected="POLICY_FNAME=${POLICY}" '
    /^POLICY_FNAME=/ { count++; if ($0 != expected) bad=1 }
    END { exit !(count == 1 && !bad) }
' "$ANUBIS_ENV"; then
    # do not test against a shared or unexpected policy path
    #
    fail 'Staged Anubis environment does not use the candidate policy.'
    #
    exit 1
fi

# snapshot configuration fingerprints before the first suite
#
NGINX_BEFORE=$(fingerprint "$NGINX_CONF") || exit 1
#
ENV_BEFORE=$(fingerprint "$ANUBIS_ENV") || exit 1
#
POLICY_BEFORE=$(fingerprint "$POLICY") || exit 1

# create unique private evidence and log directory
#
LOG_DIR=$(mktemp -d "${STAGE}/release-test.XXXXXXXX") || exit 1

# display the run heading
#
printf '\nISIP WAFctl RELEASE REGRESSION\n'
#
printf '%s\n' '----------------------------------------'
#
printf 'Suites scheduled: %d\n' "${#SUITES[@]}"
#
printf 'Environment: experiment-01\n'
#
printf 'Release logs: %s\n' "$LOG_DIR"
#
printf '[INFO] Monitoring Nginx, staged Anubis environment, and candidate policy.\n'

# run every suite sequentially without reusing active listener state
#
for suite in "${SUITES[@]}"; do
    # refuse state or configuration drift before a suite
    #
    if ! verify_stopped || ! verify_fingerprints; then
        # record a failed precondition rather than running another suite
        #
        fail "Environment or configuration changed before $suite."
        #
        FAILED=$((FAILED + 1))
        #
        STABLE=0
        #
        record_suite "$suite" 90 'precondition-failed'
        #
        break
    fi

    # show the suite currently under test
    #
    printf '\nRUNNING: %s\n' "$suite"
    #
    printf '%s\n' '----------------------------------------'

    # capture the real test exit code and full diagnostic output
    #
    if bash "${TESTS}/${suite}" > "${LOG_DIR}/${suite}.log" 2>&1; then
        # record successful command completion
        #
        result=0
    else
        # preserve the nonzero exit code from the suite
        #
        result=$?
    fi

    # require stable configuration after each suite, including failures
    #
    if ! verify_fingerprints; then
        # reject a suite that changed a monitored configuration
        #
        STABLE=0
        #
        result=92
        #
        fail "Configuration changed during $suite."
    fi

    # require the suite to leave the experiment stopped
    #
    if ! verify_stopped; then
        # flag dirty state without attempting to terminate unknown processes
        #
        fail "Experimental environment not stopped after $suite."
        #
        result=91
    fi

    # report success only if suite, cleanup and fingerprints all passed
    #
    if [[ "$result" -eq 0 && "$STABLE" -eq 1 ]]; then
        # count and record the passing suite
        #
        PASSED=$((PASSED + 1))
        #
        record_suite "$suite" 0 'passed'
        #
        printf '[PASS] %s\n' "$suite"
    else
        # preserve failure diagnostics without changing service state
        #
        cat "${LOG_DIR}/${suite}.log"
        #
        FAILED=$((FAILED + 1))
        #
        record_suite "$suite" "$result" 'failed'
        #
        fail "$suite"
        #
        break
    fi
done

# assess the final stopped state and input stability
#
if verify_stopped; then
    # mark clean final state
    #
    CLEAN=1
else
    # retain diagnostic state for manual investigation
    #
    fail 'Final experimental state is not clean.'
fi
#
if ! verify_fingerprints; then
    # detect any configuration drift before publishing evidence
    #
    STABLE=0
    #
    fail 'A monitored configuration changed during the regression.'
fi

# publish JSON evidence using a small Python serializer
#
# The serializer hashes the logs, but never embeds their contents.
#
if ! python3 - "$LOG_DIR" "$NGINX_CONF" "$ANUBIS_ENV" "$POLICY" \
    "$NGINX_BEFORE" "$ENV_BEFORE" "$POLICY_BEFORE" \
    "$PASSED" "$FAILED" "$CLEAN" "$STABLE" <<'PY'
import hashlib
import json
import os
from pathlib import Path
import sys
from datetime import datetime, timezone

(log_dir, nginx, env, policy, nginx_before, env_before,
 policy_before, passed, failed, clean, stable) = sys.argv[1:]

root = Path(log_dir)
results = []

def digest(path):
    if path.is_symlink() or not path.is_file():
        return None
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()

status_file = root / 'suite-results.tsv'
if status_file.exists() and not status_file.is_symlink():
    for line in status_file.read_text().splitlines():
        name, exit_code, outcome = line.split('\t')
        logfile = root / (name + '.log')
        results.append({
            'suite': name,
            'exit_code': int(exit_code),
            'outcome': outcome,
            'log_sha256': digest(logfile),
        })

before = {'nginx': nginx_before, 'anubis_env': env_before,
          'anubis_policy': policy_before}
after = {'nginx': digest(Path(nginx)),
         'anubis_env': digest(Path(env)),
         'anubis_policy': digest(Path(policy))}
complete = (int(passed) == 9 and int(failed) == 0 and
            len(results) == 9 and all(r['outcome'] == 'passed' for r in results))
verified = (complete and int(clean) == 1 and int(stable) == 1 and
            before == after)
record = {
    'schema': 'isip-waf-regression-evidence-v2',
    'candidate': 'experiment-01',
    'recorded_at_utc': datetime.now(timezone.utc).isoformat(),
    'result': 'passed' if verified else 'failed',
    'suites_scheduled': 9,
    'suites_passed': int(passed),
    'suites_failed': int(failed),
    'final_environment_stopped': bool(int(clean)),
    'monitored_configurations_stable': bool(int(stable)) and before == after,
    'sha256_before': before,
    'sha256_after': after,
    'suites': results,
    'limitations': [
        'Only three selected configuration files are monitored.',
        'This is not a frozen or hermetic filesystem snapshot.',
        'TLS credentials and external runtime dependencies are not captured.',
        'A file hash does not prove a process consumed that file.',
        'This evidence does not authorize production deployment.',
    ],
}

# Exclusive creation avoids overwriting any existing evidence.
output = root / 'regression-evidence.json'
with output.open('x', encoding='utf-8') as stream:
    json.dump(record, stream, indent=2)
    stream.write('\n')
os.chmod(output, 0o600)
print(f'[INFO] Regression evidence: {output}')
PY
then
    # refuse success if evidence serialization failed
    #
    fail 'Could not publish regression evidence.'
    #
    exit 1
fi

# summarize the outcome and diagnostic location
#
printf '\nISIP WAFctl RELEASE SUMMARY\n'
#
printf '%s\n' '----------------------------------------'
#
printf 'Suites passed: %d\n' "$PASSED"
#
printf 'Suites failed: %d\n' "$FAILED"
#
printf 'Suites scheduled: %d\n' "${#SUITES[@]}"
#
printf 'Diagnostic logs: %s\n' "$LOG_DIR"

# refuse success unless every safety condition has passed
#
if [[ "$PASSED" -ne "${#SUITES[@]}" || "$FAILED" -ne 0 ||
      "$CLEAN" -ne 1 || "$STABLE" -ne 1 ]]; then
    # report incomplete or invalid regression
    #
    fail 'Release regression incomplete or configuration drift detected.'
    #
    exit 1
fi

# report actual passing regression without claiming deployability
#
printf '[PASS] All release regression suites passed.\n'
#
printf '[PASS] Experimental environment cleanly stopped.\n'
#
printf '[PASS] Monitored configuration fingerprints remained stable.\n'
#
exit 0

# end of file
