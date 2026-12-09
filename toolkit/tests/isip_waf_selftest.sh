#!/bin/bash
# Public reference export: identifiers and deployment pins normalized.
#
# file: isip_waf/tests/isip_waf_selftest.sh
#
# revision history:
#
# 20261103 (NE): added isolated configuration snapshot regression tests
# 20261103 (NE): added shared configuration library to test workspace
# 20261103 (NE): corrected literal manifest value regression test
# 20261103 (NE): initial version
#
# This script runs WAFctl regression tests in a disposable project.
# It checks existing management commands and manifest-only snapshots.
# It never modifies registered environments or running services.
#------------------------------------------------------------------------------

# reject unset variables and failed pipelines
#
set -u
set -o pipefail

# protect temporary test files
#
umask 077

# locate the original project and its utilities
#
TEST_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
WAF_ROOT="$(cd -- "${TEST_DIR}/.." && pwd)"
SCRIPT_DIR="${WAF_ROOT}/scripts"
CONFIG_LIB="${WAF_ROOT}/lib/isip_waf_config.sh"

# initialize test result counters
#
PASSED=0
FAILED=0

# report an assertion that passed
#
pass() {
    # display the successful assertion
    #
    printf '[PASS] %s\n' "$1"
    PASSED=$((PASSED + 1))
}

# report an assertion that failed
#
fail() {
    # display the failed assertion
    #
    printf '[FAIL] %s\n' "$1"
    FAILED=$((FAILED + 1))
}

# execute a command expected to succeed, saving its output
#
expect_success() {
    # extract the test label
    #
    local label="$1"
    shift

    # execute and classify the command result
    #
    if "$@" > "$OUTPUT_FILE" 2>&1; then
        pass "$label"
    else
        fail "$label"
        printf '  command output: %s\n' "$(head -n 1 "$OUTPUT_FILE")" >&2
    fi
}

# execute a command expected to fail, saving its output
#
expect_failure() {
    # extract the test label
    #
    local label="$1"
    shift

    # execute and classify the command result
    #
    if "$@" > "$OUTPUT_FILE" 2>&1; then
        fail "$label"
    else
        pass "$label"
    fi
}

# verify that the last command output contains literal text
#
expect_output() {
    # save the label and expected text
    #
    local label="$1"
    local expected="$2"

    # search the captured output without regular expressions
    #
    if grep -Fq -- "$expected" "$OUTPUT_FILE"; then
        pass "$label"
    else
        fail "$label"
    fi
}

# create a private temporary project
#
if ! WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/isip-waf-selftest.XXXXXXXX"); then
    # reject workspace creation failure
    #
    printf 'error: cannot create temporary test directory\n' >&2
    exit 1
fi

# clean up only the directory allocated for this run
#
cleanup() {
    # delete the disposable project
    #
    rm -rf -- "$WORK_DIR"
}

# arrange cleanup at exit
#
trap cleanup EXIT

# create the synthetic project structure
#
if ! mkdir -p \
    "$WORK_DIR/scripts" \
    "$WORK_DIR/lib" \
    "$WORK_DIR/config/environments/example" \
    "$WORK_DIR/config/candidates"; then
    # report an unsuccessful setup
    #
    printf 'error: cannot create test directories\n' >&2
    exit 1
fi

# list the required management utilities
#
UTILITIES=(
    isip_wafctl.sh
    isip_waf_inspect.sh
    isip_waf_clone.sh
    isip_waf_diff.sh
    isip_waf_validate.sh
    isip_waf_plan.sh
    isip_waf_snapshot.sh
)

# copy source utilities into the disposable project
#
for utility in "${UTILITIES[@]}"; do
    # reject missing or unreadable source utilities
    #
    if [[ ! -f "${SCRIPT_DIR}/${utility}" || ! -r "${SCRIPT_DIR}/${utility}" ]]; then
        printf 'error: missing utility: %s\n' "$utility" >&2
        exit 1
    fi

    # copy without modifying the original source file
    #
    if ! cp -- "${SCRIPT_DIR}/${utility}" "$WORK_DIR/scripts/"; then
        printf 'error: cannot copy utility: %s\n' "$utility" >&2
        exit 1
    fi
done

# require an available shared library
#
if [[ ! -f "$CONFIG_LIB" || ! -r "$CONFIG_LIB" ]]; then
    # report the missing library
    #
    printf 'error: configuration library unavailable\n' >&2
    exit 1
fi

# copy the shared library into the disposable project
#
if ! cp -- "$CONFIG_LIB" "$WORK_DIR/lib/"; then
    # report a failed copy
    #
    printf 'error: cannot copy configuration library\n' >&2
    exit 1
fi

# define test paths
#
WAFCTL="${WORK_DIR}/scripts/isip_wafctl.sh"
OUTPUT_FILE="${WORK_DIR}/test-output.txt"
SOURCE_FILE="${WORK_DIR}/config/environments/example/example.env"
CANDIDATE_FILE="${WORK_DIR}/config/candidates/test-candidate/test-candidate.env"
SNAPSHOT_ROOT="${WORK_DIR}/snapshots/example"

# generate the synthetic registered environment
#
cat > "$SOURCE_FILE" <<'MANIFEST'
# file: synthetic test environment
#
# revision history:
#
# 20261103 (NE): initial version
#
# This manifest is used only by the WAFctl regression suite.
#------------------------------------------------------------------------------

# define the environment identity
#
WAF_ENV_NAME="example"
WAF_ENV_MODE="shadow"

# define the Nginx configuration
#
WAF_NGINX_CONF="/etc/nginx/example/nginx.conf"
WAF_NGINX_PID="/run/nginx-example.pid"
WAF_NGINX_BIND="127.0.0.1"
WAF_NGINX_HTTP_PORT="18001"
WAF_NGINX_HTTPS_PORT="18443"

# define the Anubis configuration
#
WAF_ANUBIS_UNIT="maintainer2@example.test"
WAF_ANUBIS_ENV="/etc/anubis/example.env"
WAF_ANUBIS_BIND="127.0.0.1"
WAF_ANUBIS_PORT="18921"
WAF_ANUBIS_METRICS_PORT="19091"

# define the synthetic Apache backend
#
WAF_APACHE_BACKEND="http://127.0.0.1:18080"

#
# end of file
MANIFEST

# display the test heading
#
printf '\nISIP WAFctl REGRESSION TESTS\n'
printf '%s\n' '----------------------------------------'

# check shell syntax without executing programs
#
printf '\nSCRIPT SYNTAX\n'
for utility in "${UTILITIES[@]}"; do
    # validate each management utility
    #
    if bash -n "${WORK_DIR}/scripts/${utility}"; then
        pass "Syntax: $utility"
    else
        fail "Syntax: $utility"
    fi
done

# validate shared library syntax
#
if bash -n "$WORK_DIR/lib/isip_waf_config.sh"; then
    pass 'Syntax: isip_waf_config.sh'
else
    fail 'Syntax: isip_waf_config.sh'
fi

# verify environment discovery
#
printf '\nENVIRONMENT DISCOVERY\n'
expect_success 'List environments' bash "$WAFCTL" list
expect_output 'Discover example environment' 'example'

# verify draft creation and failure cases
#
printf '\nCANDIDATE MANAGEMENT\n'
expect_success 'Clone environment' bash "$WAFCTL" clone example test-candidate
if [[ -f "$CANDIDATE_FILE" ]]; then
    pass 'Candidate manifest created'
else
    fail 'Candidate manifest created'
    exit 1
fi
if grep -Fxq 'WAF_ENV_NAME="test-candidate"' "$CANDIDATE_FILE"; then
    pass 'Candidate identity updated'
else
    fail 'Candidate identity updated'
fi
if grep -Fxq 'WAF_ENV_NAME="example"' "$SOURCE_FILE"; then
    pass 'Source environment preserved'
else
    fail 'Source environment preserved'
fi
expect_failure 'Reject duplicate candidate' bash "$WAFCTL" clone example test-candidate
expect_failure 'Reject unsafe candidate name' bash "$WAFCTL" clone example ../invalid

# verify configuration comparison
#
printf '\nCONFIGURATION COMPARISON\n'
expect_success 'Compare source and candidate' bash "$WAFCTL" diff example test-candidate
expect_output 'Identify three draft changes' 'Changed settings: 3'

# verify candidate validation and deployment restrictions
#
printf '\nDRAFT VALIDATION\n'
expect_success 'Validate draft structure' bash "$WAFCTL" validate test-candidate
expect_output 'Recognize valid draft' 'Draft manifest structurally valid'
expect_output 'Detect inherited resources' 'Inherited resource blockers: 8'
expect_output 'Block deployment' 'Draft candidates are not approved for deployment'

# verify the read-only resource planner
#
printf '\nPROVISIONING PLANNER\n'
expect_success 'Generate provisioning plan' bash "$WAFCTL" plan test-candidate
expect_output 'Report inherited assignments' 'Inherited resource assignments: 8'
expect_output 'Preserve draft restriction' 'Candidate remains in draft mode'

# verify parser failure and literal-data handling
#
printf '\nINVALID MANIFEST HANDLING\n'
if ! cp -- "$CANDIDATE_FILE" "$WORK_DIR/valid-candidate.env"; then
    printf 'error: cannot preserve candidate fixture\n' >&2
    exit 1
fi
printf 'WAF_NGINX_HTTP_PORT="18002"\n' >> "$CANDIDATE_FILE"
expect_failure 'Reject duplicate manifest settings' bash "$WAFCTL" diff example test-candidate
if ! cp -- "$WORK_DIR/valid-candidate.env" "$CANDIDATE_FILE"; then
    printf 'error: cannot restore candidate fixture\n' >&2
    exit 1
fi
printf 'WAF_UNSAFE="$(touch %s/injection-probe)"\n' "$WORK_DIR" >> "$CANDIDATE_FILE"
expect_success 'Treat shell-like manifest value as inert data' bash "$WAFCTL" diff example test-candidate
if [[ ! -e "$WORK_DIR/injection-probe" ]]; then
    pass 'Manifest content was not executed'
else
    fail 'Manifest content was executed'
fi

# verify snapshot creation and integrity in an isolated project
#
printf '\nCONFIGURATION SNAPSHOTS\n'
expect_success 'Create manifest snapshot' bash "$WAFCTL" snapshot example
expect_output 'Report manifest-only scope' 'registered manifest only'

# discover the unique snapshot directory created in this test run
#
SNAPSHOT_PATH=""
if [[ -d "$SNAPSHOT_ROOT" ]]; then
    # examine each generated snapshot directory
    #
    for candidate_dir in "$SNAPSHOT_ROOT"/*; do
        # accept only actual directories containing both expected files
        #
        if [[ -d "$candidate_dir" && -f "$candidate_dir/manifest.env" &&
              -f "$candidate_dir/metadata.txt" ]]; then
            SNAPSHOT_PATH="$candidate_dir"
            break
        fi
    done
fi

# require complete snapshot files before running integrity checks
#
if [[ -n "$SNAPSHOT_PATH" ]]; then
    pass 'Snapshot contains manifest and metadata'

    # verify the snapshot matches the source byte for byte
    #
    if cmp -s -- "$SOURCE_FILE" "$SNAPSHOT_PATH/manifest.env"; then
        pass 'Snapshot matches registered manifest'
    else
        fail 'Snapshot matches registered manifest'
    fi

    # extract the recorded digest as literal metadata
    #
    RECORDED_SHA="$(sed -n 's/^sha256=//p' "$SNAPSHOT_PATH/metadata.txt")"
    CALCULATED_SHA="$(sha256sum -- "$SNAPSHOT_PATH/manifest.env")"
    CALCULATED_SHA="${CALCULATED_SHA%% *}"

    # compare the recorded and independently calculated digest
    #
    if [[ "$RECORDED_SHA" =~ ^[a-f0-9]{64}$ && "$RECORDED_SHA" == "$CALCULATED_SHA" ]]; then
        pass 'Snapshot SHA-256 metadata verified'
    else
        fail 'Snapshot SHA-256 metadata verified'
    fi
else
    fail 'Snapshot contains manifest and metadata'
    fail 'Snapshot matches registered manifest'
    fail 'Snapshot SHA-256 metadata verified'
fi

# verify that invalid names cannot create a snapshot
#
expect_failure 'Reject unsafe snapshot environment name' bash "$WAFCTL" snapshot ../invalid

# take a second snapshot to verify unique, non-overwriting storage
#
expect_success 'Create second independent snapshot' bash "$WAFCTL" snapshot example

# count snapshot directories without relying on timestamp uniqueness
#
SNAPSHOT_COUNT=0
if [[ -d "$SNAPSHOT_ROOT" ]]; then
    # inspect each candidate snapshot directory
    #
    for candidate_dir in "$SNAPSHOT_ROOT"/*; do
        # count only complete snapshot directories
        #
        if [[ -d "$candidate_dir" && -f "$candidate_dir/manifest.env" &&
              -f "$candidate_dir/metadata.txt" ]]; then
            SNAPSHOT_COUNT=$((SNAPSHOT_COUNT + 1))
        fi
    done
fi

# verify both snapshots remain present
#
if [[ "$SNAPSHOT_COUNT" -eq 2 ]]; then
    pass 'Snapshot creation preserves earlier snapshots'
else
    fail 'Snapshot creation preserves earlier snapshots'
fi

# summarize all assertions
#
printf '\nTEST SUMMARY\n'
printf '%s\n' '----------------------------------------'
printf 'Passed: %d\n' "$PASSED"
printf 'Failed: %d\n' "$FAILED"

# return failure if any assertion failed
#
if [[ "$FAILED" -ne 0 ]]; then
    printf '[FAIL] Regression test suite failed.\n'
    exit 1
fi

# report successful regression testing
#
printf '[PASS] All regression tests passed.\n'
exit 0

#
# end of file
