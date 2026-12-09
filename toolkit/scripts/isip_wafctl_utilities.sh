#!/bin/bash
# Public reference export: identifiers and deployment pins normalized.
#
# file: isip_waf/scripts/isip_wafctl_utilities.sh
#
# revision history:
# 20261116 (NE): Share the library check and avoid subprocesses during inspection.
#
# 20261116 (NE): Delegate the legacy listing route to the dispatcher.
#
# 20261116 (NE): Reuse dispatcher path and load rehearsal and review handlers on demand.
#
# 20261113 (NE): Move embedded shell utilities into a command-loaded file.
#
# Define the shell utilities used by isip_wafctl.sh.
#
# Require a readable regular configuration library without following symlinks.
#
wafctl_require_config_library() {

    # Report the same dependency error for each calling utility.
    #
    if [[ ! -f "$1" || ! -r "$1" || -L "$1" ]]; then
        printf 'error: configuration library unavailable\n' >&2
        return 1
    fi
}

#------------------------------------------------------------------------------
# embedded utility: isip_waf_diff.sh
#
# original archive: archive/legacy-scripts/isip_waf_diff.sh
#
# purpose:
# Compare trusted source and draft manifests using the shared config
# library, displaying only allowlisted setting values.
#
# This subshell preserves the original utility's exit behavior without
# leaking variables, function definitions or pipefail into WAFctl.
#------------------------------------------------------------------------------
#
wafctl_diff() (
    # reject references to unset variables
    #
    set -u

    # detect failures in command pipelines
    #
    set -o pipefail

    # determine the WAF project root
    #
    WAF_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

    # locate the shared configuration library
    #
    CONFIG_LIB="${WAF_ROOT}/lib/isip_waf_config.sh"

    # locate environment manifests
    #
    ENV_DIR="${WAF_ROOT}/config/environments"

    # locate candidate manifests
    #
    CANDIDATE_DIR="${WAF_ROOT}/config/candidates"

    # verify that the shared library is available
    #
    wafctl_require_config_library "$CONFIG_LIB" || exit 1

    # load the trusted configuration library
    #
    source "$CONFIG_LIB"

    # declare source configuration storage
    #
    declare -A SOURCE_VALUES=()

    # declare candidate configuration storage
    #
    declare -A CANDIDATE_VALUES=()

    # display the required command syntax
    #
    usage() {

        # display the expected arguments
        #
        printf 'usage: %s diff source-environment candidate-name\n' \
            "${0##*/}" >&2
    }

    # report a configuration error
    #
    error() {

        # display the error message
        #
        printf 'error: %s\n' "$1" >&2

        # return a failure
        #
        return 1
    }

    # determine whether a setting value may be displayed:
    #  Unknown settings are never displayed by default.
    #
    visible_setting() {

        # store the requested setting name
        #
        local name="$1"

        # define the approved non-sensitive settings
        #
        local allowed=(
            WAF_ENV_NAME
            WAF_ENV_MODE
            WAF_SOURCE_ENV
            WAF_NGINX_CONF
            WAF_NGINX_PID
            WAF_NGINX_BIND
            WAF_NGINX_HTTP_PORT
            WAF_NGINX_HTTPS_PORT
            WAF_ANUBIS_UNIT
            WAF_ANUBIS_ENV
            WAF_ANUBIS_BIND
            WAF_ANUBIS_PORT
            WAF_ANUBIS_METRICS_PORT
        )

        # initialize the current approved setting
        #
        local item=""

        # inspect the approved setting names
        #
        for item in "${allowed[@]}"; do

            # check whether the requested name is approved
            #
            if [[ "$name" == "$item" ]]; then

                # permit the value to be displayed
                #
                return 0
            fi
        done

        # require redaction for unknown settings
        #
        return 1
    }

    # display differences between source and candidate manifests
    #
    compare_manifests() {

        # initialize the changed setting count
        #
        local differences=0

        # initialize the current setting name
        #
        local key=""

        # initialize the source display value
        #
        local before=""

        # initialize the candidate display value
        #
        local after=""

        # display the comparison title
        #
        printf '\nISIP WAF CONFIGURATION DIFF\n'

        # display the title separator
        #
        printf '%s\n' '----------------------------------------'

        # display the source environment
        #
        printf '%-12s %s\n' 'Source:' "$SOURCE_NAME"

        # display the candidate environment
        #
        printf '%-12s %s\n' 'Candidate:' "$CANDIDATE_NAME"

        # display the differences heading
        #
        printf '\nCHANGED SETTINGS\n'

        # display the heading separator
        #
        printf '%s\n' '----------------------------------------'

        # inspect all setting names in sorted order
        #
        while IFS= read -r key; do

            # ignore empty entries
            #
            if [[ -z "$key" ]]; then

                # continue to the next entry
                #
                continue
            fi

            # ignore settings with identical defined values
            #
            if waf_config_has SOURCE_VALUES "$key" &&
               waf_config_has CANDIDATE_VALUES "$key" &&
               [[ "${SOURCE_VALUES[$key]}" == "${CANDIDATE_VALUES[$key]}" ]]; then

                # continue without reporting a difference
                #
                continue
            fi

            # count the changed setting
            #
            differences=$((differences + 1))

            # initialize missing-value indicators
            #
            before="<unset>"
            after="<unset>"

            # check whether values are approved for display
            #
            if visible_setting "$key"; then

                # check for a source value
                #
                if waf_config_has SOURCE_VALUES "$key"; then

                    # obtain the original setting value
                    #
                    before="${SOURCE_VALUES[$key]}"
                fi

                # check for a candidate value
                #
                if waf_config_has CANDIDATE_VALUES "$key"; then

                    # obtain the candidate setting value
                    #
                    after="${CANDIDATE_VALUES[$key]}"
                fi

            # protect unapproved values
            #
            else

                # check whether the source contains this setting
                #
                if waf_config_has SOURCE_VALUES "$key"; then

                    # hide the source value
                    #
                    before="[hidden]"
                fi

                # check whether the candidate contains this setting
                #
                if waf_config_has CANDIDATE_VALUES "$key"; then

                    # hide the candidate value
                    #
                    after="[hidden]"
                fi
            fi

            # display the changed setting name
            #
            printf '%s\n' "$key"

            # display the original value
            #
            printf '  source:    %s\n' "$before"

            # display the candidate value
            #
            printf '  candidate: %s\n' "$after"

        # obtain the union of setting names from both manifests
        #
        done < <(
            printf '%s\n' \
                "${!SOURCE_VALUES[@]}" \
                "${!CANDIDATE_VALUES[@]}" |
                LC_ALL=C sort -u
        )

        # display the comparison summary
        #
        printf '\nChanged settings: %d\n' "$differences"

        # confirm that this was a read-only operation
        #
        printf 'Comparison completed. No files were modified.\n'

        # return successful completion
        #
        return 0
    }

    # require exactly two command arguments
    #
    if [[ $# -ne 2 ]]; then

        # display the correct command syntax
        #
        usage

        # terminate unsuccessfully
        #
        exit 1
    fi

    # store the source environment name
    #
    SOURCE_NAME="$1"

    # store the draft candidate name
    #
    CANDIDATE_NAME="$2"

    # validate both names using the shared library
    #
    if ! waf_config_valid_name "$SOURCE_NAME" ||
       ! waf_config_valid_name "$CANDIDATE_NAME"; then

        # report invalid names
        #
        error "invalid environment or candidate name"

        # terminate unsuccessfully
        #
        exit 1
    fi

    # construct the source manifest path
    #
    SOURCE_FILE="${ENV_DIR}/${SOURCE_NAME}/${SOURCE_NAME}.env"

    # construct the candidate manifest path
    #
    CANDIDATE_FILE="${CANDIDATE_DIR}/${CANDIDATE_NAME}/${CANDIDATE_NAME}.env"

    # load the source manifest using the shared parser
    #
    if ! waf_config_load "$SOURCE_FILE" SOURCE_VALUES; then

        # terminate on source parsing failure
        #
        exit 1
    fi

    # load the candidate manifest using the shared parser
    #
    if ! waf_config_load "$CANDIDATE_FILE" CANDIDATE_VALUES; then

        # terminate on candidate parsing failure
        #
        exit 1
    fi

    # verify that the source manifest identity matches its directory
    #
    if [[ "${SOURCE_VALUES[WAF_ENV_NAME]-}" != "$SOURCE_NAME" ]]; then

        # reject an incorrect source identity
        #
        error "source identity mismatch"

        # terminate unsuccessfully
        #
        exit 1
    fi

    # verify that the candidate identity matches its directory
    #
    if [[ "${CANDIDATE_VALUES[WAF_ENV_NAME]-}" != "$CANDIDATE_NAME" ]]; then

        # reject an incorrect candidate identity
        #
        error "candidate identity mismatch"

        # terminate unsuccessfully
        #
        exit 1
    fi

    # require the candidate to remain in draft mode
    #
    if [[ "${CANDIDATE_VALUES[WAF_ENV_MODE]-}" != "draft" ]]; then

        # reject a non-draft candidate
        #
        error "candidate must be in draft mode"

        # terminate unsuccessfully
        #
        exit 1
    fi

    # verify the candidate's source environment
    #
    if [[ "${CANDIDATE_VALUES[WAF_SOURCE_ENV]-}" != "$SOURCE_NAME" ]]; then

        # reject an unrelated candidate
        #
        error "candidate source does not match"

        # terminate unsuccessfully
        #
        exit 1
    fi

    # display the configuration differences
    #
    compare_manifests

    # preserve the operation result
    #
    exit $?

    #
)

#------------------------------------------------------------------------------
# embedded utility: isip_waf_inspect.sh
#
# original archive: scripts/archive/legacy-scripts/isip_waf_inspect.sh
#
# purpose:
# List and inspect environment manifests, and perform the existing
# service/listener status checks without delegating to another script.
#
# The subshell confines variables, helper functions, sudo checks, and
# exit statements to the selected WAFctl command.
#------------------------------------------------------------------------------
#
wafctl_inspect() (
    # enable detection of unset variables
    #
    set -u

    # enable detection of failed commands in pipelines
    #
    set -o pipefail

    # determine the WAF project root
    #
    WAF_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

    # locate the shared configuration library
    #
    CONFIG_LIB="${WAF_ROOT}/lib/isip_waf_config.sh"

    # require a readable, nonsymlinked library file
    #
    wafctl_require_config_library "$CONFIG_LIB" || exit 1

    # source the trusted configuration library
    #
    source "$CONFIG_LIB"

    # define the location of the environment manifests
    #
    ENV_DIR="${WAF_ROOT}/config/environments"

    # store the parsed environment configuration
    #
    declare -A ENV_SETTINGS=()

    # initialize the number of failed status checks
    #
    FAILURES=0

    # display the supported command line syntax
    #
    usage() {

        # display the environment listing command
        #
        printf 'usage: %s --list\n' "${0##*/}" >&2

        # display the environment inspection command
        #
        printf '       %s environment\n' "${0##*/}" >&2

        # display the environment status command
        #
        printf '       %s --status environment\n' "${0##*/}" >&2
    }

    # retrieve a required environment setting:
    #  Callers supply fixed setting names after the manifest has been parsed.
    #  The result is stored in the global variable value.
    #  The manifest was already parsed by the shared library.
    #
    require_setting() {

        # store the requested setting name
        #
        local name="$1"

        # Check the parsed array directly for the requested setting.
        #
        if [[ ! -v "ENV_SETTINGS[$name]" ]]; then

            # report the missing or invalid setting
            #
            printf 'error: invalid setting: %s\n' "$name" >&2

            # terminate the invalid inspection
            #
            exit 1
        fi

        # Read the literal setting in the current shell.
        #
        value="${ENV_SETTINGS[$name]}"
    }

    # display a successful environment check
    #
    pass() {

        # print the check result
        #
        printf '[PASS] %s\n' "$1"
    }

    # display an unsuccessful environment check
    #
    fail() {

        # print the failed check result
        #
        printf '[FAIL] %s\n' "$1"

        # increment the failure counter
        #
        FAILURES=$((FAILURES + 1))
    }

    # display the selected environment settings
    #
    inspect_environment() {

        # define the settings included in the report
        #
        local settings=(
            WAF_ENV_NAME
            WAF_ENV_MODE
            WAF_NGINX_CONF
            WAF_NGINX_HTTP_PORT
            WAF_NGINX_HTTPS_PORT
            WAF_ANUBIS_UNIT
            WAF_ANUBIS_PORT
            WAF_APACHE_BACKEND
        )

        # display the environment inspection heading
        #
        printf '\nISIP WAF ENVIRONMENT\n'

        # display the heading separator
        #
        printf '%s\n' '----------------------------------------'

        # inspect each configured setting
        #
        for setting in "${settings[@]}"; do

            # retrieve the selected setting
            #
            require_setting "$setting"

            # display the setting and its value
            #
            printf '%-23s %s\n' "${setting}:" "$value"
        done
    }

    # verify that a TCP listener matches the environment:
    #  The first argument is the expected bind address.
    #  The second argument is the expected TCP port.
    #  Exactly one matching listening socket must exist.
    #
    check_listener() {

        # store the expected bind address
        #
        local address="$1"

        # store the expected TCP port
        #
        local port="$2"

        # initialize the listening socket information
        #
        local listeners=""

        # validate the configured TCP port
        #
        if ! waf_config_valid_port "$port"; then

            # reject the invalid port
            #
            return 1
        fi

        # inspect all TCP listeners using the selected port
        #
        if ! listeners=$(sudo ss -H -lnt "( sport = :${port} )"); then

            # report a socket inspection failure
            #
            return 1
        fi

        # verify the listener address and socket count
        #
        if ! printf '%s\n' "$listeners" |
            awk -v expected="${address}:${port}" '
                NF > 0 {
                    count++
                    if ($4 == expected) {
                        matches++
                    }
                }
                END {
                    if (count == 1 && matches == 1) {
                        exit 0
                    }
                    exit 1
                }
            '; then

            # reject an absent or unexpected listener
            #
            return 1
        fi

        # report successful listener validation
        #
        return 0
    }

    # validate a required network listener:
    #  The first argument is the component description.
    #  The second argument is the configured bind address.
    #  The third argument is the configured TCP port.
    #
    check_required_listener() {

        # store the component description
        #
        local label="$1"

        # store the configured bind address
        #
        local address="$2"

        # store the configured TCP port
        #
        local port="$3"

        # validate the listener configuration
        #
        if check_listener "$address" "$port"; then

            # report the correct network listener
            #
            pass "$label (${address}:${port})"

        # handle an absent or incorrect listener
        #
        else

            # report the failed listener check
            #
            fail "$label (${address}:${port})"
        fi
    }

    # validate an optional network listener:
    #  An empty port indicates that the listener is not configured.
    #  A nonempty port must identify a valid listening socket.
    #
    check_optional_listener() {

        # store the component description
        #
        local label="$1"

        # store the configured bind address
        #
        local address="$2"

        # store the configured TCP port
        #
        local port="$3"

        # check whether the optional listener is disabled
        #
        if [[ -z "$port" ]]; then

            # report that the listener is not configured
            #
            printf '[SKIP] %s not configured\n' "$label"

            # finish without reporting a failure
            #
            return 0
        fi

        # validate the configured listener
        #
        check_required_listener "$label" "$address" "$port"
    }

    # inspect the configured services and network listeners
    #
    status_environment() {

        # reset the status failure counter
        #
        FAILURES=0

        # retrieve the environment identity
        #
        require_setting WAF_ENV_NAME
        local configured_name="$value"

        # retrieve the Nginx configuration location
        #
        require_setting WAF_NGINX_CONF
        local nginx_conf="$value"

        # retrieve the Nginx PID file
        #
        require_setting WAF_NGINX_PID
        local nginx_pid_file="$value"

        # retrieve the Nginx bind address
        #
        require_setting WAF_NGINX_BIND
        local nginx_bind="$value"

        # retrieve the Nginx HTTP port
        #
        require_setting WAF_NGINX_HTTP_PORT
        local http_port="$value"

        # retrieve the optional Nginx HTTPS port
        #
        require_setting WAF_NGINX_HTTPS_PORT
        local https_port="$value"

        # retrieve the Anubis systemd service name
        #
        require_setting WAF_ANUBIS_UNIT
        local anubis_unit="$value"

        # retrieve the Anubis bind address
        #
        require_setting WAF_ANUBIS_BIND
        local anubis_bind="$value"

        # retrieve the Anubis HTTP port
        #
        require_setting WAF_ANUBIS_PORT
        local anubis_port="$value"

        # retrieve the Anubis metrics port
        #
        require_setting WAF_ANUBIS_METRICS_PORT
        local metrics_port="$value"

        # reject a manifest that identifies another environment
        #
        if [[ "$configured_name" != "$ENV_NAME" ]]; then

            # report the identity mismatch
            #
            printf 'error: environment identity mismatch\n' >&2

            # terminate this inspection
            #
            return 1
        fi

        # display the environment status heading
        #
        printf '\nISIP WAF STATUS: %s\n' "$ENV_NAME"

        # display the heading separator
        #
        printf '%s\n' '----------------------------------------'

        # validate the installed Nginx configuration syntax
        #
        if sudo nginx -t -c "$nginx_conf" >/dev/null 2>&1; then

            # report a valid Nginx configuration
            #
            pass "Nginx configuration syntax"

        # handle configuration validation failure
        #
        else

            # report an invalid Nginx configuration
            #
            fail "Nginx configuration syntax"
        fi

        # initialize the Nginx process identifier
        #
        local nginx_pid=""

        # initialize the Nginx process command line
        #
        local nginx_command=""

        # retrieve the configured Nginx master PID
        #
        if nginx_pid=$(sudo cat "$nginx_pid_file" 2>/dev/null) &&
           [[ "$nginx_pid" =~ ^[1-9][0-9]*$ ]]; then

            # inspect the recorded process command line
            #
            nginx_command=$(ps -p "$nginx_pid" -o args= 2>/dev/null) || true
        fi

        # compare the process against the expected Nginx instance
        #
        if [[ "$nginx_command" == *"nginx: master process"* &&
              "$nginx_command" == *"-c $nginx_conf"* ]]; then

            # report the correct Nginx master process
            #
            pass "Nginx master process (PID $nginx_pid)"

        # handle an absent or incorrect Nginx process
        #
        else

            # report the failed process check
            #
            fail "Nginx master process"
        fi

        # validate the configured Anubis systemd service
        #
        if systemctl is-active --quiet "$anubis_unit"; then

            # report the active Anubis service
            #
            pass "Anubis service ($anubis_unit)"

        # handle an inactive Anubis service
        #
        else

            # report the failed Anubis service check
            #
            fail "Anubis service ($anubis_unit)"
        fi

        # verify the configured Nginx HTTP listener
        #
        check_required_listener "Nginx HTTP listener" \
            "$nginx_bind" "$http_port"

        # verify the optional Nginx HTTPS listener
        #
        check_optional_listener "Nginx HTTPS listener" \
            "$nginx_bind" "$https_port"

        # verify the configured Anubis HTTP listener
        #
        check_required_listener "Anubis HTTP listener" \
            "$anubis_bind" "$anubis_port"

        # verify the configured Anubis metrics listener
        #
        check_required_listener "Anubis metrics listener" \
            "$anubis_bind" "$metrics_port"

        # display the number of failed status checks
        #
        printf '\nFailures: %d\n' "$FAILURES"

        # check whether all configured components passed
        #
        if [[ "$FAILURES" -eq 0 ]]; then

            # report a successful environment status inspection
            #
            printf '[PASS] Environment status checks completed.\n'

            # return success
            #
            return 0
        fi

        # report an unsuccessful environment status inspection
        #
        printf '[FAIL] Environment status checks detected problems.\n'

        # return an error
        #
        return 1
    }

    # Reuse the dispatcher listing for legacy internal calls.
    #
    if [[ $# -eq 1 && "$1" == "--list" ]]; then
        wafctl_list
        exit $?
    fi

    # identify a standard environment inspection request
    #
    if [[ $# -eq 1 ]]; then

        # select environment inspection
        #
        OPERATION="inspect"

        # store the selected environment
        #
        ENV_NAME="$1"

    # identify an environment status request
    #
    elif [[ $# -eq 2 && "$1" == "--status" ]]; then

        # select the status operation
        #
        OPERATION="status"

        # store the selected environment
        #
        ENV_NAME="$2"

    # handle unsupported command line arguments
    #
    else

        # display the correct command syntax
        #
        usage

        # terminate with an error
        #
        exit 1
    fi

    # validate the selected environment name
    #
    if ! waf_config_valid_name "$ENV_NAME"; then

        # report an invalid environment name
        #
        printf 'error: invalid environment name\n' >&2

        # terminate with an error
        #
        exit 1
    fi

    # construct the selected environment manifest location
    #
    ENV_FILE="${ENV_DIR}/${ENV_NAME}/${ENV_NAME}.env"

    # verify that the manifest is present and readable
    #
    if [[ ! -f "$ENV_FILE" || ! -r "$ENV_FILE" ||
          -L "$ENV_FILE" ]]; then

        # report an unavailable environment
        #
        printf 'error: environment unavailable: %s\n' "$ENV_NAME" >&2

        # terminate with an error
        #
        exit 1
    fi

    # parse the entire manifest once using the shared configuration library
    #
    if ! waf_config_load "$ENV_FILE" ENV_SETTINGS; then

        # terminate on invalid manifest syntax or duplicate settings
        #
        exit 1
    fi

    # execute the environment inspection operation
    #
    if [[ "$OPERATION" == "inspect" ]]; then

        # display the environment configuration
        #
        inspect_environment

        # return the result of the inspection
        #
        exit $?
    fi

    # verify that privileged status inspection is available
    #
    if ! sudo -v; then

        # report unavailable sudo privileges
        #
        printf 'error: sudo authentication unavailable\n' >&2

        # terminate with an error
        #
        exit 1
    fi

    # inspect the selected environment's operating state
    #
    status_environment

    # return the status inspection result
    #
    exit $?

    #
)

#------------------------------------------------------------------------------
# EMBEDDED UTILITY: isip_waf_lifecycle.sh
# Original preserved in scripts/archive/legacy-scripts/.
# Both experiment-01 and https-stage use their existing safety boundaries.
# Run in a subshell so set -e, traps, exit, lock FDs and local names
# cannot interfere with the WAFctl command dispatcher.
#------------------------------------------------------------------------------
wafctl_lifecycle() (
# initialize execution requirements
#
set -euo pipefail
umask 077

STAGE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)/staging/experiment-01"
CONF="${STAGE}/nginx-https-test.conf"
ENV_FILE="${STAGE}/anubis.env"
NGINX_PID_FILE="${STAGE}/nginx-https-test.pid"
RUNTIME="${STAGE}/lifecycle"
STATE="${RUNTIME}/processes"
LOCK="${RUNTIME}/lock"
ANUBIS_LOG="${RUNTIME}/anubis.log"
NGINX_LOG="${RUNTIME}/nginx.log"
ANUBIS_PID=""
NGINX_PID=""

#------------------------------------------------------------------------------
# report errors
#
fail() {
    printf '[FAIL] %s\n' "$*" >&2
    exit 1
}

#------------------------------------------------------------------------------
# validate the test environment
#
validate_inputs() {
    [[ "$EUID" -ne 0 ]] || fail 'Do not run as root.'
    [[ -d "$STAGE" && ! -L "$STAGE" && -O "$STAGE" ]] || fail 'Invalid staging directory.'
    [[ -f "$CONF" && ! -L "$CONF" && -O "$CONF" ]] || fail 'Missing or unsafe HTTPS test configuration.'
    [[ -f "$ENV_FILE" && ! -L "$ENV_FILE" && -O "$ENV_FILE" ]] || fail 'Missing or unsafe Anubis environment.'
    [[ -x /usr/bin/anubis ]] || fail 'Anubis executable unavailable.'
    command -v nginx >/dev/null || fail 'Nginx unavailable.'
    command -v flock >/dev/null || fail 'flock unavailable.'
    command -v ss >/dev/null || fail 'ss unavailable.'

    # Ensure all explicitly configured listeners are loopback-only.
    # This also rejects unexpected listener additions in the fixture.
    #
    local line endpoint
    local count=0
    while IFS= read -r line; do
        endpoint=$(awk '{print $2}' <<< "$line")
        endpoint="${endpoint%;}"
        [[ "$endpoint" == '127.0.0.1:8084' || "$endpoint" == '127.0.0.1:8445' ]] || fail "Unexpected Nginx listen directive: $line"
        count=$((count + 1))
    done < <(grep -E '^[[:space:]]*listen[[:space:]]+' "$CONF" || true)
    [[ "$count" -ge 2 ]] || fail 'Expected HTTP/HTTPS listeners not present.'
    grep -Fq "pid ${NGINX_PID_FILE};" "$CONF" || fail 'Test-specific Nginx PID directive missing.'
    if grep -Eq '^[[:space:]]*include[[:space:]]+' "$CONF"; then
        fail 'External Nginx includes are not permitted for this experiment.'
    fi
}

#------------------------------------------------------------------------------
# prepare private lifecycle state and lock
#
prepare_runtime() {
    [[ ! -L "$RUNTIME" ]] || fail 'Runtime directory is a symbolic link.'
    mkdir -p -- "$RUNTIME"
    [[ -d "$RUNTIME" && -O "$RUNTIME" ]] || fail 'Runtime directory is not owned by current user.'
    chmod 700 -- "$RUNTIME"
    [[ ! -L "$LOCK" ]] || fail 'Lock is a symbolic link.'
    exec 9>"$LOCK"
    flock -n 9 || fail 'Another lifecycle operation is in progress.'
    [[ ! -L "$STATE" ]] || fail 'State is a symbolic link.'
}

#------------------------------------------------------------------------------
# identify a process by both PID and start time
#
process_start_time() {
    local pid="$1"
    local line=""
    local remainder=""
    local -a fields=()

    # Read once and quietly fail if the process exits during inspection.
    #
    [[ "$pid" =~ ^[1-9][0-9]*$ ]] || return 1
    IFS= read -r line < "/proc/${pid}/stat" 2>/dev/null || return 1

    # The parenthesized comm field can contain whitespace. After its
    # closing delimiter, Linux stat field 3 is the first array entry;
    # field 22 (starttime) is therefore entry 19.
    #
    [[ "$line" == "$pid ("*") "* ]] || return 1
    remainder="${line##*) }"
    read -r -a fields <<< "$remainder"
    [[ "${#fields[@]}" -ge 20 ]] || return 1
    [[ "${fields[19]}" =~ ^[0-9]+$ ]] || return 1

    printf '%s\n' "${fields[19]}"
}

#------------------------------------------------------------------------------
# verify saved process identities
#
record_matches() {
    local pid="$1"
    local birth="$2"
    local expected="$3"
    local current args
    current=$(process_start_time "$pid") || return 1
    [[ "$current" == "$birth" ]] || return 1
    [[ "$(stat -c %u "/proc/${pid}" 2>/dev/null)" == "$EUID" ]] || return 1
    args=$( { tr '\0' ' ' < "/proc/${pid}/cmdline"; } 2>/dev/null ) || return 1
    if [[ "$expected" == 'anubis' ]]; then
        [[ "$args" == '/usr/bin/anubis ' || "$args" == /usr/bin/anubis\ * ]] || return 1
    else
        [[ "$args" == *nginx* ]] || return 1
        [[ "$args" == *"$CONF"* ]] || return 1
    fi
}

#------------------------------------------------------------------------------
# read the exact state record
#
load_state() {
    local extra=""
    [[ -f "$STATE" && -O "$STATE" && ! -L "$STATE" ]] || return 1
    IFS=' ' read -r ANUBIS_PID ANUBIS_BIRTH NGINX_PID NGINX_BIRTH extra < "$STATE" || return 1
    [[ -z "$extra" && "$ANUBIS_PID" =~ ^[1-9][0-9]*$ && "$NGINX_PID" =~ ^[1-9][0-9]*$ ]] || return 1
    [[ "$ANUBIS_BIRTH" =~ ^[0-9]+$ && "$NGINX_BIRTH" =~ ^[0-9]+$ ]]
}

#------------------------------------------------------------------------------
# detect occupied experimental ports
#
ports_busy() {
    ss -H -lnt '( sport = :8084 or sport = :8445 or sport = :8926 or sport = :9093 )' | grep -q .
}

#------------------------------------------------------------------------------
# verify ready listeners
#
port_ready() {
    local port="$1"
    ss -H -lnt "( sport = :${port} )" | grep -q '127.0.0.1:'
}

#------------------------------------------------------------------------------
# safely remove a known empty experimental PID file
#
remove_empty_test_pid() {
    # Never clean up while any managed state or experimental listener exists.
    #
    [[ ! -e "$STATE" && ! -L "$STATE" ]] || fail 'Lifecycle state exists; refusing PID cleanup.'
    ! ports_busy || fail 'Experimental ports occupied; refusing PID cleanup.'

    # An absent PID file is already a clean state.
    #
    if [[ ! -e "$NGINX_PID_FILE" && ! -L "$NGINX_PID_FILE" ]]; then
        return 0
    fi

    # Refuse symlinks, unexpected types, other owners and nonempty files.
    #
    [[ -f "$NGINX_PID_FILE" && ! -L "$NGINX_PID_FILE" &&
       -O "$NGINX_PID_FILE" && ! -s "$NGINX_PID_FILE" ]] ||
        fail 'Unexpected Nginx PID file; inspect manually.'

    # Remove only the verified empty test-specific PID file.
    #
    rm -- "$NGINX_PID_FILE" || fail 'Could not remove empty experimental PID file.'
    printf '[INFO] Cleared empty experimental PID file.\n'
}

#------------------------------------------------------------------------------
# prepare configuration for lifecycle use
#
provision() {
    [[ ! -e "$STATE" && ! -L "$STATE" ]] || fail 'A lifecycle state file already exists; check status.'
    ! ports_busy || fail 'Experimental ports occupied; refusing to proceed.'

    # A previous nginx -t may have created an empty PID file.
    #
    remove_empty_test_pid

    # Recheck configuration without launching either service.
    #
    nginx -t -p "$STAGE/" -c "$CONF" -e "${RUNTIME}/nginx-check.log" ||
        fail 'Nginx validation failed.'

    # nginx -t may itself create an empty PID file; remove it now.
    #
    remove_empty_test_pid

    printf '[PASS] Experimental configuration and ports are ready.\n'
    printf '[INFO] This operation did not start any services.\n'
}

#------------------------------------------------------------------------------
# report lifecycle status
#
status() {
    if [[ ! -e "$STATE" && ! -L "$STATE" ]]; then
        if ports_busy; then
            printf '[WARN] No lifecycle state, but experimental ports are occupied.\n'
            return 1
        fi
        printf '[INFO] Experiment stopped; no lifecycle state or listeners.\n'
        return 0
    fi
    load_state || fail 'State file is invalid; inspect manually.'
    record_matches "$ANUBIS_PID" "$ANUBIS_BIRTH" anubis || fail 'Anubis process identity mismatch.'
    record_matches "$NGINX_PID" "$NGINX_BIRTH" nginx || fail 'Nginx process identity mismatch.'
    for port in 8084 8445 8926; do
        port_ready "$port" || fail "Listener $port not ready."
    done
    printf '[PASS] Experiment running: Anubis PID %s, Nginx PID %s.\n' "$ANUBIS_PID" "$NGINX_PID"
}

#------------------------------------------------------------------------------
# stop only a verified process
#
stop_verified() {
    local pid="$1"
    local birth="$2"
    local label="$3"
    if record_matches "$pid" "$birth" "$label"; then
        kill -TERM "$pid" 2>/dev/null || true
    fi
}

#------------------------------------------------------------------------------
# start experimental processes
#
start() {
    provision

    # The Anubis env file is trusted local staging configuration.
    # Never point this utility at an unreviewed shell file.
    #
    nohup bash -c 'set -a; source "$1"; exec /usr/bin/anubis' bash "$ENV_FILE" \
        > "$ANUBIS_LOG" 2>&1 9>&- &
    local apid=$!
    local abirth=""
    abirth=$(process_start_time "$apid") || fail 'Could not identify new Anubis process.'
    for ((i = 0; i < 30; i++)); do
        if port_ready 8926; then
            break
        fi
        if ! kill -0 "$apid" 2>/dev/null; then
            break
        fi
        sleep 0.2
    done
    if ! port_ready 8926 || ! record_matches "$apid" "$abirth" anubis; then
        stop_verified "$apid" "$abirth" anubis
        fail 'Anubis did not become ready.'
    fi

    # Keep the Nginx master in the foreground of its detached process.
    #
    nohup nginx -p "$STAGE/" -c "$CONF" -e "$NGINX_LOG" -g 'daemon off;' \
        > "${RUNTIME}/nginx-stdout.log" 2>&1 9>&- &
    local npid=$!
    local nbirth=""
    nbirth=$(process_start_time "$npid") || true
    for ((i = 0; i < 30; i++)); do
        if port_ready 8084 && port_ready 8445; then
            break
        fi
        if ! kill -0 "$npid" 2>/dev/null; then
            break
        fi
        sleep 0.2
    done
    if [[ -z "$nbirth" ]] || ! record_matches "$npid" "$nbirth" nginx || ! port_ready 8084 || ! port_ready 8445; then
        if [[ -n "$nbirth" ]]; then
            stop_verified "$npid" "$nbirth" nginx
        fi
        stop_verified "$apid" "$abirth" anubis
        fail 'Nginx did not become ready.'
    fi

    # Store PID and Linux process start time atomically.
    #
    printf '%s %s %s %s\n' "$apid" "$abirth" "$npid" "$nbirth" > "${STATE}.tmp"
    mv -n -- "${STATE}.tmp" "$STATE"
    [[ -f "$STATE" ]] || fail 'Could not save lifecycle state.'
    printf '[PASS] Experiment started.\n'
    status
}

#------------------------------------------------------------------------------
# stop the recorded experimental deployment
#
stop() {
    load_state || fail 'No valid lifecycle state; refusing to stop unknown processes.'
    record_matches "$ANUBIS_PID" "$ANUBIS_BIRTH" anubis || fail 'Anubis identity mismatch; no signals sent.'
    record_matches "$NGINX_PID" "$NGINX_BIRTH" nginx || fail 'Nginx identity mismatch; no signals sent.'
    stop_verified "$NGINX_PID" "$NGINX_BIRTH" nginx
    stop_verified "$ANUBIS_PID" "$ANUBIS_BIRTH" anubis
    for ((i = 0; i < 40; i++)); do
        if ! ports_busy; then
            break
        fi
        sleep 0.2
    done
    ! ports_busy || fail 'Experimental ports remain occupied; state retained.'
    rm -- "$STATE"
    if [[ -f "$NGINX_PID_FILE" && -O "$NGINX_PID_FILE" && ! -L "$NGINX_PID_FILE" ]]; then
        rm -- "$NGINX_PID_FILE"
    fi
    printf '[PASS] Experimental processes stopped; listeners cleared.\n'
}

#------------------------------------------------------------------------------
# dispatch experimental-only lifecycle commands
#
# Manage only the independently verified HTTPS staging process.
# This branch does not affect the existing experiment-01 lifecycle.
if [[ $# -ge 2 && "$2" == 'https-stage' ]]; then
    # Only startup may select a named policy.
    if [[ "$1" == 'start' ]]; then
        [[ $# -eq 2 || $# -eq 3 || $# -eq 4 ]] || fail 'Invalid HTTPS-stage start arguments.'
    else
        [[ $# -eq 2 ]] || fail 'Invalid HTTPS-stage lifecycle arguments.'
    fi

    # Select only one of the two reviewed staging policy files.
    STAGE_POLICY_NAME="${3:-compatibility}"
    STAGE_SNAPSHOT="${4:-none}"
    if [[ "$STAGE_SNAPSHOT" != 'none' &&
          ! "$STAGE_SNAPSHOT" =~ ^https-stage-[0-9]+$ ]]; then
        fail 'Invalid HTTPS-stage snapshot identifier.'
    fi
    if [[ "$STAGE_POLICY_NAME" != 'compatibility' &&
          "$STAGE_POLICY_NAME" != 'staging' ]]; then
        fail 'Unknown HTTPS-stage policy.'
    fi
    STAGE_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
    STAGE_RUNTIME="${STAGE_ROOT}/staging/https-stage"
    STAGE_STATE="${STAGE_RUNTIME}/processes"
    STAGE_LOG="${STAGE_RUNTIME}/runner.log"
    STAGE_CAND="${STAGE_ROOT}/staging/multidomain-candidate"
    # Resolve the allowlisted policy from the project configuration.
    STAGE_POLICY="${STAGE_ROOT}/config/anubis/${STAGE_POLICY_NAME}-policy.yaml"
    STAGE_RUNNER="${STAGE_ROOT}/tests/isip_waf_https_stage_test.py"
    [[ "$EUID" -ne 0 ]] || fail 'HTTPS stage must run as a non-root user.'
    [[ ! -L "$STAGE_RUNTIME" ]] || fail 'HTTPS stage runtime must not be a link.'
    mkdir -p -m 700 -- "$STAGE_RUNTIME"
    [[ -d "$STAGE_RUNTIME" && -O "$STAGE_RUNTIME" ]] || fail 'Unsafe staging runtime.'
    [[ ! -L "${STAGE_RUNTIME}/lock" && ! -L "$STAGE_STATE" ]] || fail 'Linked state path rejected.'
    exec 8> "${STAGE_RUNTIME}/lock"
    flock -n 8 || fail 'Another HTTPS-stage command is running.'
    stage_match() {
        local pid="$1" birth="$2" args=""
        [[ "$pid" =~ ^[1-9][0-9]*$ && "$birth" =~ ^[0-9]+$ ]] || return 1
        [[ "$(process_start_time "$pid" 2>/dev/null)" == "$birth" ]] || return 1
        [[ "$(stat -c %u "/proc/${pid}" 2>/dev/null)" == "$EUID" ]] || return 1
        args=$(tr '\0' ' ' < "/proc/${pid}/cmdline" 2>/dev/null) || return 1
        [[ "$args" == *"$STAGE_RUNNER"* && "$args" == *"$STAGE_CAND"* &&
           "$args" == *'--challenge'* &&
           "$args" == *"--policy-file ${STAGE_POLICY}"* ]]
    }
    stage_read() {
        local extra=""
        [[ -f "$STAGE_STATE" && -O "$STAGE_STATE" && ! -L "$STAGE_STATE" ]] || return 1
        # Recover the policy identity from verified lifecycle state.
        read -r STAGE_PID STAGE_BIRTH STAGE_SAVED_POLICY STAGE_SAVED_SNAPSHOT extra < "$STAGE_STATE" || return 1
        [[ -z "$extra" ]] || return 1
        [[ "$STAGE_PID" =~ ^[1-9][0-9]*$ ]] || return 1
        [[ "$STAGE_BIRTH" =~ ^[0-9]+$ ]] || return 1
        STAGE_POLICY_NAME="${STAGE_SAVED_POLICY:-compatibility}"
        [[ "$STAGE_POLICY_NAME" == 'compatibility' ||
           "$STAGE_POLICY_NAME" == 'staging' ]] || return 1
        STAGE_SNAPSHOT="${STAGE_SAVED_SNAPSHOT:-none}"
        if [[ "$STAGE_SNAPSHOT" != 'none' ]]; then
            [[ "$STAGE_SNAPSHOT" =~ ^https-stage-[0-9]+$ ]] || return 1
            STAGE_POLICY="${STAGE_ROOT}/releases/${STAGE_SNAPSHOT}/anubis/${STAGE_POLICY_NAME}-policy.yaml"
        else
            STAGE_POLICY="${STAGE_ROOT}/config/anubis/${STAGE_POLICY_NAME}-policy.yaml"
        fi
        return 0
    }

    # Verify an exact snapshot inventory, manifest, and staged input hashes.
    stage_verify_snapshot() {
        python3 - "$STAGE_ROOT" "$STAGE_SNAPSHOT" "$STAGE_POLICY_NAME" "$STAGE_CAND" <<'PYCHECK'
import hashlib
import json
from pathlib import Path
import re
import sys

root = Path(sys.argv[1])
snapshot = sys.argv[2]
policy_name = sys.argv[3]
candidate = Path(sys.argv[4])

if not re.fullmatch(r'https-stage-[0-9]+', snapshot):
    sys.exit('[FAIL] Invalid snapshot name.')

base = root / 'releases' / snapshot
expected = {
    'nginx/nginx.conf',
    'anubis/compatibility-policy.yaml',
    'anubis/staging-policy.yaml',
    'manifest.json',
    'SHA256SUMS',
}
expected_dirs = {'nginx', 'anubis'}

if (root.joinpath('releases').is_symlink() or
        base.is_symlink() or not base.is_dir()):
    sys.exit('[FAIL] Missing or unsafe snapshot directory.')

seen_files = set()
seen_dirs = set()

for path in base.rglob('*'):
    rel = path.relative_to(base).as_posix()
    if path.is_symlink():
        sys.exit('[FAIL] Linked snapshot entry: ' + rel)
    if path.is_dir():
        seen_dirs.add(rel)
    elif path.is_file() and path.stat().st_nlink == 1:
        seen_files.add(rel)
    else:
        sys.exit('[FAIL] Unsafe snapshot entry: ' + rel)

if seen_files != expected or seen_dirs != expected_dirs:
    sys.exit('[FAIL] Unexpected snapshot inventory.')

def sha(path):
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1048576), b''):
            h.update(block)
    return h.hexdigest()

manifest = json.loads((base / 'manifest.json').read_text())
policy_files = {
    'nginx/nginx.conf',
    'anubis/compatibility-policy.yaml',
    'anubis/staging-policy.yaml',
}

if (manifest.get('schema') != 'isip-waf-https-stage-snapshot-v1' or
        manifest.get('id') != snapshot or
        manifest.get('status') != 'staging-only-non-deployable'):
    sys.exit('[FAIL] Invalid staging snapshot metadata.')

fingerprints = manifest.get('files')
if not isinstance(fingerprints, dict) or set(fingerprints) != policy_files:
    sys.exit('[FAIL] Invalid manifest file inventory.')

for name in policy_files:
    if (not isinstance(fingerprints[name], str) or
            not re.fullmatch(r'[0-9a-f]{64}', fingerprints[name]) or
            sha(base / name) != fingerprints[name]):
        sys.exit('[FAIL] Manifest fingerprint mismatch: ' + name)

checks = {}
for line in (base / 'SHA256SUMS').read_text().splitlines():
    match = re.fullmatch(r'([0-9a-f]{64})  ([A-Za-z0-9_./-]+)', line)
    if not match or match.group(2) in checks:
        sys.exit('[FAIL] Invalid checksum inventory.')
    checks[match.group(2)] = match.group(1)

if set(checks) != expected - {'SHA256SUMS'}:
    sys.exit('[FAIL] Checksum inventory mismatch.')

for name, expected_hash in checks.items():
    if sha(base / name) != expected_hash:
        sys.exit('[FAIL] Snapshot checksum mismatch: ' + name)

# Require the selected snapshot to represent the current staging inputs.
comparison = {
    'nginx/nginx.conf': candidate / 'nginx.conf',
    'anubis/' + policy_name + '-policy.yaml':
        root / 'config' / 'anubis' / (policy_name + '-policy.yaml'),
}

for name, source in comparison.items():
    if (source.is_symlink() or not source.is_file() or
            source.stat().st_nlink != 1):
        sys.exit('[FAIL] Unsafe staging source: ' + name)
    if sha(source) != fingerprints[name]:
        sys.exit('[FAIL] Snapshot differs from staging source: ' + name)

print('[PASS] Verified HTTPS staging snapshot: ' + snapshot)
print('[PASS] Snapshot matches current Nginx candidate and selected policy.')
PYCHECK
    }

    if [[ "$1" == 'provision' ]]; then
        [[ -f "$STAGE_RUNNER" && -f "$STAGE_POLICY" && -f "$STAGE_CAND/nginx.conf" ]] || fail 'Missing staging inputs.'
        [[ ! -e "$STAGE_STATE" ]] || fail 'Existing lifecycle state; check status.'
        ! ss -H -lnt '( sport = :18443 )' | grep -q . || fail 'HTTPS listener occupied.'
        python3 -m py_compile "$STAGE_RUNNER" || fail 'Runner syntax invalid.'
        printf '[PASS] HTTPS-stage inputs available; staging listener free.\n'
    elif [[ "$1" == 'start' ]]; then
        [[ ! -e "$STAGE_STATE" ]] || fail 'Existing lifecycle state; check status.'
        ! ss -H -lnt '( sport = :18443 )' | grep -q . || fail 'HTTPS listener occupied.'
        [[ -f "$STAGE_RUNNER" && -f "$STAGE_POLICY" && -f "$STAGE_CAND/nginx.conf" ]] || fail 'Missing staging inputs.'
        # Verify the complete snapshot before starting any service.
        if [[ "$STAGE_SNAPSHOT" != 'none' ]]; then
            stage_verify_snapshot || fail 'HTTPS-stage snapshot verification failed.'
            STAGE_POLICY="${STAGE_ROOT}/releases/${STAGE_SNAPSHOT}/anubis/${STAGE_POLICY_NAME}-policy.yaml"
        fi
        [[ ! -L "$STAGE_LOG" ]] || fail 'Linked log rejected.'
        : > "$STAGE_LOG"
        setsid python3 -u "$STAGE_RUNNER" --candidate "$STAGE_CAND" --port 18443 \
            --hold-seconds 1800 --challenge --policy-file "$STAGE_POLICY" \
            > "$STAGE_LOG" 2>&1 < /dev/null 8>&- 9>&- &
        STAGE_PID=$!
        STAGE_BIRTH=$(process_start_time "$STAGE_PID" 2>/dev/null) || fail 'Runner process start not recorded.'
        for ((i=0; i<40; i++)); do
            stage_match "$STAGE_PID" "$STAGE_BIRTH" && break
            sleep 0.05
        done
        stage_match "$STAGE_PID" "$STAGE_BIRTH" || fail 'Runner identity mismatch.'
        printf '%s %s %s %s\n' "$STAGE_PID" "$STAGE_BIRTH" "$STAGE_POLICY_NAME" "$STAGE_SNAPSHOT" > "${STAGE_STATE}.tmp"
        mv -- "${STAGE_STATE}.tmp" "$STAGE_STATE"
        ready=0
        for ((i=0; i<360; i++)); do
            if grep -Fq '[PASS] Real HTTPS Anubis challenges issued for selected hosts' "$STAGE_LOG"; then
                ready=1
                break
            fi
            stage_match "$STAGE_PID" "$STAGE_BIRTH" || break
            sleep 0.25
        done
        if [[ "$ready" -ne 1 ]]; then
            stage_match "$STAGE_PID" "$STAGE_BIRTH" && kill -TERM "$STAGE_PID" || true
            tail -n 15 "$STAGE_LOG"
            fail 'HTTPS-stage startup failed; state retained for inspection.'
        fi
        printf '[PASS] HTTPS-stage challenges running at 127.0.0.1:18443 (30-minute limit).\n'
    elif [[ "$1" == 'status' ]]; then
        stage_read || { printf '[INFO] HTTPS-stage stopped (no state).\n'; exit 0; }
        stage_match "$STAGE_PID" "$STAGE_BIRTH" || fail 'HTTPS-stage stopped or process identity mismatch.'
        port_ready 18443 || fail 'HTTPS-stage listener unavailable.'
        printf '[PASS] HTTPS-stage runner PID %s; listener 127.0.0.1:18443; policy %s; snapshot %s.\n' "$STAGE_PID" "$STAGE_POLICY_NAME" "$STAGE_SNAPSHOT"
    elif [[ "$1" == 'stop' ]]; then
        stage_read || fail 'No verified HTTPS-stage state to stop.'
        if stage_match "$STAGE_PID" "$STAGE_BIRTH"; then
            kill -TERM "$STAGE_PID" || fail 'Cannot signal verified runner.'
            for ((i=0; i<120; i++)); do
                stage_match "$STAGE_PID" "$STAGE_BIRTH" || break
                sleep 0.25
            done
            stage_match "$STAGE_PID" "$STAGE_BIRTH" && fail 'Runner did not stop; state retained.'
        fi
        ! ss -H -lnt '( sport = :18443 )' | grep -q . || fail 'HTTPS listener still occupied; state retained.'
        rm -- "$STAGE_STATE"
        printf '[PASS] HTTPS-stage stopped and state cleared.\n'
    else
        fail 'Usage: WAFctl {provision|start|status|stop} https-stage'
    fi
    exit 0
fi

[[ $# -eq 2 ]] || fail 'Usage: isip_waf_lifecycle.sh {provision|start|status|stop} experiment-01'
[[ "$2" == 'experiment-01' ]] || fail 'Only experiment-01 is supported.'
validate_inputs
prepare_runtime
if [[ "$1" == 'provision' ]]; then
    provision
elif [[ "$1" == 'start' ]]; then
    start
elif [[ "$1" == 'status' ]]; then
    status
elif [[ "$1" == 'stop' ]]; then
    stop
else
    fail 'Unknown lifecycle command.'
fi
)

#------------------------------------------------------------------------------
# embedded utility: isip_waf_clone.sh
#
# purpose:
# Create draft candidates without executing manifest contents.
#
# archived original:
# scripts/archive/legacy-scripts/isip_waf_clone.sh
#------------------------------------------------------------------------------
wafctl_clone() (
#
# file: isip_waf/scripts/isip_waf_clone.sh
#
# revision history:
#
# 20261103 (NE): integrated the shared configuration library
# 20261103 (NE): initial version
#
# This program creates a draft candidate from an existing ISIP WAF
# environment manifest.
#
# Draft candidates are stored separately from runnable environments.
# Cloning does not start services, install software, assign ports,
# or alter production configurations.
#
# Existing runtime paths in the cloned manifest are reference values.
# They must be replaced and validated before any candidate is deployed.
#------------------------------------------------------------------------------

# reject unset variables
#
set -u

# detect failed commands in pipelines
#
set -o pipefail

# restrict the permissions of newly created files
#
umask 077

# locate the WAF project root
#
WAF_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

# define the environment manifest directory
#
ENV_DIR="${WAF_ROOT}/config/environments"

# define the draft candidate directory
#
CANDIDATE_DIR="${WAF_ROOT}/config/candidates"

# locate the shared configuration library
#
CONFIG_LIB="${WAF_ROOT}/lib/isip_waf_config.sh"

# verify that the shared library is a readable regular file
#
wafctl_require_config_library "$CONFIG_LIB" || exit 1

# load the trusted configuration functions
#
source "$CONFIG_LIB"

# declare storage for the source manifest
#
declare -A SOURCE_SETTINGS=()

# display the expected arguments
#
usage() {

    # display the command syntax
    #
    printf 'usage: %s source-environment candidate-name\n' \
        "${0##*/}" >&2
}

# report a cloning error
#
error() {

    # display the error message
    #
    printf 'error: %s\n' "$1" >&2

    # return failure
    #
    return 1
}

# require exactly two arguments
#
if [[ $# -ne 2 ]]; then

    # display the expected arguments
    #
    usage

    # terminate unsuccessfully
    #
    exit 1
fi

# store the source environment name
#
SOURCE_NAME="$1"

# store the new candidate name
#
CANDIDATE_NAME="$2"

# validate the source environment name
#
if ! waf_config_valid_name "$SOURCE_NAME"; then

    # reject the invalid source name
    #
    error "invalid source environment name"

    # terminate unsuccessfully
    #
    exit 1
fi

# validate the candidate name
#
if ! waf_config_valid_name "$CANDIDATE_NAME"; then

    # reject the invalid candidate name
    #
    error "invalid candidate name"

    # terminate unsuccessfully
    #
    exit 1
fi

# require different source and candidate names
#
if [[ "$SOURCE_NAME" == "$CANDIDATE_NAME" ]]; then

    # reject the duplicate identity
    #
    error "source and candidate names must differ"

    # terminate unsuccessfully
    #
    exit 1
fi

# locate the source manifest
#
SOURCE_FILE="${ENV_DIR}/${SOURCE_NAME}/${SOURCE_NAME}.env"

# locate the target candidate directory
#
TARGET_DIR="${CANDIDATE_DIR}/${CANDIDATE_NAME}"

# locate the target candidate manifest
#
TARGET_FILE="${TARGET_DIR}/${CANDIDATE_NAME}.env"

# require a readable regular source manifest without a symlink
#
if [[ ! -f "$SOURCE_FILE" || ! -r "$SOURCE_FILE" || -L "$SOURCE_FILE" ]]; then

    # report an unavailable source manifest
    #
    error "source environment unavailable: ${SOURCE_NAME}"

    # terminate unsuccessfully
    #
    exit 1
fi

# parse the source manifest without evaluating its contents
#
if ! waf_config_load "$SOURCE_FILE" SOURCE_SETTINGS; then

    # terminate when source parsing fails
    #
    exit 1
fi

# require the source identity to match its manifest location
#
if [[ "${SOURCE_SETTINGS[WAF_ENV_NAME]-}" != "$SOURCE_NAME" ]]; then

    # reject a mismatched source identity
    #
    error "source manifest failed cloning validation"

    # terminate unsuccessfully
    #
    exit 1
fi

# require a defined nonempty source mode
#
if ! waf_config_has SOURCE_SETTINGS WAF_ENV_MODE ||
   [[ -z "${SOURCE_SETTINGS[WAF_ENV_MODE]}" ]]; then

    # reject a missing or empty source mode
    #
    error "source manifest failed cloning validation"

    # terminate unsuccessfully
    #
    exit 1
fi

# prevent duplicate source-parent metadata in a cloned manifest
#
if waf_config_has SOURCE_SETTINGS WAF_SOURCE_ENV; then

    # reject an already-derived source manifest
    #
    error "source manifest already contains parent metadata"

    # terminate unsuccessfully
    #
    exit 1
fi

# verify that the destination does not already exist
#
if [[ -e "$TARGET_DIR" || -L "$TARGET_DIR" ]]; then

    # refuse to replace an existing candidate
    #
    error "candidate already exists: ${CANDIDATE_NAME}"

    # terminate unsuccessfully
    #
    exit 1
fi

# create the candidate storage directory if necessary
#
if ! mkdir -p -m 700 -- "$CANDIDATE_DIR"; then

    # report the directory creation failure
    #
    error "cannot create candidate storage"

    # terminate unsuccessfully
    #
    exit 1
fi

# create a uniquely owned candidate directory
#
if ! mkdir -m 700 -- "$TARGET_DIR"; then

    # report a conflicting or unavailable destination
    #
    error "cannot create candidate: ${CANDIDATE_NAME}"

    # terminate unsuccessfully
    #
    exit 1
fi

# construct the draft manifest without executing its contents:
#  The shared library has already validated all assignments.
#  This transformation replaces only the identity and mode,
#  inserts the parent identity, and retains other source lines.
#
if ! awk -v source="$SOURCE_NAME" -v target="$CANDIDATE_NAME" '
    /^WAF_ENV_NAME=/ {
        $0 = "WAF_ENV_NAME=\"" target "\""
    }

    /^WAF_ENV_MODE=/ {
        $0 = "WAF_ENV_MODE=\"draft\""
        $0 = $0 "\nWAF_SOURCE_ENV=\"" source "\""
    }

    {
        if (NR == 1) {
            print "# draft candidate: not independently provisioned"
            print "# runtime paths and ports are reference values only"
            print "#"
        }
        print
    }
' "$SOURCE_FILE" > "$TARGET_FILE"; then

    # discard an incomplete target manifest
    #
    rm -f -- "$TARGET_FILE"

    # remove the newly created candidate directory
    #
    rmdir -- "$TARGET_DIR"

    # report the source transformation failure
    #
    error "source manifest failed cloning validation"

    # terminate unsuccessfully
    #
    exit 1
fi

# report successful creation
#
printf '\nISIP WAF CANDIDATE CREATED\n'

# display the report separator
#
printf '%s\n' '----------------------------------------'

# display the source environment
#
printf '%-14s %s\n' 'Source:' "$SOURCE_NAME"

# display the new candidate
#
printf '%-14s %s\n' 'Candidate:' "$CANDIDATE_NAME"

# display the candidate state
#
printf '%-14s %s\n' 'State:' 'draft'

# display the manifest location
#
printf '%-14s %s\n' 'Manifest:' "$TARGET_FILE"

# explain the clone limitations
#
printf '\nNo services were started or modified.\n'

# warn that runtime values are not independent
#
printf 'Runtime paths and ports must be provisioned before deployment.\n'

# terminate successfully
#
exit 0

#
)

#------------------------------------------------------------------------------
# embedded utility: isip_waf_validate.sh
#
# purpose:
# Validate draft candidates, TCP settings, and inherited resources.
# Structural validity does not authorize deployment.
#
# original:
# scripts/archive/legacy-scripts/isip_waf_validate.sh
#------------------------------------------------------------------------------
wafctl_validate() (
#
# file: isip_waf/scripts/isip_waf_validate.sh
#
# revision history:
#
# 20261103 (NE): integrated shared configuration library
# 20261103 (NE): initial version
#
# This program validates an ISIP WAF draft candidate manifest.
#
# It checks manifest syntax, candidate identity, parent identity,
# required settings, TCP ports, and inherited runtime resources.
#
# Draft validation and deployment readiness are separate results.
# A valid draft is never considered approved for deployment.
#
# This utility reads local files only. It does not execute
# manifests, inspect privileged services, or change configuration.
#------------------------------------------------------------------------------

# reject references to unset variables
#
set -u

# detect failed pipeline commands
#
set -o pipefail

# locate the WAF source directory
#
WAF_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

# locate the shared configuration library
#
CONFIG_LIB="${WAF_ROOT}/lib/isip_waf_config.sh"

# require a readable, non-symlinked library
#
wafctl_require_config_library "$CONFIG_LIB" || exit 1

# load the trusted shared configuration functions
#
source "$CONFIG_LIB"

# define the candidate configuration directory
#
CANDIDATE_DIR="${WAF_ROOT}/config/candidates"

# define the registered environment directory
#
ENV_DIR="${WAF_ROOT}/config/environments"

# store parsed manifest values
#
declare -A SETTINGS=()

# store source manifest values
#
declare -A SOURCE_SETTINGS=()

# count structural validation failures
#
FAILURES=0

# count inherited resources requiring provisioning
#
BLOCKERS=0

# display the command syntax
#
usage() {

    # display the expected argument
    #
    printf 'usage: %s candidate-name\n' "${0##*/}" >&2
}

# display a successful validation
#
pass() {

    # print the check result
    #
    printf '[PASS] %s\n' "$1"
}

# display an unsuccessful validation
#
fail() {

    # print the failed check
    #
    printf '[FAIL] %s\n' "$1"

    # increment the failure counter
    #
    FAILURES=$((FAILURES + 1))
}

# display a deployment blocker
#
blocked() {

    # print the blocked resource
    #
    printf '[BLOCKED] %s\n' "$1"

    # increment the blocker counter
    #
    BLOCKERS=$((BLOCKERS + 1))
}

# validate the required candidate settings
#
check_required_settings() {

    # define settings required by the current manifest format
    #
    local required=(
        WAF_ENV_NAME
        WAF_ENV_MODE
        WAF_SOURCE_ENV
        WAF_NGINX_CONF
        WAF_NGINX_PID
        WAF_NGINX_BIND
        WAF_NGINX_HTTP_PORT
        WAF_NGINX_HTTPS_PORT
        WAF_ANUBIS_UNIT
        WAF_ANUBIS_ENV
        WAF_ANUBIS_BIND
        WAF_ANUBIS_PORT
        WAF_ANUBIS_METRICS_PORT
        WAF_APACHE_BACKEND
    )

    # initialize the current setting name
    #
    local key=""

    # count missing settings
    #
    local missing=0

    # inspect every required setting
    #
    for key in "${required[@]}"; do

        # reject missing definitions
        #
        if ! waf_config_has SETTINGS "$key"; then

            # report the missing setting
            #
            fail "Missing setting: $key"

            # increment the missing setting counter
            #
            missing=$((missing + 1))
        fi
    done

    # reject incomplete manifests
    #
    if [[ "$missing" -ne 0 ]]; then

        # return failure
        #
        return 1
    fi

    # report a complete manifest
    #
    pass "Required settings present"

    # return success
    #
    return 0
}

# validate the candidate's configured ports
#
check_ports() {

    # define required TCP port settings
    #
    local port_keys=(
        WAF_NGINX_HTTP_PORT
        WAF_ANUBIS_PORT
        WAF_ANUBIS_METRICS_PORT
    )

    # initialize the current key
    #
    local key=""

    # initialize the current port
    #
    local port=""

    # store ports already encountered
    #
    declare -A seen=()

    # inspect the optional HTTPS port if configured
    #
    if [[ -n "${SETTINGS[WAF_NGINX_HTTPS_PORT]}" ]]; then

        # include HTTPS in port validation
        #
        port_keys+=(WAF_NGINX_HTTPS_PORT)
    fi

    # validate every configured TCP port
    #
    for key in "${port_keys[@]}"; do

        # obtain the current port
        #
        port="${SETTINGS[$key]}"

        # reject invalid port numbers
        #
        if ! waf_config_valid_port "$port"; then

            # report the incorrect setting
            #
            fail "Invalid TCP port: $key"

            # continue checking other ports
            #
            continue
        fi

        # reject a duplicate listener port
        #
        if [[ -v "seen[$port]" ]]; then

            # report the port conflict
            #
            fail "Duplicate configured TCP port: $port"

        # record the valid unique port
        #
        else

            # mark the port as seen
            #
            seen["$port"]=1
        fi
    done
}

# check whether a runtime setting is still inherited:
#  The first argument identifies the setting.
#  An inherited value prevents independent deployment.
#
check_inherited_resource() {

    # store the setting name
    #
    local key="$1"

    # compare the candidate with its parent
    #
    if [[ "${SETTINGS[$key]}" == "${SOURCE_SETTINGS[$key]-}" ]]; then

        # report an inherited runtime resource
        #
        blocked "$key still references the source environment"
    fi
}

# require exactly one candidate name
#
if [[ $# -ne 1 ]]; then

    # display command usage
    #
    usage

    # terminate unsuccessfully
    #
    exit 1
fi

# store the selected candidate name
#
CANDIDATE_NAME="$1"

# validate the candidate name
#
if ! waf_config_valid_name "$CANDIDATE_NAME"; then

    # report an invalid name
    #
    printf 'error: invalid candidate name\n' >&2

    # terminate unsuccessfully
    #
    exit 1
fi

# construct the candidate manifest location
#
CANDIDATE_FILE="${CANDIDATE_DIR}/${CANDIDATE_NAME}/${CANDIDATE_NAME}.env"

# require a readable regular manifest without a symbolic link
#
if [[ ! -f "$CANDIDATE_FILE" || ! -r "$CANDIDATE_FILE" ||
      -L "$CANDIDATE_FILE" ]]; then

    # report an unavailable candidate
    #
    printf 'error: candidate unavailable\n' >&2

    # terminate unsuccessfully
    #
    exit 1
fi

# parse the candidate manifest
#
if ! waf_config_load "$CANDIDATE_FILE" SETTINGS; then

    # terminate on parsing failure
    #
    exit 1
fi

# verify the candidate identity
#
if [[ "${SETTINGS[WAF_ENV_NAME]-}" != "$CANDIDATE_NAME" ]]; then

    # reject the identity mismatch
    #
    printf 'error: candidate identity mismatch\n' >&2

    # terminate unsuccessfully
    #
    exit 1
fi

# verify that the candidate is a draft
#
if [[ "${SETTINGS[WAF_ENV_MODE]-}" != "draft" ]]; then

    # reject an unsupported candidate mode
    #
    printf 'error: candidate is not a draft\n' >&2

    # terminate unsuccessfully
    #
    exit 1
fi

# retrieve the source environment identity
#
SOURCE_NAME="${SETTINGS[WAF_SOURCE_ENV]-}"

# validate the source environment name
#
if ! waf_config_valid_name "$SOURCE_NAME"; then

    # reject an invalid source
    #
    printf 'error: invalid source environment\n' >&2

    # terminate unsuccessfully
    #
    exit 1
fi

# construct the parent manifest location
#
SOURCE_FILE="${ENV_DIR}/${SOURCE_NAME}/${SOURCE_NAME}.env"

# verify that the parent manifest is available
#
if [[ ! -f "$SOURCE_FILE" || ! -r "$SOURCE_FILE" ||
      -L "$SOURCE_FILE" ]]; then

    # report an unavailable parent
    #
    printf 'error: source environment unavailable\n' >&2

    # terminate unsuccessfully
    #
    exit 1
fi

# parse the parent environment manifest
#
if ! waf_config_load "$SOURCE_FILE" SOURCE_SETTINGS; then

    # terminate on parsing failure
    #
    exit 1
fi

# verify the parent environment identity
#
if [[ "${SOURCE_SETTINGS[WAF_ENV_NAME]-}" != "$SOURCE_NAME" ]]; then

    # reject the incorrect parent identity
    #
    printf 'error: source identity mismatch\n' >&2

    # terminate unsuccessfully
    #
    exit 1
fi

# display the candidate validation heading
#
printf '\nISIP WAF CANDIDATE VALIDATION\n'

# display the separator
#
printf '%s\n' '----------------------------------------'

# display the candidate identity
#
printf '%-12s %s\n' 'Candidate:' "$CANDIDATE_NAME"

# display the parent environment
#
printf '%-12s %s\n' 'Source:' "$SOURCE_NAME"

# verify required manifest settings
#
if ! check_required_settings; then

    # report incomplete structural validation
    #
    printf '\n[FAIL] Candidate structure invalid.\n'

    # terminate unsuccessfully
    #
    exit 1
fi

# validate the configured TCP ports
#
check_ports

# verify that the declared listener addresses are loopback-only:
#  This first version supports the existing IPv4 laboratory layout.
#
if [[ "${SETTINGS[WAF_NGINX_BIND]}" == "127.0.0.1" &&
      "${SETTINGS[WAF_ANUBIS_BIND]}" == "127.0.0.1" ]]; then

    # report safe draft listener addresses
    #
    pass "Draft listeners use IPv4 loopback addresses"

# handle non-loopback listener addresses
#
else

    # reject unexpected draft listener addresses
    #
    fail "Draft listeners must use IPv4 loopback addresses"
fi

# terminate on structural validation failures
#
if [[ "$FAILURES" -ne 0 ]]; then

    # display the number of failures
    #
    printf '\nStructural failures: %d\n' "$FAILURES"

    # report invalid candidate structure
    #
    printf '[FAIL] Candidate structure invalid.\n'

    # terminate unsuccessfully
    #
    exit 1
fi

# report successful structural validation
#
pass "Draft manifest structurally valid"

# display the deployment readiness heading
#
printf '\nDEPLOYMENT READINESS\n'

# display the separator
#
printf '%s\n' '----------------------------------------'

# check inherited Nginx configuration
#
check_inherited_resource WAF_NGINX_CONF

# check inherited Nginx PID file
#
check_inherited_resource WAF_NGINX_PID

# check inherited Nginx HTTP listener
#
check_inherited_resource WAF_NGINX_HTTP_PORT

# check inherited Nginx HTTPS listener when configured
#
if [[ -n "${SETTINGS[WAF_NGINX_HTTPS_PORT]}" ]]; then

    # check the inherited HTTPS port
    #
    check_inherited_resource WAF_NGINX_HTTPS_PORT
fi

# check inherited Anubis service
#
check_inherited_resource WAF_ANUBIS_UNIT

# check inherited Anubis configuration
#
check_inherited_resource WAF_ANUBIS_ENV

# check inherited Anubis HTTP listener
#
check_inherited_resource WAF_ANUBIS_PORT

# check inherited Anubis metrics listener
#
check_inherited_resource WAF_ANUBIS_METRICS_PORT

# report the number of inherited resource blockers
#
printf '\nInherited resource blockers: %d\n' "$BLOCKERS"

# prohibit deployment while the manifest remains a draft
#
printf '[BLOCKED] Draft candidates are not approved for deployment.\n'

# explain the result of the structural validation
#
printf '[PASS] Draft validation completed.\n'

# terminate successfully because draft structure is valid:
#  Exit status zero does not indicate deployment approval.
#
exit 0

#
)

#------------------------------------------------------------------------------
# embedded utility: isip_waf_plan.sh
#
# purpose:
# Inspect draft resource assignments and live TCP listeners.
# This function is advisory and never authorizes deployment.
#
# archived original:
# scripts/archive/legacy-scripts/isip_waf_plan.sh
#------------------------------------------------------------------------------
wafctl_plan() (
#
# file: isip_waf/scripts/isip_waf_plan.sh
#
# revision history:
#
# 20261103 (NE): integrated the shared configuration library
# 20261103 (NE): initial version
#
# This program creates a read-only provisioning plan for a draft
# ISIP WAF candidate.
#
# It compares resource assignments with the parent environment
# and checks live TCP listener ports on the current host.
#
# No ports are allocated or reserved. No configurations or services
# are created, modified, started, stopped, or reloaded.
#
# The resulting report is advisory and never authorizes deployment.
#------------------------------------------------------------------------------

# reject references to unset variables
#
set -u

# detect failed commands in pipelines
#
set -o pipefail

# locate the project root
#
WAF_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

# locate the shared configuration library
#
CONFIG_LIB="${WAF_ROOT}/lib/isip_waf_config.sh"

# require the trusted library to be available
#
wafctl_require_config_library "$CONFIG_LIB" || exit 1

# load the trusted configuration functions
#
source "$CONFIG_LIB"

# locate registered environment manifests
#
ENV_DIR="${WAF_ROOT}/config/environments"

# locate draft candidate manifests
#
CANDIDATE_DIR="${WAF_ROOT}/config/candidates"

# store parent environment settings
#
declare -A SOURCE_SETTINGS=()

# store candidate settings
#
declare -A CANDIDATE_SETTINGS=()

# store TCP ports found in the current listener inventory
#
declare -A LISTENING_PORTS=()

# initialize the number of inherited resources
#
INHERITED_COUNT=0

# initialize the number of listening port conflicts
#
OCCUPIED_COUNT=0

# display command usage
#
usage() {

    # display the required command format
    #
    printf 'usage: %s candidate-name\n' "${0##*/}" >&2
}

# report an error and return failure
#
error() {

    # display the supplied error message
    #
    printf 'error: %s\n' "$1" >&2

    # return failure
    #
    return 1
}

# obtain all currently listening TCP ports:
#  The inspection deliberately considers all local addresses,
#  including IPv4, IPv6, and wildcard bindings.
#  A missing listener is not proof that a port is available.
#
load_listeners() {

    # initialize the socket inventory
    #
    local inventory=""

    # obtain the listener inventory without sudo
    #
    if ! inventory=$(ss -H -lnt 2>/dev/null); then

        # report unavailable socket information
        #
        error "cannot inspect TCP listeners"

        # return failure
        #
        return 1
    fi

    # initialize socket fields
    #
    local state=""
    local recvq=""
    local sendq=""
    local local_address=""
    local peer_address=""
    local port=""

    # read each listening socket record
    #
    while read -r state recvq sendq local_address peer_address; do

        # ignore empty records
        #
        if [[ -z "$local_address" ]]; then

            # continue to the next socket
            #
            continue
        fi

        # extract the numeric port after the last colon
        #
        port="${local_address##*:}"

        # record valid listening ports
        #
        if waf_config_valid_port "$port"; then

            # mark the port as occupied
            #
            LISTENING_PORTS["$port"]=1
        fi

    # process the inventory received from ss
    #
    done <<< "$inventory"

    # return successful socket inspection
    #
    return 0
}

# report one inherited or independent runtime resource:
#  The first argument identifies the manifest setting.
#  The second argument describes the resource.
#
report_resource() {

    # store the setting name
    #
    local key="$1"

    # store the description
    #
    local label="$2"

    # read the parent setting
    #
    local original="${SOURCE_SETTINGS[$key]}"

    # read the candidate setting
    #
    local proposed="${CANDIDATE_SETTINGS[$key]}"

    # identify an inherited assignment
    #
    if [[ "$proposed" == "$original" ]]; then

        # report the inherited resource
        #
        printf '[INHERITED] %-25s %s\n' "$label" "$key"

        # count the inherited resource
        #
        INHERITED_COUNT=$((INHERITED_COUNT + 1))

    # identify an independently specified value
    #
    else

        # report a changed resource assignment
        #
        printf '[CHANGED]   %-25s %s\n' "$label" "$key"
    fi
}

# report one network port assignment:
#  The first argument identifies the port setting.
#  The second argument describes the listener.
#  An empty HTTPS setting indicates no HTTPS listener.
#
report_port() {

    # store the setting name
    #
    local key="$1"

    # store the listener description
    #
    local label="$2"

    # retrieve the candidate port
    #
    local port="${CANDIDATE_SETTINGS[$key]}"

    # ignore an intentionally absent HTTPS listener
    #
    if [[ "$key" == "WAF_NGINX_HTTPS_PORT" && -z "$port" ]]; then

        # report the disabled listener
        #
        printf '[SKIP]      %s not configured\n' "$label"

        # return success
        #
        return 0
    fi

    # reject invalid numeric ports
    #
    if ! waf_config_valid_port "$port"; then

        # report the invalid setting
        #
        error "invalid TCP port: $key"

        # return failure
        #
        return 1
    fi

    # check whether the candidate inherited this port
    #
    report_resource "$key" "$label"

    # determine whether the port is currently listening
    #
    if [[ -v "LISTENING_PORTS[$port]" ]]; then

        # report a currently occupied TCP port
        #
        printf '  [LISTENING] TCP port %s is occupied\n' "$port"

        # increment the occupied port count
        #
        OCCUPIED_COUNT=$((OCCUPIED_COUNT + 1))

    # report that no active listener was found
    #
    else

        # describe the limited socket observation
        #
        printf '  [NOT LISTENING] TCP port %s\n' "$port"
    fi

    # return success
    #
    return 0
}

# require a candidate name
#
if [[ $# -ne 1 ]]; then

    # display command usage
    #
    usage

    # terminate unsuccessfully
    #
    exit 1
fi

# store the candidate name
#
CANDIDATE_NAME="$1"

# validate the candidate name
#
if ! waf_config_valid_name "$CANDIDATE_NAME"; then

    # report an invalid name
    #
    error "invalid candidate name"

    # terminate unsuccessfully
    #
    exit 1
fi

# locate the draft manifest
#
CANDIDATE_FILE="${CANDIDATE_DIR}/${CANDIDATE_NAME}/${CANDIDATE_NAME}.env"

# require a readable regular file
#
if [[ ! -f "$CANDIDATE_FILE" || ! -r "$CANDIDATE_FILE" ||
      -L "$CANDIDATE_FILE" ]]; then

    # report an unavailable candidate
    #
    error "candidate unavailable"

    # terminate unsuccessfully
    #
    exit 1
fi

# parse the candidate manifest
#
if ! waf_config_load "$CANDIDATE_FILE" CANDIDATE_SETTINGS; then

    # terminate on manifest parsing failure
    #
    exit 1
fi

# verify the candidate identity
#
if [[ "${CANDIDATE_SETTINGS[WAF_ENV_NAME]-}" != "$CANDIDATE_NAME" ]]; then

    # reject the identity mismatch
    #
    error "candidate identity mismatch"

    # terminate unsuccessfully
    #
    exit 1
fi

# require draft mode
#
if [[ "${CANDIDATE_SETTINGS[WAF_ENV_MODE]-}" != "draft" ]]; then

    # reject non-draft candidates
    #
    error "candidate is not a draft"

    # terminate unsuccessfully
    #
    exit 1
fi

# obtain the parent environment name
#
SOURCE_NAME="${CANDIDATE_SETTINGS[WAF_SOURCE_ENV]-}"

# validate the parent environment name
#
if ! waf_config_valid_name "$SOURCE_NAME"; then

    # report the invalid parent
    #
    error "invalid source environment"

    # terminate unsuccessfully
    #
    exit 1
fi

# locate the parent manifest
#
SOURCE_FILE="${ENV_DIR}/${SOURCE_NAME}/${SOURCE_NAME}.env"

# require a readable source manifest
#
if [[ ! -f "$SOURCE_FILE" || ! -r "$SOURCE_FILE" ||
      -L "$SOURCE_FILE" ]]; then

    # report an unavailable parent
    #
    error "source environment unavailable"

    # terminate unsuccessfully
    #
    exit 1
fi

# parse the parent manifest
#
if ! waf_config_load "$SOURCE_FILE" SOURCE_SETTINGS; then

    # terminate on parsing failure
    #
    exit 1
fi

# verify the source identity
#
if [[ "${SOURCE_SETTINGS[WAF_ENV_NAME]-}" != "$SOURCE_NAME" ]]; then

    # report the mismatched identity
    #
    error "source environment identity mismatch"

    # terminate unsuccessfully
    #
    exit 1
fi

# define resources required by the current planner
#
RESOURCE_KEYS=(
    WAF_NGINX_CONF
    WAF_NGINX_PID
    WAF_NGINX_HTTP_PORT
    WAF_NGINX_HTTPS_PORT
    WAF_ANUBIS_UNIT
    WAF_ANUBIS_ENV
    WAF_ANUBIS_PORT
    WAF_ANUBIS_METRICS_PORT
)

# verify that both manifests define each resource
#
for key in "${RESOURCE_KEYS[@]}"; do

    # require the source setting
    #
    if ! waf_config_has SOURCE_SETTINGS "$key"; then

        # report the missing source setting
        #
        error "missing setting: $key"

        # terminate unsuccessfully
        #
        exit 1
    fi

    # require the candidate setting
    #
    if ! waf_config_has CANDIDATE_SETTINGS "$key"; then

        # report the missing candidate setting
        #
        error "missing setting: $key"

        # terminate unsuccessfully
        #
        exit 1
    fi
done

# inspect currently listening TCP ports
#
if ! load_listeners; then

    # terminate without making unsupported claims
    #
    exit 1
fi

# display the provisioning plan heading
#
printf '\nISIP WAF PROVISIONING PLAN\n'

# display the heading separator
#
printf '%s\n' '----------------------------------------'

# display the candidate identity
#
printf '%-13s %s\n' 'Candidate:' "$CANDIDATE_NAME"

# display the parent identity
#
printf '%-13s %s\n' 'Source:' "$SOURCE_NAME"

# display the candidate mode
#
printf '%-13s %s\n' 'Mode:' 'draft'

# display the runtime resources heading
#
printf '\nRUNTIME RESOURCES\n'

# display the heading separator
#
printf '%s\n' '----------------------------------------'

# inspect the Nginx configuration assignment
#
report_resource WAF_NGINX_CONF "Nginx configuration"

# inspect the Nginx PID file assignment
#
report_resource WAF_NGINX_PID "Nginx PID file"

# inspect the Anubis instance assignment
#
report_resource WAF_ANUBIS_UNIT "Anubis service"

# inspect the Anubis configuration assignment
#
report_resource WAF_ANUBIS_ENV "Anubis environment file"

# display the network resources heading
#
printf '\nNETWORK RESOURCES\n'

# display the heading separator
#
printf '%s\n' '----------------------------------------'

# inspect the Nginx HTTP assignment
#
report_port WAF_NGINX_HTTP_PORT "Nginx HTTP" || exit 1

# inspect the optional Nginx HTTPS assignment
#
report_port WAF_NGINX_HTTPS_PORT "Nginx HTTPS" || exit 1

# inspect the Anubis HTTP assignment
#
report_port WAF_ANUBIS_PORT "Anubis HTTP" || exit 1

# inspect the Anubis metrics assignment
#
report_port WAF_ANUBIS_METRICS_PORT "Anubis metrics" || exit 1

# display the provisioning summary
#
printf '\nPROVISIONING SUMMARY\n'

# display the heading separator
#
printf '%s\n' '----------------------------------------'

# report inherited resource assignments
#
printf 'Inherited resource assignments: %d\n' "$INHERITED_COUNT"

# report currently listening port assignments
#
printf 'Ports with live TCP listeners:  %d\n' "$OCCUPIED_COUNT"

# prohibit activation of the draft
#
printf '\n[BLOCKED] Candidate remains in draft mode.\n'

# explain the limitations of socket inspection
#
printf '[INFO] Unoccupied ports are not reserved or guaranteed available.\n'

# explain that more validation is required
#
printf '[INFO] Paths, services, policies, and deployment safety need further checks.\n'

# confirm that this operation made no changes
#
printf '[PASS] Read-only provisioning plan completed.\n'

# terminate successfully:
#  Success indicates that the report was generated.
#  It does not indicate deployment readiness.
#
exit 0

#
)

#------------------------------------------------------------------------------
# embedded utility: isip_waf_snapshot.sh
#
# purpose:
# Capture private, checksummed registered-environment manifests.
# Snapshots are not production backups or recovery checkpoints.
#
# original:
# scripts/archive/legacy-scripts/isip_waf_snapshot.sh
#------------------------------------------------------------------------------
wafctl_snapshot() (
#
# file: isip_waf/scripts/isip_waf_snapshot.sh
#
# revision history:
#
# 20261103 (NE): initial version
#
# This program saves a versioned copy of a registered WAF environment
# manifest for review and future configuration-history features.
#
# This first version captures the project manifest only. It does not
# copy installed Nginx, Anubis, Apache, TLS keys, or running state.
# No services or production configuration files are modified.
#------------------------------------------------------------------------------

# reject unset variables and failed pipeline commands
#
set -u
set -o pipefail

# restrict access to newly created snapshot files
#
umask 077

# locate the project root
#
WAF_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

# locate the shared configuration library
#
CONFIG_LIB="${WAF_ROOT}/lib/isip_waf_config.sh"

# locate registered environments and snapshot storage
#
ENV_DIR="${WAF_ROOT}/config/environments"
SNAPSHOT_DIR="${WAF_ROOT}/snapshots"

# display the supported command syntax
#
usage() {

    # print the required argument
    #
    printf 'usage: %s environment-name\n' "${0##*/}" >&2
}

# report an error without changing existing snapshots
#
error() {

    # print the supplied error message
    #
    printf 'error: %s\n' "$1" >&2
    return 1
}

# require one environment name
#
if [[ $# -ne 1 ]]; then

    # display usage information
    #
    usage
    exit 1
fi

# require the trusted shared library to be a regular file
#
if [[ ! -f "$CONFIG_LIB" || ! -r "$CONFIG_LIB" || -L "$CONFIG_LIB" ]]; then

    # reject the missing library
    #
    error 'configuration library unavailable'
    exit 1
fi

# load trusted library functions, never environment manifests
#
source "$CONFIG_LIB"

# validate the requested environment name
#
ENV_NAME="$1"
if ! waf_config_valid_name "$ENV_NAME"; then

    # reject paths or unsupported characters
    #
    error 'invalid environment name'
    exit 1
fi

# determine the registered source manifest
#
SOURCE_FILE="${ENV_DIR}/${ENV_NAME}/${ENV_NAME}.env"

# reject missing files, symlinked manifests, and symlinked directories
#
if [[ ! -f "$SOURCE_FILE" || ! -r "$SOURCE_FILE" || -L "$SOURCE_FILE" ||
      -L "${ENV_DIR}/${ENV_NAME}" || -L "$ENV_DIR" ]]; then

    # report unavailable environment
    #
    error 'registered environment manifest unavailable'
    exit 1
fi

# parse the source without executing any configuration value
#
declare -A SETTINGS=()
if ! waf_config_load "$SOURCE_FILE" SETTINGS; then

    # reject invalid configuration syntax
    #
    exit 1
fi

# verify that the manifest belongs to the selected environment
#
if [[ "${SETTINGS[WAF_ENV_NAME]-}" != "$ENV_NAME" ]]; then

    # reject identity mismatches
    #
    error 'environment identity mismatch'
    exit 1
fi

# refuse draft manifests in the registered environment directory
#
if [[ "${SETTINGS[WAF_ENV_MODE]-}" == 'draft' ||
      -z "${SETTINGS[WAF_ENV_MODE]-}" ]]; then

    # keep snapshots scoped to registered environments
    #
    error 'environment must be registered and non-draft'
    exit 1
fi

# reject symbolic links at the snapshot storage boundaries
#
if [[ -L "$SNAPSHOT_DIR" || -L "${SNAPSHOT_DIR}/${ENV_NAME}" ]]; then

    # avoid writing through symbolic-link storage paths
    #
    error 'snapshot storage must not be a symbolic link'
    exit 1
fi

# create private snapshot storage directories
#
if ! mkdir -p -m 700 -- "${SNAPSHOT_DIR}/${ENV_NAME}"; then

    # report inability to create snapshot storage
    #
    error 'cannot create snapshot storage'
    exit 1
fi

# generate a UTC timestamp for the snapshot identifier
#
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"

# allocate a unique private directory for this snapshot
#
if ! TARGET_DIR="$(mktemp -d "${SNAPSHOT_DIR}/${ENV_NAME}/${STAMP}.XXXXXX")"; then

    # report allocation failure
    #
    error 'cannot allocate snapshot directory'
    exit 1
fi

# discard only an incomplete snapshot on failure
#
COMMITTED=0
cleanup() {

    # remove the new temporary snapshot only if creation failed
    #
    if [[ "$COMMITTED" -ne 1 ]]; then
        rm -rf -- "$TARGET_DIR"
    fi
}

# register cleanup for interrupted or failed creation
#
trap cleanup EXIT

# copy the manifest without modifying the registered source
#
if ! cp -- "$SOURCE_FILE" "${TARGET_DIR}/manifest.env"; then

    # reject an incomplete snapshot
    #
    error 'cannot copy environment manifest'
    exit 1
fi

# protect the new copy against access by other users
#
if ! chmod 600 -- "${TARGET_DIR}/manifest.env"; then

    # reject improperly protected data
    #
    error 'cannot protect snapshot manifest'
    exit 1
fi

# compute a checksum of the copied data, not the source
#
if ! DIGEST="$(sha256sum -- "${TARGET_DIR}/manifest.env")"; then

    # reject checksum failure
    #
    error 'cannot calculate snapshot checksum'
    exit 1
fi

# retain only the SHA-256 digest from the checksum output
#
DIGEST="${DIGEST%% *}"

# record snapshot metadata without embedding manifest values
#
if ! printf 'environment=%s\ncreated_utc=%s\nsha256=%s\nscope=registered-manifest-only\n' \
    "$ENV_NAME" "$STAMP" "$DIGEST" > "${TARGET_DIR}/metadata.txt"; then

    # reject missing metadata
    #
    error 'cannot write snapshot metadata'
    exit 1
fi

# restrict the metadata file to the snapshot owner
#
if ! chmod 600 -- "${TARGET_DIR}/metadata.txt"; then

    # reject improperly protected metadata
    #
    error 'cannot protect snapshot metadata'
    exit 1
fi

# mark the completed snapshot as retained
#
COMMITTED=1

# display the completed snapshot details
#
printf '\nISIP WAF CONFIGURATION SNAPSHOT\n'
printf '%s\n' '----------------------------------------'
printf '%-14s %s\n' 'Environment:' "$ENV_NAME"
printf '%-14s %s\n' 'Snapshot:' "$TARGET_DIR"
printf '%-14s %s\n' 'SHA-256:' "$DIGEST"
printf '%-14s %s\n' 'Scope:' 'registered manifest only'
printf '\n[PASS] Snapshot created without changing services.\n'
printf '[INFO] This is not a backup of live service configuration or a rollback point.\n'

# terminate after successful snapshot creation
#
exit 0

#
)

#------------------------------------------------------------------------------
# embedded utility: isip_waf_plan_promotion.sh
#
# purpose:
# Assess candidate-to-production promotion requirements.
# This planner is read-only and always denies deployment.
#
# archived original:
# scripts/archive/legacy-scripts/isip_waf_plan_promotion.sh
#------------------------------------------------------------------------------
wafctl_plan_promotion() (
#
# file: isip_waf/scripts/isip_waf_plan_promotion.sh
#
# revision history:
#
# 20261105 (NE): initial read-only production promotion assessment
#
# This program reviews the manifest identities and selected runtime
# assignments for a proposed candidate-to-production promotion.
#
# This is an advisory planner, not a release validator or deployment
# mechanism. Missing evidence is always a deployment blocker.
#
# No files, listeners, configurations, or services are modified.
#------------------------------------------------------------------------------

# reject unset variable references
#
set -u

# detect errors in command pipelines
#
set -o pipefail

# locate the project root
#
WAF_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

# define the registered environment directory
#
ENV_DIR="${WAF_ROOT}/config/environments"

# define the draft candidate directory
#
CANDIDATE_DIR="${WAF_ROOT}/config/candidates"

# locate the trusted configuration parser
#
CONFIG_LIB="${WAF_ROOT}/lib/isip_waf_config.sh"

# store the source, candidate, and production manifests
#
declare -A SOURCE_SETTINGS=()
#
declare -A CANDIDATE_SETTINGS=()
#
declare -A PRODUCTION_SETTINGS=()

# count blockers preventing deployment
#
BLOCKERS=0

# report an identified blocker
#
blocked() {
    # display the blocker without executing its value
    #
    printf '[BLOCKED] %s\n' "$1"

    # increment the blocker count
    #
    BLOCKERS=$((BLOCKERS + 1))
}

# report a validated structural condition
#
pass() {
    # display a successful check
    #
    printf '[PASS] %s\n' "$1"
}

# report a strictly informational detail
#
info() {
    # display information without implying readiness
    #
    printf '[INFO] %s\n' "$1"
}

# validate a manifest path before loading
#
manifest_available() {
    # store the requested manifest path
    #
    local path="$1"

    # reject missing, unreadable, and symlinked files
    #
    [[ -f "$path" && -r "$path" && ! -L "$path" ]]
}

# check the candidate contains all legacy runtime keys
#
check_candidate_keys() {
    # define the existing WAF configuration schema
    #
    local keys=(
        WAF_ENV_NAME
        WAF_ENV_MODE
        WAF_SOURCE_ENV
        WAF_NGINX_CONF
        WAF_NGINX_PID
        WAF_NGINX_BIND
        WAF_NGINX_HTTP_PORT
        WAF_NGINX_HTTPS_PORT
        WAF_ANUBIS_UNIT
        WAF_ANUBIS_ENV
        WAF_ANUBIS_BIND
        WAF_ANUBIS_PORT
        WAF_ANUBIS_METRICS_PORT
        WAF_APACHE_BACKEND
    )

    # inspect each required key
    #
    local key=""
    #
    for key in "${keys[@]}"; do
        # reject undefined keys
        #
        if ! waf_config_has CANDIDATE_SETTINGS "$key"; then
            # report the missing configuration field
            #
            blocked "Candidate missing required field: $key"
        fi
    done
}

# check candidate network isolation from production
#
check_isolation() {
    # require an IPv4 loopback Nginx binding for draft review
    #
    if [[ "${CANDIDATE_SETTINGS[WAF_NGINX_BIND]-}" == "127.0.0.1" ]]; then
        # confirm expected candidate isolation
        #
        pass "Candidate Nginx binding is IPv4 loopback"
    else
        # reject an unexpected public binding
        #
        blocked "Candidate Nginx binding is not IPv4 loopback"
    fi

    # require an IPv4 loopback Anubis binding for draft review
    #
    if [[ "${CANDIDATE_SETTINGS[WAF_ANUBIS_BIND]-}" == "127.0.0.1" ]]; then
        # confirm expected candidate isolation
        #
        pass "Candidate Anubis binding is IPv4 loopback"
    else
        # reject an unexpected public binding
        #
        blocked "Candidate Anubis binding is not IPv4 loopback"
    fi

    # display candidate ports strictly as experimental references
    #
    info "Candidate HTTP port: ${CANDIDATE_SETTINGS[WAF_NGINX_HTTP_PORT]-unset} (not a production assignment)"
    #
    info "Candidate HTTPS port: ${CANDIDATE_SETTINGS[WAF_NGINX_HTTPS_PORT]-unset} (not a production assignment)"
    #
    info "Candidate Anubis port: ${CANDIDATE_SETTINGS[WAF_ANUBIS_PORT]-unset} (not a production assignment)"
}

# require two named environments
#
if [[ $# -ne 2 ]]; then
    # display required arguments
    #
    printf 'usage: %s candidate-name production-environment\n' "${0##*/}" >&2
    #
    exit 1
fi

# store candidate and destination names
#
CANDIDATE_NAME="$1"
#
PRODUCTION_NAME="$2"

# refuse unsupported or unsafe identity strings
#
if [[ ! -f "$CONFIG_LIB" || ! -r "$CONFIG_LIB" || -L "$CONFIG_LIB" ]]; then
    # refuse operation without the trusted library
    #
    printf 'error: configuration library unavailable\n' >&2
    #
    exit 1
fi

# load only the trusted library, never a manifest
#
source "$CONFIG_LIB"

# require valid and distinct configuration names
#
if ! waf_config_valid_name "$CANDIDATE_NAME" ||
   ! waf_config_valid_name "$PRODUCTION_NAME" ||
   [[ "$CANDIDATE_NAME" == "$PRODUCTION_NAME" ]]; then
    # refuse malformed or equal names
    #
    printf 'error: invalid candidate or production name\n' >&2
    #
    exit 1
fi

# require the explicitly named production destination
#
if [[ "$PRODUCTION_NAME" != "production" ]]; then
    # prevent accidental promotion to experimental environments
    #
    printf 'error: destination must be production\n' >&2
    #
    exit 1
fi

# locate the candidate and production manifests
#
CANDIDATE_FILE="${CANDIDATE_DIR}/${CANDIDATE_NAME}/${CANDIDATE_NAME}.env"
#
PRODUCTION_FILE="${ENV_DIR}/${PRODUCTION_NAME}/${PRODUCTION_NAME}.env"

# display the assessment heading
#
printf '\nISIP WAF PRODUCTION PROMOTION PLAN\n'
#
printf '%s\n' '----------------------------------------'
#
printf '%-14s %s\n' 'Candidate:' "$CANDIDATE_NAME"
#
printf '%-14s %s\n' 'Destination:' "$PRODUCTION_NAME"
#
info "Read-only assessment; no deployment will be performed"

# examine the candidate manifest
#
if ! manifest_available "$CANDIDATE_FILE"; then
    # report the absent candidate
    #
    blocked "Candidate manifest unavailable"
else
    # reject malformed candidate data
    #
    if ! waf_config_load "$CANDIDATE_FILE" CANDIDATE_SETTINGS; then
        # avoid using potentially partial configuration contents
        #
        blocked "Candidate manifest parsing failed"
    else
        # verify the candidate name
        #
        if [[ "${CANDIDATE_SETTINGS[WAF_ENV_NAME]-}" == "$CANDIDATE_NAME" ]]; then
            # report matching identity
            #
            pass "Candidate identity matches manifest path"
        else
            # report mismatched identity
            #
            blocked "Candidate identity mismatch"
        fi

        # restrict source to inactive draft configuration
        #
        if [[ "${CANDIDATE_SETTINGS[WAF_ENV_MODE]-}" == "draft" ]]; then
            # report the correct candidate mode
            #
            pass "Candidate is a draft"
        else
            # report an unexpected configuration mode
            #
            blocked "Candidate must have draft mode"
        fi

        # inspect required candidate fields
        #
        check_candidate_keys

        # inspect loopback isolation
        #
        check_isolation

        # verify source provenance
        #
        SOURCE_NAME="${CANDIDATE_SETTINGS[WAF_SOURCE_ENV]-}"
        #
        if ! waf_config_valid_name "$SOURCE_NAME"; then
            # reject missing or invalid parent metadata
            #
            blocked "Candidate source environment invalid"
        else
            # identify the registered parent manifest
            #
            SOURCE_FILE="${ENV_DIR}/${SOURCE_NAME}/${SOURCE_NAME}.env"
            #
            if ! manifest_available "$SOURCE_FILE"; then
                # report unavailable source manifest
                #
                blocked "Candidate parent manifest unavailable"
            elif ! waf_config_load "$SOURCE_FILE" SOURCE_SETTINGS; then
                # report malformed source data
                #
                blocked "Candidate parent manifest parsing failed"
            elif [[ "${SOURCE_SETTINGS[WAF_ENV_NAME]-}" != "$SOURCE_NAME" ]]; then
                # report incorrect parent identity
                #
                blocked "Candidate parent identity mismatch"
            else
                # report verified parent identity only
                #
                pass "Candidate references a registered source environment"
            fi
        fi
    fi
fi

# examine the registered production definition
#
printf '\nPRODUCTION BASELINE\n'
#
printf '%s\n' '----------------------------------------'
#
if ! manifest_available "$PRODUCTION_FILE"; then
    # report the currently missing production manifest
    #
    blocked "Registered production environment manifest unavailable"
elif ! waf_config_load "$PRODUCTION_FILE" PRODUCTION_SETTINGS; then
    # reject a malformed production manifest
    #
    blocked "Production manifest parsing failed"
elif [[ "${PRODUCTION_SETTINGS[WAF_ENV_NAME]-}" != "$PRODUCTION_NAME" ]]; then
    # report a mismatched production identity
    #
    blocked "Production manifest identity mismatch"
else
    # report a registered definition, not a healthy deployment
    #
    pass "Production environment manifest identity matches"
    #
    info "Production port and service settings must come from approved production policy"
fi

# distinguish manifest validation from release evidence
#
printf '\nRELEASE AND DEPLOYMENT SAFETY\n'
#
printf '%s\n' '----------------------------------------'
#
blocked "No immutable, checksummed release bundle has been verified"
#
blocked "No production virtual-host and application-route coverage evidence"
#
blocked "No production TLS and certificate-renewal verification"
#
blocked "No staged backend and full request-path verification"
#
blocked "No approved privileged deployment procedure verified"
#
blocked "No verified previous-release or Apache-only rollback checkpoint"
#
blocked "No maintenance-window authorization recorded"

# display the final non-deployable summary
#
printf '\nPROMOTION SUMMARY\n'
#
printf '%s\n' '----------------------------------------'
#
printf 'Deployment blockers: %d\n' "$BLOCKERS"
#
printf '[BLOCKED] Promotion is not authorized by this report.\n'
#
printf '[INFO] Candidate experiment ports are never copied into production.\n'
#
printf '[INFO] No services, files, or system settings were modified.\n'

# exit nonzero because promotion is explicitly not ready
#
exit 2
)

#------------------------------------------------------------------------------
# embedded subsystem: ISIP WAF release management
#
# components:
#   isip_waf_release_inventory.sh
#   isip_waf_release_build.sh
#   isip_waf_release_verify.sh
#
# purpose:
# Inspect candidate artifacts, create checksummed release snapshots,
# and independently verify non-deployable release integrity.
#
# originals:
# scripts/archive/legacy-scripts/
#------------------------------------------------------------------------------

#------------------------------------------------------------------------------
# embedded utility: isip_waf_release_inventory.sh
#
# Preserve its original argument validation and security checks.
#------------------------------------------------------------------------------
wafctl_release_inventory() (
#
# file: isip_waf/scripts/isip_waf_release_inventory.sh
#
# revision history:
#
# 20261106 (NE): initial read-only candidate artifact inventory
#
# This utility inspects candidate artifact references before a future
# immutable release is assembled. It never reads or copies artifact
# contents, executes manifest values, or modifies services or files.
#
# A result of BLOCKED is expected until candidate-owned configuration
# artifacts are staged and validated by a separate release workflow.
#------------------------------------------------------------------------------

# reject unset variables
#
set -u

# detect failed pipeline commands
#
set -o pipefail

#
WAF_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

# identify manifest directories and shared parser
#
CANDIDATE_DIR="${WAF_ROOT}/config/candidates"
#
ENV_DIR="${WAF_ROOT}/config/environments"
#
CONFIG_LIB="${WAF_ROOT}/lib/isip_waf_config.sh"

# store parsed manifest settings
#
declare -A CANDIDATE_SETTINGS=()
#
declare -A SOURCE_SETTINGS=()

# count unresolved release prerequisites
#
BLOCKERS=0

# report a release blocker
#
blocked() {
    # print the reason
    #
    printf '[BLOCKED] %s\n' "$1"

    # increment the counter
    #
    BLOCKERS=$((BLOCKERS + 1))
}

# report a successful inspection
#
pass() {
    # print the result
    #
    printf '[PASS] %s\n' "$1"
}

# inspect an artifact reference without reading its contents
#
inspect_artifact() {
    # identify the manifest setting and its purpose
    #
    local key="$1"
    #
    local label="$2"

    # obtain the literal, unexecuted manifest value
    #
    local path="${CANDIDATE_SETTINGS[$key]-}"

    # reject empty references
    #
    if [[ -z "$path" ]]; then
        # report the missing artifact reference
        #
        blocked "$label reference is missing"
        #
        return 0
    fi

    # require absolute references in this initial inventory
    #
    if [[ "$path" != /* ]]; then
        # report an unsupported relative path
        #
        blocked "$label reference is not an absolute path"
        #
        return 0
    fi

    # reject symbolic links and non-regular files
    #
    if [[ -L "$path" || ! -f "$path" ]]; then
        # report the unavailable artifact
        #
        blocked "$label is missing, linked, or not a regular file"
        #
        return 0
    fi

    # require that candidate-owned release inputs are inside the
    # candidate directory; external live configuration is not packaged
    #
    local candidate_root="${CANDIDATE_DIR}/${CANDIDATE_NAME}"
    #
    local parent=""
    #
    parent="$(cd -- "$(dirname -- "$path")" 2>/dev/null && pwd -P)" || {
        # report an inaccessible parent directory
        #
        blocked "$label parent directory is not accessible"
        #
        return 0
    }

    # test the resolved parent against the candidate directory
    #
    local resolved_root=""
    #
    resolved_root="$(cd -- "$candidate_root" 2>/dev/null && pwd -P)" || {
        # report an inaccessible candidate directory
        #
        blocked "Candidate directory cannot be resolved"
        #
        return 0
    }

    # do not follow external paths into release packaging
    #
    if [[ "$parent" != "$resolved_root" && "$parent" != "$resolved_root/"* ]]; then
        # report a borrowed or active configuration reference
        #
        blocked "$label references configuration outside the candidate directory"
        #
        return 0
    fi

    # require that the file can be inspected by the current user
    #
    if [[ ! -r "$path" ]]; then
        # report permission restrictions
        #
        blocked "$label is not readable"
        #
        return 0
    fi

    # report candidate-owned regular file availability only
    #
    pass "$label is a readable candidate-owned regular file"
}

# require exactly one candidate name
#
if [[ $# -ne 1 ]]; then
    # report correct usage
    #
    printf 'usage: %s candidate-name\n' "${0##*/}" >&2
    #
    exit 1
fi

# select the candidate
#
CANDIDATE_NAME="$1"

# validate the parser before sourcing it
#
if [[ ! -f "$CONFIG_LIB" || ! -r "$CONFIG_LIB" || -L "$CONFIG_LIB" ]]; then
    # report an unavailable dependency
    #
    printf 'error: configuration library unavailable\n' >&2
    #
    exit 1
fi

# load only trusted functions, never manifest assignments
#
source "$CONFIG_LIB"

# validate candidate identity before constructing a path
#
if ! waf_config_valid_name "$CANDIDATE_NAME"; then
    # reject invalid names
    #
    printf 'error: invalid candidate name\n' >&2
    #
    exit 1
fi

# identify the draft candidate manifest
#
CANDIDATE_FILE="${CANDIDATE_DIR}/${CANDIDATE_NAME}/${CANDIDATE_NAME}.env"

# reject missing or symbolic-link manifests
#
if [[ ! -f "$CANDIDATE_FILE" || ! -r "$CANDIDATE_FILE" || -L "$CANDIDATE_FILE" ]]; then
    # report missing candidate data
    #
    printf 'error: candidate manifest unavailable\n' >&2
    #
    exit 1
fi

# parse without evaluating manifest content
#
if ! waf_config_load "$CANDIDATE_FILE" CANDIDATE_SETTINGS; then
    # return the manifest parsing error
    #
    exit 1
fi

# print the inventory heading
#
printf '\nISIP WAF RELEASE ARTIFACT INVENTORY\n'
#
printf '%s\n' '----------------------------------------'
#
printf 'Candidate: %s\n' "$CANDIDATE_NAME"

# require candidate identity and draft mode
#
if [[ "${CANDIDATE_SETTINGS[WAF_ENV_NAME]-}" == "$CANDIDATE_NAME" &&
      "${CANDIDATE_SETTINGS[WAF_ENV_MODE]-}" == "draft" ]]; then
    # confirm identity and mode
    #
    pass 'Candidate identity and draft mode'
else
    # reject incorrect candidate identity
    #
    blocked 'Candidate identity or draft mode is invalid'
fi

# require a source environment with matching manifest identity
#
SOURCE_NAME="${CANDIDATE_SETTINGS[WAF_SOURCE_ENV]-}"
#
if ! waf_config_valid_name "$SOURCE_NAME"; then
    # report malformed provenance
    #
    blocked 'Source environment name is invalid'
else
    # locate registered source manifest
    #
    SOURCE_FILE="${ENV_DIR}/${SOURCE_NAME}/${SOURCE_NAME}.env"

    # reject missing or linked source manifests
    #
    if [[ ! -f "$SOURCE_FILE" || ! -r "$SOURCE_FILE" || -L "$SOURCE_FILE" ]]; then
        # report missing source environment
        #
        blocked 'Registered source manifest unavailable'
    elif ! waf_config_load "$SOURCE_FILE" SOURCE_SETTINGS; then
        # report invalid parent data
        #
        blocked 'Registered source manifest failed parsing'
    elif [[ "${SOURCE_SETTINGS[WAF_ENV_NAME]-}" != "$SOURCE_NAME" ]]; then
        # report mismatched provenance
        #
        blocked 'Registered source manifest identity mismatch'
    else
        # confirm provenance
        #
        pass 'Registered source manifest identity'
    fi
fi

# report the artifact inventory section
#
printf '\nRELEASE INPUT REFERENCES\n'
#
printf '%s\n' '----------------------------------------'

# inspect Nginx configuration, without copying its contents
#
inspect_artifact WAF_NGINX_CONF 'Nginx configuration'

# inspect Anubis environment as metadata only; never copy credentials
#
ANUBIS_REF="${CANDIDATE_SETTINGS[WAF_ANUBIS_ENV]-}"
#
if [[ -z "$ANUBIS_REF" ]]; then
    # report missing Anubis environment reference
    #
    blocked 'Anubis environment reference is missing'
else
    # avoid printing sensitive or privileged configuration paths
    #
    printf '[INFO] Anubis environment reference is present (contents not inspected)\n'
fi

# require a standalone policy artifact for the future release format
#
blocked 'Dedicated candidate-owned Anubis policy artifact is not yet defined'

# require a complete configuration and evidence bundle
#
blocked 'Required application routing, TLS, and test evidence not yet packaged'

# summarize the non-deployment inventory result
#
printf '\nINVENTORY SUMMARY\n'
#
printf '%s\n' '----------------------------------------'
#
printf 'Unresolved requirements: %d\n' "$BLOCKERS"
#
printf '%s\n' '[INFO] This inventory does not create or validate a release.'
#
printf '%s\n' '[INFO] No files or services were modified.'

# signal incomplete release inputs without implying deployment approval
#
if [[ "$BLOCKERS" -gt 0 ]]; then
    # report blocked inventory
    #
    exit 2
fi

# reserve successful inspection for a future complete inventory
#
exit 0
)

#------------------------------------------------------------------------------
# embedded utility: isip_waf_release_build.sh
#
# Preserve its original argument validation and security checks.
#------------------------------------------------------------------------------
wafctl_release_build() (
#
# file: isip_waf/scripts/isip_waf_release_build.sh
#
# revision history:
# 20261106 (NE): initial non-deployable, checksummed release builder
#
# Build a candidate configuration snapshot from successful regression evidence.
# Never install system files, package credentials, or modify services.
# This is NOT a deployable production release.
#------------------------------------------------------------------------------
set -euo pipefail
umask 077
ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
if [[ "$EUID" -eq 0 || $# -ne 3 ]]; then
    echo 'usage (non-root): isip_waf_release_build.sh candidate release-id regression-evidence.json' >&2
    exit 1
fi
python3 - "$ROOT" "$1" "$2" "$3" <<'PY'
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
from datetime import datetime, timezone

root, candidate, release_id, evidence_arg = sys.argv[1:]
root = Path(root).resolve()
if not re.fullmatch(r'[A-Za-z0-9_-]+', candidate):
    sys.exit('ERROR: invalid candidate name')
if not re.fullmatch(r'release-[A-Za-z0-9_-]+', release_id):
    sys.exit('ERROR: release ID must begin with release- and contain safe characters')

stage = root / 'staging' / candidate
cand = root / 'config' / 'candidates' / candidate
manifest = cand / (candidate + '.env')
nginx = stage / 'nginx.conf'
policy = cand / 'anubis' / 'policy.yaml'
env = stage / 'anubis.env'
evidence = Path(evidence_arg).absolute()
releases = root / 'releases'
target = releases / release_id
suites = (
    'isip_waf_selftest.sh', 'isip_waf_state_test.sh',
    'isip_waf_lifecycle_test.sh', 'isip_waf_failure_test.sh',
    'isip_waf_crash_test.sh', 'isip_waf_recovery_test.sh',
    'isip_waf_integration_test.sh', 'isip_waf_https_integration_test.sh',
    'isip_waf_security_test.sh',
)

def require_file(p):
    if p.is_symlink() or not p.is_file():
        sys.exit(f'ERROR: required regular non-symlink file missing: {p}')
    if p.stat().st_nlink != 1:
        sys.exit(f'ERROR: hard-linked input rejected: {p}')

def sha(p):
    h = hashlib.sha256()
    with p.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()

def reject_symlink_ancestors(p, stop):
    current = p
    while current != stop:
        if current.is_symlink():
            sys.exit(f'ERROR: symlink path component rejected: {current}')
        if current == current.parent:
            sys.exit('ERROR: path outside expected root')
        current = current.parent

for p in (manifest, nginx, policy, env, evidence):
    require_file(p)
    if p.parts[:len(root.parts)] != root.parts:
        sys.exit('ERROR: release inputs must remain inside project root')
    reject_symlink_ancestors(p, root)

# Parse only literal manifest assignments; never execute the manifest.
settings = {}
for line in manifest.read_text().splitlines():
    line = line.strip()
    if not line or line.startswith('#'):
        continue
    match = re.fullmatch(r'(WAF_[A-Z0-9_]+)="([^"\n]*)"', line)
    if match is None or match.group(1) in settings:
        sys.exit('ERROR: malformed or duplicate candidate manifest setting')
    settings[match.group(1)] = match.group(2)
if settings.get('WAF_ENV_NAME') != candidate or settings.get('WAF_ENV_MODE') != 'draft':
    sys.exit('ERROR: not an expected draft candidate')
if not re.fullmatch(r'[A-Za-z0-9_-]+', settings.get('WAF_SOURCE_ENV', '')):
    sys.exit('ERROR: invalid candidate source environment')

# Keep environment files out of the release; verify the non-secret policy reference.
references = [x for x in env.read_text().splitlines() if x.startswith('POLICY_FNAME=')]
if references != ['POLICY_FNAME=' + str(policy)]:
    sys.exit('ERROR: staged Anubis does not reference candidate-owned policy')

# Reject an evidence file not stored in this candidate's regression-run directory.
if evidence.parent.parent != stage or not evidence.parent.name.startswith('release-test.') or evidence.name != 'regression-evidence.json':
    sys.exit('ERROR: evidence must be in a candidate release-test directory')
record = json.loads(evidence.read_text())
if record.get('schema') != 'isip-waf-regression-evidence-v2' or record.get('candidate') != candidate:
    sys.exit('ERROR: incorrect evidence schema or candidate')
if (record.get('result') != 'passed' or record.get('suites_scheduled') != 9 or
    record.get('suites_passed') != 9 or record.get('suites_failed') != 0 or
    record.get('final_environment_stopped') is not True or
    record.get('monitored_configurations_stable') is not True):
    sys.exit('ERROR: regression evidence does not report complete success')
rows = record.get('suites')
if not isinstance(rows, list) or len(rows) != len(suites) or [x.get('suite') for x in rows] != list(suites):
    sys.exit('ERROR: suite inventory does not match nine required tests')
for item in rows:
    if item.get('exit_code') != 0 or item.get('outcome') != 'passed':
        sys.exit('ERROR: evidence contains a failed suite')
    if not re.fullmatch(r'[0-9a-f]{64}', str(item.get('log_sha256', ''))):
        sys.exit('ERROR: suite log hash missing')
    log = evidence.parent / (item['suite'] + '.log')
    require_file(log)
    if sha(log) != item['log_sha256']:
        sys.exit('ERROR: suite log changed: ' + item['suite'])

expected = {'nginx': sha(nginx), 'anubis_env': sha(env), 'anubis_policy': sha(policy)}
if record.get('sha256_before') != expected or record.get('sha256_after') != expected:
    sys.exit('ERROR: candidate configuration no longer matches test evidence')

# Do not package external TLS credentials, live process state, or the Anubis env.
# This snapshot remains explicitly non-deployable, even if it contains TLS paths.
if target.exists() or target.is_symlink():
    sys.exit('ERROR: release ID already exists')
if releases.is_symlink():
    sys.exit('ERROR: releases directory is a symlink')
releases.mkdir(mode=0o700, exist_ok=True)
work = Path(tempfile.mkdtemp(prefix='.' + release_id + '.building-', dir=releases))
try:
    for subdir in ('nginx', 'anubis', 'evidence'):
        (work / subdir).mkdir(mode=0o700)
    shutil.copyfile(nginx, work / 'nginx' / 'nginx.conf')
    shutil.copyfile(policy, work / 'anubis' / 'policy.yaml')
    shutil.copyfile(evidence, work / 'evidence' / 'regression-evidence.json')
    included = ['nginx/nginx.conf', 'anubis/policy.yaml', 'evidence/regression-evidence.json']
    hashes = {name: sha(work / name) for name in included}
    metadata = {
        'schema': 'isip-waf-release-v1',
        'release_id': release_id,
        'candidate': candidate,
        'created_at_utc': datetime.now(timezone.utc).isoformat(),
        'status': 'non-deployable',
        'test_run': evidence.parent.name,
        'monitored_anubis_env_sha256': expected['anubis_env'],
        'files': hashes,
        'unresolved_dependencies': [
            'TLS certificate and private key are external, not packaged',
            'Anubis runtime environment and signing key are external, not packaged',
            'Full Nginx includes, routing, and policy dependencies not audited',
            'Production service identity, ports, authorization, and rollback not verified',
        ],
    }
    (work / 'manifest.json').write_text(json.dumps(metadata, indent=2) + '\n')
    included.append('manifest.json')
    (work / 'SHA256SUMS').write_text(''.join(f'{sha(work / name)}  {name}\n' for name in sorted(included)))
    for name in included + ['SHA256SUMS']:
        os.chmod(work / name, 0o400)
    for subdir in ('nginx', 'anubis', 'evidence'):
        os.chmod(work / subdir, 0o500)
    os.chmod(work, 0o500)
    if target.exists() or target.is_symlink():
        sys.exit('ERROR: release ID appeared during build')
    work.rename(target)
except BaseException:
    # Only clean the unpublished temporary directory, not an existing release.
    if work.exists():
        shutil.rmtree(work)
    raise
print(f'[PASS] Non-deployable release snapshot created: {target}')
print('[INFO] SHA256SUMS generated; verify it with isip_waf_release_verify.sh')
print('[INFO] No separate key files, runtime environment, or diagnostic logs were copied.')
print('[WARN] Review included configuration text for embedded secrets before sharing or committing.')
print('[BLOCKED] This is not an approved production deployment artifact.')
PY
)

#------------------------------------------------------------------------------
# embedded utility: isip_waf_release_verify.sh
#
# Preserve its original argument validation and security checks.
#------------------------------------------------------------------------------
wafctl_release_verify() (
#
# file: isip_waf/scripts/isip_waf_release_verify.sh
#
# revision history:
# 20261106 (NE): initial independent non-deployable release verifier
#
# Verify the exact file inventory, SHA-256 hashes, identity, and regression
# evidence inside a release snapshot. Do not modify files or services.
#------------------------------------------------------------------------------
set -euo pipefail
ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
if [[ $# -ne 1 ]]; then
    echo 'usage: isip_waf_release_verify.sh release-id' >&2
    exit 1
fi
python3 - "$ROOT" "$1" <<'PY'
import hashlib
import json
from pathlib import Path
import re
import sys

root, release_id = sys.argv[1:]
if not re.fullmatch(r'release-[A-Za-z0-9_-]+', release_id):
    sys.exit('ERROR: invalid release ID')
base = Path(root) / 'releases' / release_id
if base.is_symlink() or not base.is_dir():
    sys.exit('ERROR: release directory missing or linked')
expected_files = {
    'manifest.json', 'SHA256SUMS', 'nginx/nginx.conf',
    'anubis/policy.yaml', 'evidence/regression-evidence.json',
}
expected_dirs = {'nginx', 'anubis', 'evidence'}
seen_files, seen_dirs = set(), set()
for path in base.rglob('*'):
    if path.is_symlink():
        sys.exit('ERROR: symlink found in release')
    relative = path.relative_to(base).as_posix()
    if path.is_dir():
        seen_dirs.add(relative)
    elif path.is_file() and path.stat().st_nlink == 1:
        seen_files.add(relative)
    else:
        sys.exit('ERROR: unexpected file type or hard link')
if seen_files != expected_files or seen_dirs != expected_dirs:
    sys.exit('ERROR: release has missing or unexpected files')

def sha(p):
    h = hashlib.sha256()
    with p.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()

# Parse a strict, fixed allowlist of checksums; never follow arbitrary paths.
lines = (base / 'SHA256SUMS').read_text().splitlines()
expected_hashed = expected_files - {'SHA256SUMS'}
checks = {}
for line in lines:
    match = re.fullmatch(r'([0-9a-f]{64})  ([A-Za-z0-9_./-]+)', line)
    if not match or match.group(2) in checks:
        sys.exit('ERROR: invalid or duplicate checksum line')
    checks[match.group(2)] = match.group(1)
if set(checks) != expected_hashed:
    sys.exit('ERROR: checksum inventory mismatch')
for name, digest in checks.items():
    if sha(base / name) != digest:
        sys.exit('ERROR: checksum mismatch: ' + name)

manifest = json.loads((base / 'manifest.json').read_text())
evidence = json.loads((base / 'evidence/regression-evidence.json').read_text())
if (manifest.get('schema') != 'isip-waf-release-v1' or
    manifest.get('release_id') != release_id or
    manifest.get('status') != 'non-deployable' or
    not re.fullmatch(r'[A-Za-z0-9_-]+', str(manifest.get('candidate', '')))):
    sys.exit('ERROR: invalid release metadata')
if manifest.get('files') != {k: checks[k] for k in sorted(expected_hashed - {'manifest.json'})}:
    sys.exit('ERROR: manifest file inventory mismatch')
if (evidence.get('schema') != 'isip-waf-regression-evidence-v2' or
    evidence.get('candidate') != manifest['candidate'] or
    evidence.get('result') != 'passed' or
    evidence.get('suites_passed') != 9 or
    evidence.get('suites_failed') != 0 or
    evidence.get('final_environment_stopped') is not True or
    evidence.get('monitored_configurations_stable') is not True):
    sys.exit('ERROR: release regression evidence not passing')
if (evidence.get('sha256_before') != evidence.get('sha256_after') or
    evidence['sha256_after'].get('nginx') != checks['nginx/nginx.conf'] or
    evidence['sha256_after'].get('anubis_policy') != checks['anubis/policy.yaml'] or
    evidence['sha256_after'].get('anubis_env') != manifest.get('monitored_anubis_env_sha256')):
    sys.exit('ERROR: release files do not agree with evidence hashes')
# Revalidate the required nine-suite record, not just summary counts.
required_suites = [
    'isip_waf_selftest.sh', 'isip_waf_state_test.sh',
    'isip_waf_lifecycle_test.sh', 'isip_waf_failure_test.sh',
    'isip_waf_crash_test.sh', 'isip_waf_recovery_test.sh',
    'isip_waf_integration_test.sh', 'isip_waf_https_integration_test.sh',
    'isip_waf_security_test.sh',
]
rows = evidence.get('suites')
if (evidence.get('suites_scheduled') != 9 or
    not isinstance(rows, list) or len(rows) != 9 or
    [r.get('suite') for r in rows] != required_suites):
    sys.exit('ERROR: incomplete suite inventory')
for row in rows:
    if (row.get('exit_code') != 0 or row.get('outcome') != 'passed' or
        not re.fullmatch(r'[0-9a-f]{64}', str(row.get('log_sha256', '')))):
        sys.exit('ERROR: invalid suite result or log fingerprint')
if not isinstance(manifest.get('unresolved_dependencies'), list) or not manifest['unresolved_dependencies']:
    sys.exit('ERROR: unresolved deployment dependencies not recorded')
if not re.fullmatch(r'release-test\.[A-Za-z0-9]+', str(manifest.get('test_run', ''))):
    sys.exit('ERROR: invalid test-run reference')
print(f'[PASS] Release checksum and manifest consistency: {release_id}')
print('[PASS] Candidate configuration hashes agree with regression evidence')
print('[INFO] Filesystem permissions do not provide immutable storage guarantees')
print('[BLOCKED] Release is non-deployable; external dependencies and approval remain')
PY
)

#------------------------------------------------------------------------------
# embedded utility: isip_waf_preflight.sh
#
# purpose:
# Inspect the experiment-01 Nginx and Anubis staging configuration.
# Check private artifacts, literal settings, and TCP observations.
# This implementation does not modify files or services.
#
# archived original:
# scripts/archive/legacy-scripts/isip_waf_preflight.sh
#------------------------------------------------------------------------------
wafctl_preflight() (
#
# file: isip_waf/scripts/isip_waf_preflight.sh
#
# revision history:
#
# 20261103 (NE): initial combined Nginx and Anubis preflight
#
# Validate a staged experimental WAF without starting services,
# executing environment files, or revealing private configuration.
# This utility never performs privileged operations or writes files.
#------------------------------------------------------------------------------

# fail on errors and undefined variables
#
set -euo pipefail

# validate the command line and candidate name
#
if [[ $# -ne 1 || "$1" != "experiment-01" ]]; then
    printf 'usage: %s experiment-01\n' "${0##*/}" >&2
    exit 2
fi

STAGE_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)/staging/$1"

# inspect files strictly as data, never as executable configuration
#
python3 - "$STAGE_DIR" <<'PY'
import errno
import re
import socket
import stat
import sys
from pathlib import Path

stage = Path(sys.argv[1])
failed = 0

def check(description, condition):
    global failed
    print(f"[{'PASS' if condition else 'FAIL'}] {description}")
    if not condition:
        failed += 1


def safe_file(path):
    try:
        info = path.lstat()
        return stat.S_ISREG(info.st_mode) and not (info.st_mode & 0o077)
    except OSError:
        return False


def read_private(path):
    if not safe_file(path):
        return None
    try:
        return path.read_text(encoding='utf-8')
    except (OSError, UnicodeError):
        return None


def parse_env(value):
    if value is None:
        return None
    data = {}
    for line in value.splitlines():
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        found = re.fullmatch(r'([A-Z][A-Z0-9_]*)=(.*)', line)
        if not found or found.group(1) in data:
            return None
        raw = found.group(2)
        if len(raw) >= 2 and raw[0] == raw[-1] == '"':
            raw = raw[1:-1]
        data[found.group(1)] = raw
    return data


nginx = stage / 'nginx.conf'
anubis = stage / 'anubis.env'
key = stage / 'anubis.ed25519'

check('Stage directory is private and not a symbolic link',
      stage.is_dir() and not stage.is_symlink() and
      (stage.stat().st_mode & 0o077) == 0 if stage.is_dir() else False)

for path in (nginx, anubis, key):
    check(f'{path.name} is a private regular file', safe_file(path))

nginx_text = read_private(nginx)
env = parse_env(read_private(anubis))
key_text = read_private(key)

check('Anubis environment parses as literal assignments', env is not None)
check('Signing key contains 64 hexadecimal characters',
      key_text is not None and re.fullmatch(r'[0-9a-fA-F]{64}\n?', key_text) is not None)

if env is not None:
    check('Anubis listener points to localhost port 8926',
          env.get('BIND') == '127.0.0.1:8926')
    check('Metrics listener points to localhost port 9093',
          env.get('METRICS_BIND') == '127.0.0.1:9093')
    check('Anubis uses the candidate signing-key path',
          env.get('ED25519_PRIVATE_KEY_HEX_FILE') == str(key))
    check('Backend target is configured', bool(env.get('TARGET')))
    check('Policy file path is configured', bool(env.get('POLICY_FNAME')))

if nginx_text is not None:
    directives = {
        'HTTP localhost listeners': (r'^\s*listen\s+127\.0\.0\.1:8084(?:\s|;)', 2),
        'HTTPS localhost listeners': (r'^\s*listen\s+127\.0\.0\.1:8445\s+ssl(?:\s|;)', 2),
        'Anubis upstream references': (r'^\s*proxy_pass\s+http://127\.0\.0\.1:8926;', 2),
    }
    for label, (pattern, expected) in directives.items():
        check(f'{label}: expected {expected}',
              len(re.findall(pattern, nginx_text, re.MULTILINE)) == expected)
    check('PID path is candidate-specific',
          re.search(r'^\s*pid\s+' + re.escape(str(stage / 'nginx.pid')) + r';',
                    nginx_text, re.MULTILINE) is not None)
    check('Nginx does not listen on wildcard/public addresses',
          not re.search(r'^\s*listen\s+(?!127\.0\.0\.1:)', nginx_text,
                        re.MULTILINE))

# Check the candidate's expected ports without reserving or using them.
# A passing check does not guarantee that a port will remain available.
for port in (8084, 8445, 8926, 9093):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(0.25)
        result = sock.connect_ex(('127.0.0.1', port))
        check(f'No TCP listener currently reachable at 127.0.0.1:{port}',
              result == errno.ECONNREFUSED)
    except OSError:
        check(f'Port {port} connectivity inventory is available', False)
    finally:
        sock.close()

print(f'\nPREFLIGHT: {"PASS" if failed == 0 else "FAIL"} ({failed} failures)')
print('No files or services were changed.')
sys.exit(1 if failed else 0)

PY
)

#------------------------------------------------------------------------------
# embedded subsystem: remaining ISIP WAF shell utilities
#
# revision history:
#
# 20261111 (NE): consolidate staging and production safety preflights
#
# purpose:
# Centralize standalone shell operations in one management interface.
# Preserve experimental isolation and production fail-closed gates.
#
# original implementations:
# scripts/archive/legacy-scripts/
#------------------------------------------------------------------------------

#------------------------------------------------------------------------------
# embedded utility: isip_waf_stage_nginx.sh
#
# original:
# scripts/archive/legacy-scripts/isip_waf_stage_nginx.sh
#------------------------------------------------------------------------------
wafctl_stage_nginx() (
#
# file: isip_waf/scripts/isip_waf_stage_nginx.sh
#
# revision history:
#
# 20261103 (NE): added support for a verified source copy
# 20261103 (NE): initial Nginx-only staging utility
#
# This program stages an independent Nginx configuration for an
# existing ISIP WAF draft candidate.
#
# The program reads the source and candidate manifests through the
# common configuration library. It transforms recognized Nginx
# directives for independent localhost listeners, a separate PID
# file, separate logs, and a separate Anubis upstream.
#
# An optional fifth argument specifies a readable copy of the
# protected source Nginx configuration. The administrator must
# independently verify that this copy matches the original.
#
# This program does not install configurations, allocate ports,
# change manifests, start services, or modify production.
#
# The resulting artifact is not a complete or deployable WAF.
#------------------------------------------------------------------------------

# reject references to unset variables
#
set -u

# detect failed commands in pipelines
#
set -o pipefail

# restrict newly created file permissions
#
umask 077

# locate the WAF project directory
#
WAF_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

# locate the shared configuration library
#
CONFIG_LIB="${WAF_ROOT}/lib/isip_waf_config.sh"

# display supported command syntax
#
usage() {

    # display the required and optional arguments
    #
    printf 'usage: %s candidate-name http-port https-port anubis-port [source-copy]\n' \
        "${0##*/}" >&2
}

# display an error message
#
error() {

    # report the supplied error
    #
    printf 'error: %s\n' "$1" >&2
}

# accept four or five command arguments
#
if [[ $# -ne 4 && $# -ne 5 ]]; then

    # display correct usage
    #
    usage

    # terminate unsuccessfully
    #
    exit 1
fi

# require the shared configuration library
#
if [[ ! -f "$CONFIG_LIB" || ! -r "$CONFIG_LIB" ||
      -L "$CONFIG_LIB" ]]; then

    # report the missing dependency
    #
    error "configuration library unavailable"

    # terminate unsuccessfully
    #
    exit 1
fi

# load the trusted configuration library
#
source "$CONFIG_LIB"

# store the candidate environment name
#
CANDIDATE_NAME="$1"

# store the proposed Nginx HTTP port
#
NEW_HTTP="$2"

# store the proposed Nginx HTTPS port
#
NEW_HTTPS="$3"

# store the proposed Anubis HTTP port
#
NEW_ANUBIS="$4"

# store the optional source configuration copy
#
SOURCE_COPY="${5:-}"

# validate the draft candidate name
#
if ! waf_config_valid_name "$CANDIDATE_NAME"; then

    # report the invalid identity
    #
    error "invalid candidate name"

    # terminate unsuccessfully
    #
    exit 1
fi

# validate every proposed TCP port
#
for port in "$NEW_HTTP" "$NEW_HTTPS" "$NEW_ANUBIS"; do

    # reject invalid port numbers
    #
    if ! waf_config_valid_port "$port"; then

        # report the invalid port
        #
        error "invalid TCP port: $port"

        # terminate unsuccessfully
        #
        exit 1
    fi
done

# require three distinct proposed ports
#
if [[ "$NEW_HTTP" == "$NEW_HTTPS" ||
      "$NEW_HTTP" == "$NEW_ANUBIS" ||
      "$NEW_HTTPS" == "$NEW_ANUBIS" ]]; then

    # report conflicting assignments
    #
    error "proposed ports must be distinct"

    # terminate unsuccessfully
    #
    exit 1
fi

# construct the draft manifest path
#
CANDIDATE_FILE="${WAF_ROOT}/config/candidates/${CANDIDATE_NAME}/${CANDIDATE_NAME}.env"

# initialize candidate configuration storage
#
declare -A CANDIDATE_SETTINGS=()

# initialize parent configuration storage
#
declare -A SOURCE_SETTINGS=()

# load the candidate manifest as literal data
#
if ! waf_config_load "$CANDIDATE_FILE" CANDIDATE_SETTINGS; then

    # terminate on parsing failure
    #
    exit 1
fi

# require the correct candidate identity and draft mode
#
if [[ "${CANDIDATE_SETTINGS[WAF_ENV_NAME]-}" != "$CANDIDATE_NAME" ||
      "${CANDIDATE_SETTINGS[WAF_ENV_MODE]-}" != "draft" ]]; then

    # reject an invalid draft
    #
    error "candidate identity or draft mode mismatch"

    # terminate unsuccessfully
    #
    exit 1
fi

# obtain the source environment name
#
SOURCE_NAME="${CANDIDATE_SETTINGS[WAF_SOURCE_ENV]-}"

# validate the source identity
#
if ! waf_config_valid_name "$SOURCE_NAME"; then

    # reject invalid source metadata
    #
    error "invalid source environment name"

    # terminate unsuccessfully
    #
    exit 1
fi

# construct the source manifest path
#
SOURCE_FILE="${WAF_ROOT}/config/environments/${SOURCE_NAME}/${SOURCE_NAME}.env"

# load the source manifest
#
if ! waf_config_load "$SOURCE_FILE" SOURCE_SETTINGS; then

    # terminate on parsing failure
    #
    exit 1
fi

# verify the registered source identity
#
if [[ "${SOURCE_SETTINGS[WAF_ENV_NAME]-}" != "$SOURCE_NAME" ]]; then

    # report the mismatch
    #
    error "source environment identity mismatch"

    # terminate unsuccessfully
    #
    exit 1
fi

# define source settings needed for staging
#
REQUIRED_KEYS=(
    WAF_NGINX_CONF
    WAF_NGINX_PID
    WAF_NGINX_BIND
    WAF_NGINX_HTTP_PORT
    WAF_NGINX_HTTPS_PORT
    WAF_ANUBIS_BIND
    WAF_ANUBIS_PORT
)

# check the required parent configuration
#
for key in "${REQUIRED_KEYS[@]}"; do

    # require the setting to exist
    #
    if ! waf_config_has SOURCE_SETTINGS "$key"; then

        # report the missing field
        #
        error "missing source setting: $key"

        # terminate unsuccessfully
        #
        exit 1
    fi
done

# require the known localhost-only source layout
#
if [[ "${SOURCE_SETTINGS[WAF_NGINX_BIND]}" != "127.0.0.1" ||
      "${SOURCE_SETTINGS[WAF_ANUBIS_BIND]}" != "127.0.0.1" ]]; then

    # reject unsupported bind addresses
    #
    error "source must use IPv4 loopback addresses"

    # terminate unsuccessfully
    #
    exit 1
fi

# obtain the original HTTP listener
#
OLD_HTTP="${SOURCE_SETTINGS[WAF_NGINX_HTTP_PORT]}"

# obtain the original HTTPS listener
#
OLD_HTTPS="${SOURCE_SETTINGS[WAF_NGINX_HTTPS_PORT]}"

# obtain the original Anubis listener
#
OLD_ANUBIS="${SOURCE_SETTINGS[WAF_ANUBIS_PORT]}"

# validate the original TCP ports
#
for port in "$OLD_HTTP" "$OLD_HTTPS" "$OLD_ANUBIS"; do

    # require a valid source port
    #
    if ! waf_config_valid_port "$port"; then

        # report invalid source configuration
        #
        error "source has an invalid TCP port: $port"

        # terminate unsuccessfully
        #
        exit 1
    fi
done

# require distinct source listener assignments
#
if [[ "$OLD_HTTP" == "$OLD_HTTPS" ||
      "$OLD_HTTP" == "$OLD_ANUBIS" ||
      "$OLD_HTTPS" == "$OLD_ANUBIS" ]]; then

    # reject conflicting source ports
    #
    error "source ports must be distinct"

    # terminate unsuccessfully
    #
    exit 1
fi

# prevent reuse of parent environment listener ports
#
for port in "$NEW_HTTP" "$NEW_HTTPS" "$NEW_ANUBIS"; do

    # compare the proposed port with parent assignments
    #
    if [[ "$port" == "$OLD_HTTP" ||
          "$port" == "$OLD_HTTPS" ||
          "$port" == "$OLD_ANUBIS" ]]; then

        # report the inherited port
        #
        error "proposed port is already assigned to source: $port"

        # terminate unsuccessfully
        #
        exit 1
    fi
done

# require the TCP socket inspection utility
#
if ! command -v ss >/dev/null 2>&1; then

    # report the missing dependency
    #
    error "ss utility unavailable"

    # terminate unsuccessfully
    #
    exit 1
fi

# inspect currently listening TCP ports
#
if ! INVENTORY=$(ss -H -lnt 2>/dev/null); then

    # report unavailable listener information
    #
    error "cannot inspect listening TCP ports"

    # terminate unsuccessfully
    #
    exit 1
fi

# reject currently occupied proposed ports
#
for port in "$NEW_HTTP" "$NEW_HTTPS" "$NEW_ANUBIS"; do

    # search the local address column for the selected port
    #
    if printf '%s\n' "$INVENTORY" |
       awk -v want="$port" '
           $4 ~ (":" want "$") {
               found = 1
           }
           END {
               exit !found
           }
       '; then

        # report the occupied TCP port
        #
        error "proposed port has a live TCP listener: $port"

        # terminate unsuccessfully
        #
        exit 1
    fi
done

# obtain the registered source Nginx path
#
REGISTERED_NGINX="${SOURCE_SETTINGS[WAF_NGINX_CONF]}"

# select the verified private copy when provided
#
if [[ -n "$SOURCE_COPY" ]]; then

    # use the supplied staging source copy
    #
    SOURCE_NGINX="$SOURCE_COPY"

# use the registered configuration when accessible
#
else

    # retain the original source path
    #
    SOURCE_NGINX="$REGISTERED_NGINX"
fi

# require a readable regular source without a symbolic link
#
if [[ ! -f "$SOURCE_NGINX" || ! -r "$SOURCE_NGINX" ||
      -L "$SOURCE_NGINX" ]]; then

    # report the unavailable source
    #
    error "source Nginx configuration unavailable: $SOURCE_NGINX"

    # terminate unsuccessfully
    #
    exit 1
fi

# define the staging parent directory
#
STAGE_PARENT="${WAF_ROOT}/staging"

# define the independent candidate directory
#
STAGE_DIR="${STAGE_PARENT}/${CANDIDATE_NAME}"

# define the staged Nginx configuration
#
STAGE_CONF="${STAGE_DIR}/nginx.conf"

# define the candidate-specific PID file
#
STAGE_PID="${STAGE_DIR}/nginx.pid"

# define the candidate-specific error log
#
STAGE_ERROR="${STAGE_DIR}/nginx-error.log"

# define the candidate-specific access log
#
STAGE_ACCESS="${STAGE_DIR}/nginx-access.log"

# refuse to overwrite an existing staging directory
#
if [[ -e "$STAGE_DIR" || -L "$STAGE_DIR" ]]; then

    # report the existing candidate stage
    #
    error "staging directory already exists: $STAGE_DIR"

    # terminate unsuccessfully
    #
    exit 1
fi

# create the staging parent directory
#
if ! mkdir -p -m 700 -- "$STAGE_PARENT"; then

    # report directory creation failure
    #
    error "cannot create staging directory"

    # terminate unsuccessfully
    #
    exit 1
fi

# create a new private candidate staging directory
#
if ! mkdir -m 700 -- "$STAGE_DIR"; then

    # report the conflicting directory
    #
    error "cannot create candidate staging directory"

    # terminate unsuccessfully
    #
    exit 1
fi

# remove newly created incomplete staging artifacts
#
cleanup_incomplete() {

    # remove only the generated staging files
    #
    rm -f -- "$STAGE_CONF" "${STAGE_DIR}/README.txt"

    # remove the newly created empty directory
    #
    rmdir -- "$STAGE_DIR" 2>/dev/null || true
}

# transform the known multi-domain shadow Nginx layout
#
if ! awk \
    -v old_http="$OLD_HTTP" \
    -v old_https="$OLD_HTTPS" \
    -v old_anubis="$OLD_ANUBIS" \
    -v old_pid="${SOURCE_SETTINGS[WAF_NGINX_PID]}" \
    -v new_http="$NEW_HTTP" \
    -v new_https="$NEW_HTTPS" \
    -v new_anubis="$NEW_ANUBIS" \
    -v new_pid="$STAGE_PID" \
    -v new_error="$STAGE_ERROR" \
    -v new_access="$STAGE_ACCESS" '
    function fail(msg) {
        print "error: " msg > "/dev/stderr"
        invalid = 1
    }

    {
        line = $0

        if (line ~ /^[[:space:]]*pid[[:space:]]/) {
            if (line !~ /^[[:space:]]*pid[[:space:]]+[^;]+;[[:space:]]*$/ ||
                index(line, old_pid) == 0) {
                fail("unexpected pid directive")
            } else {
                sub(/pid[[:space:]]+[^;]+;/,
                    "pid " new_pid ";", line)
                pid_count++
            }
        }

        if (line ~ /^[[:space:]]*error_log[[:space:]]/) {
            if (line !~ /^[[:space:]]*error_log[[:space:]]+[^;]+[[:space:]]+warn;[[:space:]]*$/) {
                fail("unexpected error_log directive")
            } else {
                sub(/error_log[[:space:]]+[^;]+[[:space:]]+warn;/,
                    "error_log " new_error " warn;", line)
                error_count++
            }
        }

        if (line ~ /^[[:space:]]*access_log[[:space:]]/) {
            if (line !~ /^[[:space:]]*access_log[[:space:]]+[^;]+[[:space:]]+combined;[[:space:]]*$/) {
                fail("unexpected access_log directive")
            } else {
                sub(/access_log[[:space:]]+[^;]+[[:space:]]+combined;/,
                    "access_log " new_access " combined;", line)
                access_count++
            }
        }

        if (line ~ /^[[:space:]]*listen[[:space:]]/) {
            if (line ~ ("^[[:space:]]*listen[[:space:]]+127[.]0[.]0[.]1:" old_http "([[:space:]]|;)")) {
                sub("127[.]0[.]0[.]1:" old_http,
                    "127.0.0.1:" new_http, line)
                http_count++
            } else if (line ~ ("^[[:space:]]*listen[[:space:]]+127[.]0[.]0[.]1:" old_https "([[:space:]]|;)")) {
                sub("127[.]0[.]0[.]1:" old_https,
                    "127.0.0.1:" new_https, line)
                https_count++
            } else {
                fail("unexpected listen directive")
            }
        }

        if (line ~ /^[[:space:]]*proxy_pass[[:space:]]/) {
            if (line !~ ("^[[:space:]]*proxy_pass[[:space:]]+http://127[.]0[.]0[.]1:" old_anubis ";[[:space:]]*$")) {
                fail("unexpected proxy_pass directive")
            } else {
                sub("127[.]0[.]0[.]1:" old_anubis ";",
                    "127.0.0.1:" new_anubis ";", line)
                proxy_count++
            }
        }

        print line
    }

    END {
        if (pid_count != 1 || error_count != 1 ||
            access_count != 1 || http_count != 2 ||
            https_count != 2 || proxy_count != 2) {
            fail("unexpected shadow Nginx layout")
        }

        if (invalid) {
            exit 1
        }
    }
' "$SOURCE_NGINX" > "$STAGE_CONF"; then

    # remove incomplete staging artifacts
    #
    cleanup_incomplete

    # terminate unsuccessfully
    #
    exit 1
fi

# write the staging description
#
if ! printf '%s\n' \
    'Nginx-only staging artifact; do not launch or install.' \
    "Candidate: $CANDIDATE_NAME" \
    "Source: $SOURCE_NAME" \
    "Registered Nginx config: $REGISTERED_NGINX" \
    "Staging source copy: $SOURCE_NGINX" \
    "Proposed listeners: 127.0.0.1:$NEW_HTTP and 127.0.0.1:$NEW_HTTPS" \
    "Proposed Anubis upstream: 127.0.0.1:$NEW_ANUBIS" \
    'Original TLS certificate paths are retained as references.' \
    'Source-copy verification is an administrator responsibility.' \
    'Anubis is not provisioned. Ports are not reserved.' \
    'Candidate manifest is unchanged. This is not deployment readiness.' \
    > "${STAGE_DIR}/README.txt"; then

    # remove incomplete staging artifacts
    #
    cleanup_incomplete

    # terminate unsuccessfully
    #
    exit 1
fi

# display the staging report
#
printf '\nISIP WAF NGINX STAGING\n'

# display the report separator
#
printf '%s\n' '----------------------------------------'

# display the selected draft candidate
#
printf 'Candidate: %s\n' "$CANDIDATE_NAME"

# display the generated Nginx configuration
#
printf 'Configuration: %s\n' "$STAGE_CONF"

# display the staged Nginx listener ports
#
printf 'Proposed Nginx listeners: 127.0.0.1:%s / 127.0.0.1:%s\n' \
    "$NEW_HTTP" "$NEW_HTTPS"

# display the staged Anubis upstream
#
printf 'Proposed Anubis upstream: 127.0.0.1:%s\n' "$NEW_ANUBIS"

# confirm that only staging artifacts were generated
#
printf '[PASS] Nginx staging artifact generated; services unchanged.\n'

# clarify that the staged configuration is not deployable
#
printf '[INFO] This artifact is not a runnable, validated environment.\n'

# terminate successfully
#
exit 0

#
)

#------------------------------------------------------------------------------
# embedded utility: isip_waf_stage_anubis.sh
#
# original:
# scripts/archive/legacy-scripts/isip_waf_stage_anubis.sh
#------------------------------------------------------------------------------
wafctl_stage_anubis() (
#
# file: isip_waf/scripts/isip_waf_stage_anubis.sh
#
# revision history:
#
# 20261103 (NE): initial Anubis staging utility
#
# Stage an independent Anubis environment for a draft WAF candidate.
# The source is a manually verified, user-readable configuration copy.
# The new signing key is generated locally and never printed.
# No installed configuration, service, or registered manifest is changed.
# This stage is not runnable until privileged dependencies are installed.
#------------------------------------------------------------------------------

# enforce predictable shell behavior and private outputs
#
set -u
set -o pipefail
umask 077

# locate the project root
#
WAF_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
CONFIG_LIB="${WAF_ROOT}/lib/isip_waf_config.sh"

# display a diagnostic without exposing configuration values
#
error() {
    # write the supplied message to standard error
    #
    printf 'error: %s\n' "$1" >&2
}

# require the candidate name, ports, and a verified source copy
#
if [[ $# -ne 4 ]]; then
    # display usage and reject incomplete arguments
    #
    printf 'usage: %s candidate anubis-port metrics-port verified-source-env-copy\n' "${0##*/}" >&2
    exit 1
fi

# load only the trusted common library, never an environment file
#
if [[ ! -f "$CONFIG_LIB" || ! -r "$CONFIG_LIB" || -L "$CONFIG_LIB" ]]; then
    # fail if the common library is unavailable
    #
    error 'configuration library unavailable'
    exit 1
fi
# load common manifest validation functions
#
source "$CONFIG_LIB"

# record input values
#
CANDIDATE="$1"
NEW_ANUBIS="$2"
NEW_METRICS="$3"
SOURCE_COPY="$4"

# verify candidate and proposed ports
#
if ! waf_config_valid_name "$CANDIDATE" ||
   ! waf_config_valid_port "$NEW_ANUBIS" ||
   ! waf_config_valid_port "$NEW_METRICS" ||
   [[ "$NEW_ANUBIS" == "$NEW_METRICS" ]]; then
    # reject unsafe or conflicting inputs
    #
    error 'invalid candidate or proposed ports'
    exit 1
fi

# parse both manifests as literal data
#
declare -A DRAFT=()
declare -A SOURCE=()
DRAFT_FILE="${WAF_ROOT}/config/candidates/${CANDIDATE}/${CANDIDATE}.env"
if ! waf_config_load "$DRAFT_FILE" DRAFT; then
    # reject missing or malformed draft configuration
    #
    exit 1
fi
# require an inactive candidate with a valid parent name
#
SOURCE_NAME="${DRAFT[WAF_SOURCE_ENV]-}"
if [[ "${DRAFT[WAF_ENV_NAME]-}" != "$CANDIDATE" ||
      "${DRAFT[WAF_ENV_MODE]-}" != 'draft' ]] ||
   ! waf_config_valid_name "$SOURCE_NAME"; then
    # refuse to stage outside the draft workflow
    #
    error 'invalid candidate identity, mode, or parent'
    exit 1
fi
# read the registered source manifest
#
SOURCE_FILE="${WAF_ROOT}/config/environments/${SOURCE_NAME}/${SOURCE_NAME}.env"
if ! waf_config_load "$SOURCE_FILE" SOURCE; then
    # reject an invalid source manifest
    #
    exit 1
fi
# require the expected source identity and ports
#
if [[ "${SOURCE[WAF_ENV_NAME]-}" != "$SOURCE_NAME" ]] ||
   ! waf_config_valid_port "${SOURCE[WAF_ANUBIS_PORT]-}" ||
   ! waf_config_valid_port "${SOURCE[WAF_ANUBIS_METRICS_PORT]-}"; then
    # reject inconsistent source settings
    #
    error 'invalid source identity or ports'
    exit 1
fi

# require a private readable copy of the original Anubis environment
#
if [[ ! -f "$SOURCE_COPY" || ! -r "$SOURCE_COPY" || -L "$SOURCE_COPY" ]]; then
    # avoid privileged reads inside the staging script
    #
    error 'source environment copy is unavailable'
    exit 1
fi

# reject source-port reuse and live TCP listeners
#
if ! INVENTORY=$(ss -H -lnt 2>/dev/null); then
    # fail closed when listener inventory is unavailable
    #
    error 'cannot inspect TCP listeners'
    exit 1
fi
# verify the requested ports against existing source assignments
#
for port in "$NEW_ANUBIS" "$NEW_METRICS"; do
    # reject inherited ports
    #
    if [[ "$port" == "${SOURCE[WAF_ANUBIS_PORT]}" ||
          "$port" == "${SOURCE[WAF_ANUBIS_METRICS_PORT]}" ||
          "$port" == "${SOURCE[WAF_NGINX_HTTP_PORT]-}" ||
          "$port" == "${SOURCE[WAF_NGINX_HTTPS_PORT]-}" ]]; then
        # report a conflicting source assignment
        #
        error "port is assigned to the source environment: $port"
        exit 1
    fi
    # reject any live listener on the proposed port
    #
    if printf '%s\n' "$INVENTORY" | awk -v want="$port" '$4 ~ (":" want "$") { used=1 } END { exit !used }'; then
        # report observed listener occupancy
        #
        error "proposed port has a live TCP listener: $port"
        exit 1
    fi
done

# require the previous Nginx staging step
#
STAGE_DIR="${WAF_ROOT}/staging/${CANDIDATE}"
if [[ ! -f "${STAGE_DIR}/nginx.conf" || -L "${STAGE_DIR}/nginx.conf" ]]; then
    # prevent half-configured standalone Anubis staging
    #
    error 'stage the candidate Nginx configuration first'
    exit 1
fi

# refuse to overwrite an existing Anubis stage
#
STAGE_ENV="${STAGE_DIR}/anubis.env"
STAGE_KEY="${STAGE_DIR}/anubis.ed25519"
if [[ -e "$STAGE_ENV" || -L "$STAGE_ENV" ||
      -e "$STAGE_KEY" || -L "$STAGE_KEY" ]]; then
    # protect previous generated artifacts
    #
    error 'candidate Anubis artifacts already exist'
    exit 1
fi

# create temporary files privately in the existing stage directory
#
TMP_ENV=$(mktemp "${STAGE_DIR}/.anubis-env.XXXXXXXX") || exit 1
TMP_KEY=$(mktemp "${STAGE_DIR}/.anubis-key.XXXXXXXX") || {
    # remove the temporary environment on setup failure
    #
    rm -f -- "$TMP_ENV"
    exit 1
}
# discard only temporary artifacts after interrupted operations
#
cleanup() {
    # remove unfinished temporary files
    #
    rm -f -- "$TMP_ENV" "$TMP_KEY"
}
# register cleanup for this staging attempt
#
trap cleanup EXIT

# generate a separate Anubis signing key without revealing its value
#
if ! openssl rand -hex 32 > "$TMP_KEY"; then
    # reject failed cryptographic key generation
    #
    error 'could not generate a signing key'
    exit 1
fi

# rewrite only three supported settings and preserve all other lines
#
if ! awk -v ab="127.0.0.1:${NEW_ANUBIS}" \
          -v mb="127.0.0.1:${NEW_METRICS}" \
          -v kp="$STAGE_KEY" \
          -v old_ab="127.0.0.1:${SOURCE[WAF_ANUBIS_PORT]}" \
          -v old_mb="127.0.0.1:${SOURCE[WAF_ANUBIS_METRICS_PORT]}" '
    # process one source environment assignment at a time
    #
    /^[[:space:]]*[A-Za-z_][A-Za-z0-9_]*=/ {
        split($0, parts, "=")
        key=parts[1]
        sub(/^[[:space:]]*/, "", key)
        sub(/[[:space:]]*$/, "", key)
        seen[key]++
        if (seen[key] > 1) bad=1
        value=substr($0, index($0, "=")+1)
        gsub(/^"|"$/, "", value)
        if (key=="BIND") {
            if (value!=old_ab) bad=1
            print "BIND=" ab
        } else if (key=="METRICS_BIND") {
            if (value!=old_mb) bad=1
            print "METRICS_BIND=" mb
        } else if (key=="ED25519_PRIVATE_KEY_HEX_FILE") {
            print "ED25519_PRIVATE_KEY_HEX_FILE=" kp
        } else {
            print $0
        }
        next
    }
    # preserve comments and blank lines; reject other active syntax
    #
    /^[[:space:]]*($|#)/ { print; next }
    { bad=1 }
    END {
        if (seen["BIND"]!=1 || seen["METRICS_BIND"]!=1 ||
            seen["ED25519_PRIVATE_KEY_HEX_FILE"]!=1 ||
            seen["POLICY_FNAME"]!=1 || seen["TARGET"]!=1 || bad) {
            print "error: unexpected Anubis source environment layout" > "/dev/stderr"
            exit 1
        }
    }
' "$SOURCE_COPY" > "$TMP_ENV"; then
    # reject source files that do not match the expected format
    #
    exit 1
fi

# publish the completed artifacts without overwriting existing files
#
if ! mv -n -- "$TMP_KEY" "$STAGE_KEY" || [[ ! -f "$STAGE_KEY" ]]; then
    # report failed key publication
    #
    error 'could not publish key'
    exit 1
fi
# publish the staged environment and clean up the new key if needed
#
if ! mv -n -- "$TMP_ENV" "$STAGE_ENV" || [[ ! -f "$STAGE_ENV" ]]; then
    # avoid leaving a newly generated orphan key
    #
    rm -f -- "$STAGE_KEY"
    error 'could not publish Anubis environment'
    exit 1
fi

# report only non-sensitive staging metadata
#
printf '\nISIP WAF ANUBIS STAGING\n'
printf '%s\n' '----------------------------------------'
printf 'Candidate: %s\n' "$CANDIDATE"
printf 'Environment: %s\n' "$STAGE_ENV"
printf 'Anubis listener: 127.0.0.1:%s\n' "$NEW_ANUBIS"
printf 'Metrics listener: 127.0.0.1:%s\n' "$NEW_METRICS"
printf '[PASS] Anubis environment staged with a separate private key.\n'
printf '[INFO] Policy and backend references are inherited; no service was started.\n'

# complete the staging operation
#
exit 0

#
)

#------------------------------------------------------------------------------
# embedded utility: isip_waf_recover.sh
#
# original:
# scripts/archive/legacy-scripts/isip_waf_recover.sh
#------------------------------------------------------------------------------
wafctl_crash_recover() (
#
# file: isip_waf/scripts/isip_waf_recover.sh
#
# revision history:
# 20261106 (NE): retry transient post-shutdown process inspection errors.
# 20261105 (NE): parse process status and start times from one safe read.
# 20261105 (NE): initial identity-checked experimental crash recovery.
#
# Recover experiment-01 after an unexpected Anubis or Nginx failure.
# Stop only surviving processes identified by their saved PID, Linux
# start time, owner, and exact experimental command-line arguments.
# Never modify systemd, production services, or public listeners.
#
#------------------------------------------------------------------------------
# initialize experimental paths
#
set -euo pipefail
umask 077

STAGE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)/staging/experiment-01"
RUNTIME="${STAGE}/lifecycle"
STATE="${RUNTIME}/processes"
LOCK="${RUNTIME}/lock"
CONF="${STAGE}/nginx-https-test.conf"
NGINX_PID_FILE="${STAGE}/nginx-https-test.pid"

ANUBIS_PID=""
ANUBIS_BIRTH=""
NGINX_PID=""
NGINX_BIRTH=""

#------------------------------------------------------------------------------
# report a refusal
#
fail() {
    printf '[FAIL] %s\n' "$*" >&2
    exit 1
}

#------------------------------------------------------------------------------
# identify experimental TCP listeners
#
ports_busy() {
    ss -H -lnt \
        '( sport = :8084 or sport = :8445 or sport = :8926 or sport = :9093 )' \
        | grep -q .
}

#------------------------------------------------------------------------------
# distinguish missing processes from identity mismatches
#
process_state() {
    local pid="$1"
    local birth="$2"
    local service="$3"
    local line=""
    local remainder=""
    local arguments=""
    local owner=""
    local -a fields=()

    # Require a well-formed saved process identity.
    #
    [[ "$pid" =~ ^[1-9][0-9]*$ && "$birth" =~ ^[0-9]+$ ]] || return 1

    # Read process stat only once. The PID may exit at any moment.
    # An inaccessible process is an inspection error, not proof of exit.
    #
    if ! IFS= read -r line 2>/dev/null < "/proc/${pid}/stat"; then
        if [[ ! -e "/proc/${pid}" ]]; then
            printf 'missing\n'
            return 0
        fi
        return 1
    fi

    # Strip fields 1-2, including the parenthesized process name.
    # The first remaining field is Linux stat field 3 (process state).
    # Linux stat field 22 (starttime) is array entry 19.
    #
    [[ "$line" == "$pid ("*") "* ]] || return 1
    remainder="${line##*) }"
    read -r -a fields <<< "$remainder"
    [[ "${#fields[@]}" -ge 20 ]] || return 1
    [[ "${fields[19]}" =~ ^[0-9]+$ ]] || return 1

    # A zombie or exited process no longer serves the application.
    #
    if [[ "${fields[0]}" == 'Z' || "${fields[0]}" == 'X' ]]; then
        printf 'missing\n'
        return 0
    fi

    # Refuse a reused PID or a changed process owner.
    # Failure to inspect ownership is not proof the process vanished.
    #
    if [[ "${fields[19]}" != "$birth" ]]; then
        printf 'mismatch\n'
        return 0
    fi

    owner=$(stat -c %u "/proc/${pid}" 2>/dev/null) || return 1
    if [[ "$owner" != "$EUID" ]]; then
        printf 'mismatch\n'
        return 0
    fi

    # Validate the expected executable and experimental configuration.
    #
    arguments=$(tr '\0' ' ' 2>/dev/null < "/proc/${pid}/cmdline") || return 1
    if [[ "$service" == 'anubis' ]]; then
        if [[ "$arguments" != '/usr/bin/anubis ' && \
              "$arguments" != /usr/bin/anubis\ * ]]; then
            printf 'mismatch\n'
            return 0
        fi
    elif [[ "$service" == 'nginx' ]]; then
        if [[ "$arguments" != *nginx* || "$arguments" != *"$CONF"* ]]; then
            printf 'mismatch\n'
            return 0
        fi
    else
        return 1
    fi

    printf 'verified\n'
}

#------------------------------------------------------------------------------
# load a previously recorded lifecycle state
#
load_state() {
    local extra=""
    [[ -f "$STATE" && ! -L "$STATE" && -O "$STATE" ]] ||
        fail 'Invalid lifecycle state; no signals sent.'
    IFS=' ' read -r ANUBIS_PID ANUBIS_BIRTH NGINX_PID NGINX_BIRTH extra < "$STATE" ||
        fail 'Unreadable lifecycle state; no signals sent.'
    [[ -z "$extra" && "$ANUBIS_PID" =~ ^[1-9][0-9]*$ && \
       "$NGINX_PID" =~ ^[1-9][0-9]*$ && \
       "$ANUBIS_BIRTH" =~ ^[0-9]+$ && \
       "$NGINX_BIRTH" =~ ^[0-9]+$ ]] ||
        fail 'Malformed lifecycle state; no signals sent.'
}

#------------------------------------------------------------------------------
# ensure an optional experimental Nginx PID file is safe to clear
#
check_nginx_pid_file() {
    local content=""
    if [[ ! -e "$NGINX_PID_FILE" && ! -L "$NGINX_PID_FILE" ]]; then
        return 0
    fi
    [[ -f "$NGINX_PID_FILE" && ! -L "$NGINX_PID_FILE" && \
       -O "$NGINX_PID_FILE" ]] ||
        fail 'Unexpected Nginx PID file type or owner; no signals sent.'
    content=$(cat -- "$NGINX_PID_FILE") ||
        fail 'Cannot read Nginx PID file; no signals sent.'
    [[ -z "$content" || "$content" == "$NGINX_PID" ]] ||
        fail 'Nginx PID file disagrees with lifecycle state; no signals sent.'
}

#------------------------------------------------------------------------------
# validate command and acquire the same lifecycle lock
#
[[ "$#" -eq 2 && "$1" == 'recover' && "$2" == 'experiment-01' ]] ||
    fail 'Usage: isip_waf_recover.sh recover experiment-01'
[[ "$EUID" -ne 0 ]] || fail 'Do not run recovery as root.'
[[ -d "$STAGE" && ! -L "$STAGE" && -O "$STAGE" ]] ||
    fail 'Invalid experimental staging directory.'
[[ -d "$RUNTIME" && ! -L "$RUNTIME" && -O "$RUNTIME" ]] ||
    fail 'Invalid lifecycle runtime directory.'
[[ -f "$LOCK" && ! -L "$LOCK" && -O "$LOCK" ]] ||
    fail 'Invalid lifecycle lock file.'
command -v flock >/dev/null || fail 'flock is unavailable.'
command -v ss >/dev/null || fail 'ss is unavailable.'
exec 9>>"$LOCK"
flock -n 9 || fail 'Another lifecycle operation is in progress.'

# An already stopped environment needs no recovery.
#
if [[ ! -e "$STATE" && ! -L "$STATE" ]]; then
    if ports_busy; then
        fail 'No lifecycle state but experimental listeners exist; refusing recovery.'
    fi
    printf '[INFO] Experiment already stopped; nothing to recover.\n'
    exit 0
fi

#------------------------------------------------------------------------------
# verify both saved identities before sending any signal
#
load_state
ANUBIS_STATUS=$(process_state "$ANUBIS_PID" "$ANUBIS_BIRTH" anubis) ||
    fail 'Unable to inspect Anubis identity; no signals sent.'
NGINX_STATUS=$(process_state "$NGINX_PID" "$NGINX_BIRTH" nginx) ||
    fail 'Unable to inspect Nginx identity; no signals sent.'

if [[ "$ANUBIS_STATUS" == 'mismatch' || "$NGINX_STATUS" == 'mismatch' ]]; then
    fail 'Process identity mismatch or reused PID; no signals sent.'
fi
if [[ "$ANUBIS_STATUS" == 'verified' && "$NGINX_STATUS" == 'verified' ]]; then
    fail 'Both services are identifiable; use ordinary stop or investigate health.'
fi
check_nginx_pid_file

#------------------------------------------------------------------------------
# terminate only surviving verified experimental processes
#
if [[ "$NGINX_STATUS" == 'verified' ]]; then
    printf '[INFO] Stopping verified surviving Nginx PID %s.\n' "$NGINX_PID"
    kill -TERM "$NGINX_PID" || fail 'Could not terminate verified Nginx; state retained.'
fi
if [[ "$ANUBIS_STATUS" == 'verified' ]]; then
    printf '[INFO] Stopping verified surviving Anubis PID %s.\n' "$ANUBIS_PID"
    kill -TERM "$ANUBIS_PID" || fail 'Could not terminate verified Anubis; state retained.'
fi

#------------------------------------------------------------------------------
# wait for all experimental listeners and managed processes to disappear
#
# begin with unknown process states
#
ANUBIS_STATUS="unknown"
NGINX_STATUS="unknown"

# allow transient procfs inspection failures during shutdown
#
for ((attempt = 0; attempt < 50; attempt++)); do

    # inspect process identities only after listeners have closed
    #
    if ! ports_busy; then

        # never retain a previous successful result across attempts
        #
        ANUBIS_STATUS="unknown"
        NGINX_STATUS="unknown"

        # retry an inspection error rather than treating it as process exit
        #
        if ! ANUBIS_STATUS=$(process_state "$ANUBIS_PID" "$ANUBIS_BIRTH" anubis); then
            ANUBIS_STATUS="unknown"
        fi

        # inspect the second recorded process independently
        #
        if ! NGINX_STATUS=$(process_state "$NGINX_PID" "$NGINX_BIRTH" nginx); then
            NGINX_STATUS="unknown"
        fi

        # require both recorded processes to be confirmed missing
        #
        if [[ "$ANUBIS_STATUS" == 'missing' &&
              "$NGINX_STATUS" == 'missing' ]]; then
            break
        fi
    fi

    # retry within the existing bounded shutdown interval
    #
    sleep 0.2
done

! ports_busy || fail 'An experimental listener remains; state retained.'
[[ "$ANUBIS_STATUS" == 'missing' && "$NGINX_STATUS" == 'missing' ]] ||
    fail 'Recorded processes remain or changed identity; state retained.'

#------------------------------------------------------------------------------
# clear only validated lifecycle-owned state files
#
if [[ -e "$NGINX_PID_FILE" ]]; then
    check_nginx_pid_file
    rm -- "$NGINX_PID_FILE" || fail 'Cannot clear experimental Nginx PID file.'
fi
rm -- "$STATE" || fail 'Cannot clear lifecycle state.'
printf '[PASS] Crash recovery completed; experimental listeners cleared.\n'
)

#------------------------------------------------------------------------------
# embedded utility: isip_waf_promote.sh
#
# original:
# scripts/archive/legacy-scripts/isip_waf_promote.sh
#------------------------------------------------------------------------------
wafctl_promote() (
#
# file: /home/example-user/isip_waf/scripts/isip_waf_promote.sh
#
# revision history:
#
# 20261107 (NE): initial fail-closed production promotion release gate
#
# Assess an existing checksummed release for promotion to production.
# Never install configurations, alter services, create deployment state,
# or transform a non-deployable snapshot into a deployable release.
#
# Exit statuses: 0 is deliberately unavailable in this release format;
# 1 means invalid input or failed verification; 2 means valid but blocked.
# end of description

# Reject unset variables and failed pipeline commands.
set -euo pipefail

# Locate the project root.
ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

# Set the independent release verifier path.
# use the embedded release verifier

# Set the production promotion planner path.
# use the embedded promotion planner

# Enforce the exact supported argument count.
if [[ $# -ne 2 ]]; then
    # Explain the supported invocation.
    echo 'usage: isip_waf_promote.sh <release-id> production' >&2
    # Reject the invocation.
    exit 1
fi

# Preserve the supplied release identifier.
RELEASE_ID="$1"

# Preserve the supplied destination name.
DESTINATION="$2"

# Enforce the release ID schema before using it in any path.
if [[ ! "$RELEASE_ID" =~ ^release-[A-Za-z0-9_-]+$ ]]; then
    # Reject path traversal and malformed release names.
    echo '[FAIL] Invalid release identifier' >&2
    # End with input failure.
    exit 1
fi

# Reject all destinations other than production.
if [[ "$DESTINATION" != "production" ]]; then
    # Report unsupported destination.
    echo '[FAIL] Destination must be production' >&2
    # End with input failure.
    exit 1
fi

# Require the trusted release verifier.
if ! declare -F wafctl_release_verify >/dev/null; then
    # Refuse promotion without the verifier.
    echo '[FAIL] Release verifier unavailable' >&2
    # End with dependency failure.
    exit 1
fi

# Require the trusted promotion planner.
if ! declare -F wafctl_plan_promotion >/dev/null; then
    # Refuse promotion without the planner.
    echo '[FAIL] Promotion planner unavailable' >&2
    # End with dependency failure.
    exit 1
fi

# Announce the read-only readiness assessment.
echo 'ISIP WAF PRODUCTION PROMOTION GATE'

# Display the intended release.
echo "Release: ${RELEASE_ID}"

# Display the intended destination.
echo "Destination: ${DESTINATION}"

# Verify the release using the existing full inventory and evidence checks.
if ! wafctl_release_verify "$RELEASE_ID"; then
    # Block on failed hashes, malformed metadata, or incomplete regression evidence.
    echo '[FAIL] Release integrity or regression verification failed' >&2
    # End with verification failure.
    exit 1
fi

# Locate the previously verified release metadata.
MANIFEST="${ROOT}/releases/${RELEASE_ID}/manifest.json"

# Parse only the fixed metadata fields; do not evaluate release data as code.
CANDIDATE="$(python3 - "$MANIFEST" "$RELEASE_ID" <<'PY'
# Import structured-data support.
import json
# Import path support.
from pathlib import Path
# Import safe identity validation.
import re
# Import argument and exit controls.
import sys
# Locate the checked metadata file.
path = Path(sys.argv[1])
# Reject a linked metadata file.
if path.is_symlink() or not path.is_file():
    sys.exit(1)
# Load a bounded known JSON object.
if path.stat().st_size > 1024 * 1024:
    sys.exit(1)
# Parse the JSON metadata.
try:
    record = json.loads(path.read_text())
except (OSError, ValueError):
    sys.exit(1)
# Require the existing release format.
if not isinstance(record, dict) or record.get('schema') != 'isip-waf-release-v1':
    sys.exit(1)
# Reject metadata referring to a different release.
if record.get('release_id') != sys.argv[2]:
    sys.exit(1)
# Restrict the candidate to a safe literal name.
candidate = record.get('candidate')
# Fail when no safe candidate identity is recorded.
if not isinstance(candidate, str) or re.fullmatch(r'[A-Za-z0-9_-]+', candidate) is None:
    sys.exit(1)
# Return only the candidate identity, not executable content.
print(candidate)
PY
)" || {
    # Refuse a missing or malformed candidate identity.
    echo '[FAIL] Release metadata identity could not be loaded' >&2
    # End with metadata failure.
    exit 1
}

# Ensure the released candidate is not an empty string.
if [[ -z "$CANDIDATE" ]]; then
    # Refuse empty candidate identifiers.
    echo '[FAIL] Empty candidate identity' >&2
    # End with metadata failure.
    exit 1
fi

# Run the existing advisory production assessment.
if wafctl_plan_promotion "$CANDIDATE" "$DESTINATION"; then
    # Record that the planner reported no blockers.
    echo '[INFO] Advisory planner returned success'
else
    # Preserve an informational statement without suppressing safety blockers.
    echo '[BLOCKED] Production promotion planner has unresolved requirements'
fi

# State the hard restriction in the existing release schema.
echo '[BLOCKED] Release v1 snapshots are explicitly non-deployable'

# State that the existing planner is advisory, not approval evidence.
echo '[BLOCKED] No deployable bundle, authorized cutover, or rollback checkpoint is established'

# Confirm no host changes were requested by this tool.
echo '[INFO] No production files, services, listeners, or firewall rules changed'

# Return a distinct blocked status even if advisory checks someday pass.
exit 2
)

#------------------------------------------------------------------------------
# embedded utility: isip_waf_activate.sh
#
# original:
# scripts/archive/legacy-scripts/isip_waf_activate.sh
#------------------------------------------------------------------------------
wafctl_activate() (
#
# file: /home/example-user/isip_waf/scripts/isip_waf_activate.sh
#
# revision history:
#
# 20261107 (NE): add read-only activation preflight with mandatory production gates
#
# This preflight never deploys or edits host state. It cannot return an
# activation-success status with the present non-deployable release format.
# Exit status 1: invalid invocation or verification failure.
# Exit status 2: structurally valid request blocked for production safety.

# Refuse unset values, unchecked commands, and failed pipelines.
set -euo pipefail

# Identify the WAFctl project root.
WAF_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

# Identify the existing checksummed release verifier.
# use the embedded release verifier

# Identify the registered production configuration expected by the planner.
PRODUCTION_MANIFEST="${WAF_ROOT}/config/environments/production/production.env"

# Print diagnostic output while preserving the fail-closed result.
blocked() {
    # Display a human-readable unmet requirement.
    echo "[BLOCKED] $1"
}

# Require precisely the release ID and literal production destination.
if [[ $# -ne 2 ]]; then
    # Reject ambiguous or incomplete activation requests.
    echo 'usage: isip_waf_activate.sh <release-id> production' >&2
    # Return argument error.
    exit 1
fi

# Preserve the requested release ID.
RELEASE_ID="$1"

# Preserve the requested destination.
DESTINATION="$2"

# Reject malformed IDs before constructing paths.
if [[ ! "$RELEASE_ID" =~ ^release-[A-Za-z0-9_-]+$ ]]; then
    # Report unsafe release names.
    echo '[FAIL] Invalid release identifier' >&2
    # Return argument error.
    exit 1
fi

# Refuse all destinations except production.
if [[ "$DESTINATION" != 'production' ]]; then
    # Report the unsupported destination.
    echo '[FAIL] Activation destination must be production' >&2
    # Return argument error.
    exit 1
fi

# Refuse a missing or symlinked verifier.
if ! declare -F wafctl_release_verify >/dev/null; then
    # Report missing trusted verification code.
    echo '[FAIL] Release verifier unavailable' >&2
    # Return verification failure.
    exit 1
fi

# Describe the requested operation without performing it.
echo 'ISIP WAF PRODUCTION ACTIVATION PREFLIGHT'

# Display the release identifier.
echo "Release: ${RELEASE_ID}"

# Run the exact release-integrity verification used by promotion.
if ! wafctl_release_verify "$RELEASE_ID"; then
    # Stop after failed release validation.
    echo '[FAIL] Release integrity verification failed' >&2
    # Return verification failure.
    exit 1
fi

# Require a genuine regular production manifest; do not execute its content.
if [[ ! -f "$PRODUCTION_MANIFEST" || -L "$PRODUCTION_MANIFEST" ]]; then
    # Report missing registered configuration.
    blocked 'Registered production manifest is unavailable'
else
    # A manifest file alone never proves an approved deployment.
    echo '[INFO] Production manifest exists; its runtime configuration is not approved by this gate'
fi

# Require a deployable release format, not the current non-deployable v1.
blocked 'Release v1 is explicitly non-deployable; no deployable artifact is verified'

# Require rollback preparation before any privileged activation.
blocked 'No validated, host-specific rollback checkpoint has been bound to this release'

# Require audited deployment and request-path evidence.
blocked 'Production TLS, routing, firewall, client-IP and application acceptance are unverified'

# Require operational permissions and an approved change window.
blocked 'No privileged deployment transaction or explicit maintenance authorization is recorded'

# State the non-operational nature of the command.
echo '[INFO] No production files, listeners, firewall rules, or services were changed'

# Refuse activation until a separate deployment transaction is implemented.
exit 2
)

#------------------------------------------------------------------------------
# embedded utility: isip_waf_rollback.sh
#
# original:
# scripts/archive/legacy-scripts/isip_waf_rollback.sh
#------------------------------------------------------------------------------
wafctl_rollback_preflight() (
#
# file: isip_waf/scripts/isip_waf_rollback.sh
#
# revision history:
# 20261110 (NE): integrate protected Apache checkpoint verification.
# 20261107 (NE): initial fail-closed production rollback preflight.
#
# purpose:
# Verify an authentic, protected Apache-only recovery checkpoint.
# Refuse production restoration until a tested transaction exists.
# Never modify production files, listeners, firewall rules, or services.
#
#------------------------------------------------------------------------------

# Reject unset variables and failed commands.
set -euo pipefail

# Select the existing protected checkpoint verifier.
CHECKPOINT_TOOL="${SCRIPT_DIR}/isip_waf_checkpoint.py"

# Require exactly two arguments.
if [[ $# -ne 2 ]]; then
    printf '[FAIL] Usage: isip_waf_rollback.sh <checkpoint-id> production\n' >&2
    exit 1
fi

# Preserve the requested checkpoint identifier.
CHECKPOINT_ID="$1"

# Preserve the requested environment.
DESTINATION="$2"

# Require the exact checkpoint identifier format.
if [[ ! "$CHECKPOINT_ID" =~ ^checkpoint-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}$ ]]; then
    printf '[FAIL] Invalid checkpoint identifier\n' >&2
    exit 1
fi

# Restrict this preflight to production.
if [[ "$DESTINATION" != "production" ]]; then
    printf '[FAIL] Destination must be production\n' >&2
    exit 1
fi

# Require the actual checkpoint implementation.
if [[ ! -f "$CHECKPOINT_TOOL" || -L "$CHECKPOINT_TOOL" ]]; then
    printf '[FAIL] Protected checkpoint verifier unavailable\n' >&2
    exit 1
fi

# Identify the request.
printf 'ISIP WAF PRODUCTION ROLLBACK PREFLIGHT\n'
printf 'Checkpoint: %s\n' "$CHECKPOINT_ID"

# Root is required to verify protected checkpoint contents.
if [[ "$EUID" -ne 0 ]]; then
    printf '[BLOCKED] Run this read-only verification using sudo\n'
    exit 2
fi

# Verify the actual root-protected checkpoint.
if ! python3 "$CHECKPOINT_TOOL" verify "$CHECKPOINT_ID"; then
    printf '[FAIL] Protected checkpoint verification failed\n' >&2
    exit 1
fi

# Report only the property established by the verification.
printf '[PASS] Protected Apache checkpoint integrity verified\n'

# Refuse to misrepresent an archive as a completed rollback.
printf '[BLOCKED] Live Apache-only restoration transaction not implemented\n'
printf '[BLOCKED] Post-restore service and application health checks not implemented\n'

# Confirm this preflight changed no production state.
printf '[INFO] No production files, services, listeners, or firewall rules changed\n'

# A valid checkpoint is not yet an executable rollback.
exit 2
)

# Rehearse candidate activation, crash recovery and journal safety only.
#
# This is an isolated test coordinator, NOT a production activation path.
# Production activate/rollback commands remain fail-closed.
#
wafctl_rehearse_lifecycle() (

    # Reject unchecked commands and unset values in this subshell.
    #
    set -euo pipefail

    # Require precisely one approved staging candidate identifier.
    #
    if [[ $# -ne 1 || "$1" != "frontend-candidate-0006" ]]; then
        printf '[FAIL] Usage: rehearse-lifecycle frontend-candidate-0006\n' >&2
        exit 1
    fi

    # Require privileges exclusively for namespace creation and test identities.
    #
    if [[ "$EUID" -ne 0 ]]; then
        printf '[BLOCKED] Run with sudo for isolated network namespaces\n' >&2
        exit 2
    fi

    # Resolve the canonical project tree without following a candidate symlink.
    #
    local root candidate manifest nginx_config runtime_test handoff_test journal_test
    root="$(cd -- "${SCRIPT_DIR}/.." && pwd -P)"
    candidate="${root}/staging/production-cutover/frontend-candidate-0006"
    manifest="${candidate}/manifest.json"
    nginx_config="${candidate}/nginx/nginx.conf"
    runtime_test="${root}/tests/isip_waf_candidate_0006_runtime_test.py"
    handoff_test="${root}/tests/isip_waf_listener_handoff_test.py"
    journal_test="${root}/scripts/isip_waf_transaction_journal.py"

    # Reject linked, absent, or empty rehearsal inputs.
    #
    local source
    for source in "$candidate" "$manifest" "$nginx_config" \
                  "$runtime_test" "$handoff_test" "$journal_test"; do
        if [[ -L "$source" || ! -e "$source" ]]; then
            printf '[FAIL] Missing or symlinked rehearsal input: %s\n' "$source" >&2
            exit 1
        fi
    done

    # Verify candidate scope and explicit non-deployable status.
    #
    python3 - "$manifest" "$nginx_config" <<'PYTHON_SCOPE'
#!/usr/bin/env python3
#
# file: isip_waf_lifecycle_candidate_scope
#
# revision history:
# 20261112 (NE): refuse unrecognized or deployable candidate inputs.
#
# purpose:
# Validate the isolated candidate before any service rehearsal.
#------------------------------------------------------------------------------

# Import the required standard libraries.
#
import json
import re
import sys
from pathlib import Path

# Select the manifest and Nginx configuration.
#
manifest = json.loads(Path(sys.argv[1]).read_text())
config = Path(sys.argv[2]).read_text()

# Define the approved WAF host scope.
#
protected = {
    'publisher.example.test', 'www.research.example.test',
    'research.example.test', 'www.publisher.example.test',
    'conference.example.test', 'images.example.test',
    'www.conference.example.test', 'www.images.example.test',
    'www.git.example.test', 'git.example.test',
    'data.example.test', 'www.data.example.test', 'admin.example.test',
}

# Preserve the expressly excluded sold-domain scope.
#
excluded = {'retired.example.test', 'www.retired.example.test'}

# Extract all named hosts from staged Nginx directives.
#
entries = re.findall(r'(?m)^\s*server_name\s+([^;]+);', config)
names = [host for group in entries for host in group.split() if host != '_']

# Reject any source that changes the approved staging contract.
#
checks = (
    manifest.get('schema') == 'isip-waf-production-frontend-candidate-v1',
    manifest.get('status') == 'non-deployable',
    manifest.get('named_https_hosts') == 13,
    set(names) == protected,
    len(names) == 13,
    set(manifest.get('waf_scope_exclusions', {}).get('hostnames', [])) == excluded,
    not (excluded & set(names)),
    manifest.get('anubis_bind') == '127.0.0.1:18924',
    manifest.get('apache_https_backend') == '127.0.0.1:18443',
)

# Fail closed on invalid scope or a misleading deployment status.
#
if not all(checks):
    raise SystemExit('[FAIL] Candidate 0006 scope/manifest contract changed')

# Report the verified staging property only.
#
print('[PASS] Exact 13-domain staging scope and sold-domain exclusions')

# end of file
PYTHON_SCOPE

    # Capture protected service PIDs before any subprocess is started.
    #
    local apache_before ban_before apache_after ban_after
    apache_before="$(systemctl show -p MainPID --value httpd.service)"
    ban_before="$(systemctl show -p MainPID --value fail2ban.service)"

    # Require active protected services with valid process IDs.
    #
    if [[ ! "$apache_before" =~ ^[1-9][0-9]*$ ||
          ! "$ban_before" =~ ^[1-9][0-9]*$ ]]; then
        printf '[BLOCKED] Protected service PID unavailable\n' >&2
        exit 2
    fi

    # Run all rehearsals from the canonical project root.
    #
    cd -- "$root"

    # Exercise real candidate-derived integration and namespace-local enforcement.
    #
    printf '\n========== CANDIDATE 0006 SECURITY REGRESSION ==========\n'
    python3 "$runtime_test"

    # Verify journal safety against interruptions in disposable storage.
    #
    printf '\n========== TRANSACTION JOURNAL SELFTEST ==========\n'
    python3 "$journal_test" selftest

    # Exercise Apache-only to WAF and return transitions in a private namespace.
    #
    printf '\n========== NORMAL HANDOFF AND ROLLBACK ==========\n'
    python3 "$handoff_test"

    # Require a failed candidate to trigger isolated recovery.
    #
    printf '\n========== HEALTH-FAILURE RECOVERY ==========\n'
    python3 "$handoff_test" --inject-candidate-failure

    # Require a killed candidate process to trigger isolated recovery.
    #
    printf '\n========== PROCESS-CRASH RECOVERY ==========\n'
    python3 "$handoff_test" --inject-candidate-crash

    # Re-read protected service identities after all rehearsals.
    #
    apache_after="$(systemctl show -p MainPID --value httpd.service)"
    ban_after="$(systemctl show -p MainPID --value fail2ban.service)"

    # Refuse to report a passing outcome if either protected identity changed.
    #
    if [[ "$apache_before" != "$apache_after" ||
          "$ban_before" != "$ban_after" ]]; then
        printf '[FAIL] Production Apache or Fail2Ban MainPID changed\n' >&2
        exit 1
    fi

    # Report the rehearsal outcome without claiming a deployable release.
    #
    printf '[PASS] All five isolated lifecycle regression groups completed\n'
    printf '[PASS] Protected Apache and Fail2Ban PIDs unchanged\n'
    printf '[BLOCKED] Production activation and rollback remain preflight-only\n'
    printf '[INFO] No production listener handoff requested\n'
)

# Run an approved candidate test and retain a machine-readable result.
# This command never calls any production activation or rollback path.
#
wafctl_test_candidate() (

    # Keep test and evidence failures from being silently ignored.
    #
    set -uo pipefail

    # Require one candidate identifier with a supported test adapter.
    #
    if [[ $# -ne 1 || "$1" != "frontend-candidate-0006" ]]; then
        printf '[BLOCKED] No approved isolated test adapter for this candidate\n' >&2
        printf '[INFO] Currently supported: frontend-candidate-0006\n' >&2
        exit 2
    fi

    # Require privilege for namespace-local firewall and service identities.
    #
    if [[ "$EUID" -ne 0 ]]; then
        printf '[BLOCKED] Candidate integration testing requires sudo\n' >&2
        exit 2
    fi

    # Verify the candidate files exist before reserving evidence storage.
    #
    local root manifest nginx_config
    root="$(cd -- "${SCRIPT_DIR}/.." && pwd -P)"
    manifest="${root}/staging/production-cutover/$1/manifest.json"
    nginx_config="${root}/staging/production-cutover/$1/nginx/nginx.conf"
    if [[ ! -f "$manifest" || -L "$manifest" ||
          ! -f "$nginx_config" || -L "$nginx_config" ]]; then
        printf '[BLOCKED] Candidate manifest or Nginx source unavailable
' >&2
        exit 2
    fi

    # Set private permissions on all test evidence.
    #
    umask 077

    # Require an existing evidence parent, without creating deployed files.
    #
    local evidence_parent evidence_dir output_log report_file
    evidence_parent="/var/tmp"
    if [[ ! -d "$evidence_parent" || -L "$evidence_parent" ]]; then
        printf '[BLOCKED] Safe temporary evidence directory unavailable\n' >&2
        exit 2
    fi

    # Allocate a new private evidence directory, never overwrite a prior run.
    #
    evidence_dir="$(mktemp -d "${evidence_parent}/isip-waf-test.XXXXXXXX")" || exit 2
    output_log="${evidence_dir}/test.log"
    report_file="${evidence_dir}/result.json"

    # Record the input being exercised and the protected output path.
    #
    printf '[INFO] Candidate: %s\n' "$1"
    printf '[INFO] Private test evidence: %s\n' "$evidence_dir"

    # Capture the full existing lifecycle regression without hiding failures.
    #
    local suite_status log_status report_status
    local -a pipeline_results
    wafctl_rehearse_lifecycle "$1" 2>&1 | tee -- "$output_log"
    pipeline_results=("${PIPESTATUS[@]}")
    suite_status="${pipeline_results[0]}"
    log_status="${pipeline_results[1]}"

    # Reject a failed evidence log as well as a failed test.
    #
    if [[ "$log_status" -ne 0 ]]; then
        printf '[FAIL] Unable to retain complete test log\n' >&2
        exit 1
    fi

    # Record hashes and the exact test outcome as structured local evidence.
    #
    python3 - "$1" "$suite_status" "$report_file" "$output_log" \
        "${SCRIPT_DIR}/../staging/production-cutover/$1" <<'PYTHON_WAF_TEST_REPORT'
#!/usr/bin/env python3
#
# file: isip_waf_test_result
#
# revision history:
# 20261112 (NE): record complete isolated candidate test results.
#
# purpose:
# Write a private integrity-aware report for one WAFctl test run.
# Never edit deployed configuration or claim production readiness.
#------------------------------------------------------------------------------

# Import standard libraries.
#
import datetime
import hashlib
import json
import os
import pathlib
import sys

# Resolve the explicit inputs provided by WAFctl.
#
name, result, output, logfile, candidate = sys.argv[1:]
root = pathlib.Path(candidate)

# List the exact candidate files used to establish test identity.
#
inputs = (
    root / 'manifest.json',
    root / 'nginx/nginx.conf',
    root / 'anubis/anubis.env.template',
)

# Compute source checksums without changing input files.
#
checksums = {}
for path in inputs:
    if path.is_symlink() or not path.is_file():
        raise SystemExit('[FAIL] Candidate evidence input missing or symlinked')
    checksums[str(path.relative_to(root))] = hashlib.sha256(path.read_bytes()).hexdigest()

# Record the supplied suite status, not a guessed pass state.
#
status = int(result)
report = {
    'schema': 'isip-waf-test-evidence-v1',
    'candidate': name,
    'timestamp_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
    'test_command': 'rehearse-lifecycle',
    'suite_exit_code': status,
    'outcome': 'PASS' if status == 0 else 'FAIL',
    'scope': 'isolated rehearsal only',
    'production_activation_performed': False,
    'candidate_sha256': checksums,
    'log_sha256': hashlib.sha256(pathlib.Path(logfile).read_bytes()).hexdigest(),
    'log_file': pathlib.Path(logfile).name,
    'limitations': [
        'Not a production activation or production rollback',
        'Does not establish systemd DynamicUser/Unix socket deployment',
        'Does not verify production firewall or Fail2Ban configuration',
        'Does not prove browser challenge completion or every application path',
    ],
}

# Exclusively create this result inside WAFctl's private test directory.
#
flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
fd = os.open(output, flags, 0o600)
with os.fdopen(fd, 'w') as stream:
    json.dump(report, stream, indent=2, sort_keys=True)
    stream.write('\n')

# Report the evidence and suite outcome.
#
print('[PASS] Test evidence recorded: {}'.format(output))
print('[{}] Test suite exit code {}'.format('PASS' if status == 0 else 'FAIL', status))

# end of file
PYTHON_WAF_TEST_REPORT
    report_status="$?"

    # Fail closed when report generation fails.
    #
    if [[ "$report_status" -ne 0 ]]; then
        printf '[FAIL] Test evidence generation failed\n' >&2
        exit 1
    fi

    # A failed suite must never be reported as a successful test.
    #
    if [[ "$suite_status" -ne 0 ]]; then
        printf '[FAIL] Candidate test failed; examine %s\n' "$output_log" >&2
        exit "$suite_status"
    fi

    # Keep production readiness blocked even after passing isolated tests.
    #
    printf '[PASS] Candidate isolated test completed with recorded evidence\n'
    printf '[BLOCKED] Production activation remains preflight-only\n'
)

# Build independent, review-only frontend releases from passing test evidence.
# This workflow never installs configuration, changes services, or authorizes cutover.
# The old promote <release-id> production gate remains unchanged.
#
wafctl_frontend_review_workflow() (

    # Fail on errors and use private output permissions.
    #
    set -euo pipefail
    umask 077

    # Accept exactly the requested workflow and argument list.
    #
    local operation="$1"
    shift

    # Reuse the current Python interpreter without shell-evaluating input.
    #
    python3 - "$operation" "${SCRIPT_DIR}/.." "$@" <<'PYTHON_WAF_REVIEW_RELEASE'
#!/usr/bin/env python3
#
# file: isip_waf_frontend_review_workflow.py (embedded in WAFctl)
#
# revision history:
# 20261113 (NE): implement frontend candidate revision and review-only release.
#
# purpose:
# Copy only a restricted candidate file inventory, verify isolated test evidence,
# and publish an immutable checksummed review release without affecting services.
#------------------------------------------------------------------------------

# Import standard libraries only.
#
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile

# Print concise failures rather than Python tracebacks.
#
def report_failure(kind, value, traceback):
    print('[FAIL] {}'.format(value), file=sys.stderr)

# Register the command-line error reporter.
#
sys.excepthook = report_failure

# Read the explicit workflow and root.
#
operation, root_name, *args = sys.argv[1:]
root = Path(root_name).resolve()

# Define the known candidate layout.
#
source_parent = root / 'staging' / 'production-cutover'
review_parent = root / 'review-releases'
allowed = ('manifest.json', 'nginx/nginx.conf', 'anubis/anubis.env.template', 'https-hosts.json')
required = allowed[:3]

# Define safe identity patterns; never use unchecked strings in paths.
#
name_pattern = re.compile(r'frontend-candidate-[A-Za-z0-9_-]+\Z')
release_pattern = re.compile(r'release-[A-Za-z0-9_-]+\Z')

# Compute hashes using file contents.
#
def sha(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()

# Require independent regular files and bounded input sizes.
#
def regular(path, maximum=10 * 1024 * 1024):
    if path.is_symlink() or not path.is_file():
        raise ValueError('Missing or symlinked input: {}'.format(path))
    stat = path.stat()
    if stat.st_nlink != 1 or stat.st_size > maximum:
        raise ValueError('Linked or oversized input: {}'.format(path))
    return path

# Ensure none of the candidate directory components is a symlink.
#
def check_directory(path):
    if path.is_symlink() or not path.is_dir():
        raise ValueError('Missing or linked directory: {}'.format(path))

# Make only allowlisted candidate copies, no secrets, runtime state or links.
#
def inputs_for(candidate):
    if not name_pattern.fullmatch(candidate):
        raise ValueError('Invalid frontend candidate identifier')
    check_directory(source_parent)
    base = source_parent / candidate
    check_directory(base)
    result = {}
    for name in allowed:
        path = base / name
        if path.exists() or path.is_symlink():
            regular(path)
            result[name] = path
    for name in required:
        if name not in result:
            raise ValueError('Required candidate input missing: {}'.format(name))
    for sub in ('nginx', 'anubis'):
        check_directory(base / sub)
    data = json.loads(result['manifest.json'].read_text())
    if data.get('schema') != 'isip-waf-production-frontend-candidate-v1':
        raise ValueError('Unexpected frontend candidate manifest schema')
    if data.get('status') != 'non-deployable':
        raise ValueError('Only non-deployable frontend candidates are supported')
    if data.get('named_https_hosts') != 13:
        raise ValueError('Candidate must retain exactly 13 protected hostnames')
    excluded = data.get('waf_scope_exclusions', {}).get('hostnames')
    if sorted(excluded or []) != ['retired.example.test', 'www.retired.example.test']:
        raise ValueError('Sold-domain exclusions changed')
    nginx = result['nginx/nginx.conf'].read_text()
    for sold in excluded:
        if re.search(r'(?<![A-Za-z0-9_-])' + re.escape(sold) + r'(?![A-Za-z0-9_.-])', nginx):
            raise ValueError('Sold hostname referenced by frontend Nginx')
    return result, data

# Publish a completed directory with a single rename, never overwrite.
#
def publish(parent, target, callback):
    if parent.is_symlink():
        raise ValueError('Symlinked output parent')
    if not parent.exists():
        parent.mkdir(mode=0o700)
    check_directory(parent)
    if target.exists() or target.is_symlink():
        raise ValueError('Target already exists: {}'.format(target))
    temp = Path(tempfile.mkdtemp(prefix='.isip-waf-building-', dir=str(parent)))
    try:
        callback(temp)
        if target.exists() or target.is_symlink():
            raise ValueError('Target appeared during build')
        temp.rename(target)
    finally:
        if temp.exists():
            shutil.rmtree(str(temp))

# Copy only files in the candidate allowlist.
#
def copy_inputs(inputs, destination):
    for name, path in inputs.items():
        output = destination / name
        output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        shutil.copyfile(str(path), str(output))

# Compute source hashes, preserving evidence of candidate identity.
#
def hashes(inputs):
    return {name: sha(path) for name, path in sorted(inputs.items())}

# Prevent selecting an output name that already has a special meaning.
#
if operation == 'update':
    if len(args) != 2:
        raise SystemExit('[FAIL] Usage: update <source-candidate> <new-candidate>')
    source, name = args
    if not name_pattern.fullmatch(name) or name == source:
        raise SystemExit('[FAIL] Invalid or identical target candidate')
    if os.geteuid() == 0:
        raise SystemExit('[BLOCKED] Candidate update must be run without sudo')
    inputs, manifest = inputs_for(source)
    target = source_parent / name
    def prepare_update(work):
        copy_inputs(inputs, work)
        record = json.loads((work / 'manifest.json').read_text())
        record['status'] = 'non-deployable'
        record['revision_source'] = source
        record['revision_created_utc'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        record['revision_note'] = 'Untested new draft; inherited evidence is invalid'
        record.pop('backend_checksums_sha256', None)
        blockers = record.setdefault('blockers', [])
        if 'Candidate revision requires new isolated test evidence' not in blockers:
            blockers.append('Candidate revision requires new isolated test evidence')
        (work / 'manifest.json').write_text(json.dumps(record, indent=2, sort_keys=True) + '\n')
        index = {name: sha(work / name) for name in sorted(inputs)}
        (work / 'SHA256SUMS').write_text(''.join('{}  {}\n'.format(digest, key) for key, digest in sorted(index.items())))
    publish(source_parent, target, prepare_update)
    print('[PASS] Created new non-deployable candidate: {}'.format(target))
    print('[BLOCKED] New revision has not passed an approved isolated test adapter')

# Create a separate immutable review artifact without invoking production promote.
#
elif operation == 'promote-review':
    if len(args) != 3:
        raise SystemExit('[FAIL] Usage: promote <frontend-candidate> <release-id> <test-result.json>')
    candidate, release_id, evidence_name = args
    if not release_pattern.fullmatch(release_id):
        raise SystemExit('[FAIL] Invalid review release identifier')
    if os.geteuid() != 0:
        raise SystemExit('[BLOCKED] Private test evidence requires sudo for review promotion')
    if candidate != 'frontend-candidate-0006':
        raise SystemExit('[BLOCKED] Only candidate 0006 has an approved regression adapter')
    inputs, manifest = inputs_for(candidate)
    evidence_path = Path(evidence_name)
    if not evidence_path.is_absolute() or evidence_path.name != 'result.json':
        raise ValueError('Expected absolute test result.json path')
    evidence_dir = evidence_path.parent
    if not re.fullmatch(r'isip-waf-test\.[A-Za-z0-9]+', evidence_dir.name):
        raise ValueError('Evidence must be from a WAFctl private test directory')
    if evidence_dir.parent != Path('/var/tmp'):
        raise ValueError('Evidence must be directly under /var/tmp')
    check_directory(evidence_dir)
    regular(evidence_path, 1024 * 1024)
    log = regular(evidence_dir / 'test.log', 30 * 1024 * 1024)
    evidence = json.loads(evidence_path.read_text())
    if evidence.get('schema') != 'isip-waf-test-evidence-v1' or evidence.get('candidate') != candidate:
        raise ValueError('Unsupported test evidence or candidate mismatch')
    if (evidence.get('outcome') != 'PASS' or evidence.get('suite_exit_code') != 0 or
            evidence.get('production_activation_performed') is not False or
            evidence.get('scope') != 'isolated rehearsal only' or
            evidence.get('test_command') != 'rehearse-lifecycle'):
        raise ValueError('Test evidence is not an approved passing isolated suite')
    if evidence.get('log_file') != 'test.log' or evidence.get('log_sha256') != sha(log):
        raise ValueError('Test log integrity mismatch')
    if evidence.get('candidate_sha256') != {name: sha(inputs[name]) for name in required}:
        raise ValueError('Candidate sources changed since passing test')
    log_data = log.read_text()
    for marker in ('[PASS] 26/26 isolated full-chain vs Apache response comparisons',
                   '[PASS] Private Fail2Ban automatically banned attacker',
                   '[PASS] All five isolated lifecycle regression groups completed',
                   '[PASS] Protected Apache and Fail2Ban PIDs unchanged'):
        if marker not in log_data:
            raise ValueError('Required test log milestone absent: {}'.format(marker))
    target = review_parent / release_id
    def prepare_review(work):
        copy_inputs(inputs, work)
        evidence_out = work / 'evidence'
        evidence_out.mkdir(mode=0o700)
        shutil.copyfile(str(evidence_path), str(evidence_out / 'result.json'))
        shutil.copyfile(str(log), str(evidence_out / 'test.log'))
        included = list(inputs) + ['evidence/result.json', 'evidence/test.log']
        metadata = {
            'schema': 'isip-waf-frontend-review-release-v1',
            'release_id': release_id,
            'candidate': candidate,
            'created_at_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
            'status': 'non-deployable',
            'production_activation_allowed': False,
            'test_scope': 'isolated',
            'files': {name: sha(work / name) for name in sorted(included)},
            'blockers': manifest.get('blockers', []),
            'requirements': [
                'systemd DynamicUser and Unix socket integration',
                'production firewall and Fail2Ban integration',
                'Anubis policy and application-path acceptance',
                'safe shared listener coexistence and sold-site preservation',
                'authorization for production cutover',
            ],
        }
        (work / 'release.json').write_text(json.dumps(metadata, indent=2, sort_keys=True) + '\n')
        included.append('release.json')
        (work / 'SHA256SUMS').write_text(''.join('{}  {}\n'.format(sha(work / name), name) for name in sorted(included)))
        for path in work.rglob('*'):
            if path.is_file():
                path.chmod(0o400)
            elif path.is_dir():
                path.chmod(0o500)
        work.chmod(0o500)
    publish(review_parent, target, prepare_review)
    print('[PASS] Checksummed non-deployable review release: {}'.format(target))
    print('[BLOCKED] No production installation or listener activation performed')

# Independently verify every file listed in the review release.
#
elif operation == 'verify-review':
    if len(args) != 1 or not release_pattern.fullmatch(args[0]):
        raise SystemExit('[FAIL] Usage: verify-review <release-id>')
    target = review_parent / args[0]
    check_directory(review_parent)
    check_directory(target)
    regular(target / 'release.json', 1024 * 1024)
    regular(target / 'SHA256SUMS', 1024 * 1024)
    metadata = json.loads((target / 'release.json').read_text())
    if metadata.get('schema') != 'isip-waf-frontend-review-release-v1' or metadata.get('release_id') != args[0]:
        raise ValueError('Invalid review release identity')
    if metadata.get('status') != 'non-deployable' or metadata.get('production_activation_allowed') is not False:
        raise ValueError('Review release must remain non-deployable')
    # Reject path traversal or arbitrary files even if hashes were rewritten.
    #
    permitted = set(allowed) | {'evidence/result.json', 'evidence/test.log'}
    hashed = metadata.get('files')
    if not isinstance(hashed, dict) or not set(required).issubset(hashed) or set(hashed) - permitted:
        raise ValueError('Review file inventory outside allowlist')
    expected = set(hashed) | {'release.json'}
    discovered = set()
    for path in target.rglob('*'):
        if path.is_symlink():
            raise ValueError('Unexpected linked release entry')
        if path.is_file():
            regular(path)
            discovered.add(path.relative_to(target).as_posix())
        elif not path.is_dir():
            raise ValueError('Unexpected release entry type')
    if discovered != expected | {'SHA256SUMS'}:
        raise ValueError('Unexpected or missing release files')
    index = {}
    for line in (target / 'SHA256SUMS').read_text().splitlines():
        match = re.fullmatch(r'([0-9a-f]{64})  ([A-Za-z0-9_./-]+)', line)
        if not match or match.group(2) in index:
            raise ValueError('Invalid checksum index')
        index[match.group(2)] = match.group(1)
    if set(index) != expected:
        raise ValueError('Review release hash inventory mismatch')
    for name, digest in index.items():
        if sha(regular(target / name)) != digest:
            raise ValueError('Review release checksum mismatch: {}'.format(name))
    if metadata['files'] != {name: index[name] for name in sorted(expected - {'release.json'})}:
        raise ValueError('Review release manifest hashes mismatch')
    print('[PASS] Review release integrity verified: {}'.format(target))
    print('[BLOCKED] Verified review release is not production deployable')

# Reject other operations rather than dispatch anything privileged.
#
else:
    raise SystemExit('[FAIL] Unknown frontend review workflow')

# end of file
PYTHON_WAF_REVIEW_RELEASE
)

# end of file
