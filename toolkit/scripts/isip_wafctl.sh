#!/bin/bash
# Public reference export: identifiers and deployment pins normalized.
#
# file: isip_waf/scripts/isip_wafctl.sh
#
# revision history:
# 20261116 (NE): Consolidate fixed-arity routing and streamline help and listing.
#
# 20261116 (NE): Load utilities at dispatch and defer path setup for help.
#
# 20261113 (NE): Load shell utilities only for commands that use them.
#
# 20261113 (NE): Remove unreachable dispatch branches and unused helper paths.
#
# 20261113 (NE): Stage exact pinned host-migration inputs; leave public listeners unchanged.
# 20261113 (NE): Add durable cutover activation/rollback transaction entrypoints.
#
# 20261113 (NE): Install and verify dedicated WAF units/configs without starting services.
#
# 20261113 (NE): generate checksummed cutover service configuration bundle
# 20261113 (NE): add socket candidate draft and integrity verification
#
# 20261113 (NE): add safe candidate update and review-only release promotion
#
# 20261112 (NE): implement fail-closed test command with evidence report
#
# 20261112 (NE): add consolidated fail-closed isolated lifecycle rehearsal
#
# 20261111 (NE): embedded experiment-01 and HTTPS-stage lifecycle operations
#
# 20261111 (NE): embedded inspection, discovery and status utility
#
# 20261111 (NE): embedded configuration diff utility; retained archival copy
#
# 20261111 (NE): integrated protected recovery preparation, rollback rehearsal,
# and transaction self-tests into the central WAFctl interface
#
# 20261107 (NE): integrated fail-closed activate and rollback preflights
#
# 20261107 (NE): integrated fail-closed release promotion gate
#
# 20261106 (NE): integrated release build and verification commands
#
# 20261106 (NE): integrated read-only production promotion planning
#
# 20261103 (NE): added manifest-only configuration snapshots
# 20261103 (NE): added read-only provisioning plans
# 20261103 (NE): added candidate validation
# 20261103 (NE): added configuration comparison
# 20261103 (NE): added draft candidate cloning
# 20261031 (NE): initial version
#
# This program provides the central command-line interface for
# the ISIP Web Application Firewall management system.
#
# Current operations include environment discovery, inspection,
# status checking, draft cloning, comparison, validation, and
# provisioning-plan generation, and manifest-only snapshots.
#
# Production activation and live rollback remain blocked until the
# service-aware transaction and post-recovery health checks are proven.
# Recovery preparation and isolated rollback rehearsals are supported.
#------------------------------------------------------------------------------

# reject references to unset shell variables
#
set -u

# display the management interface
#
display_help() {
    # Print headings and aligned command rows in their documented order.
    #
    printf -- '\nISIP WAF CONTROL\n'
    printf -- '%s\n' ----------------------------------------
    printf -- 'Environment management and WAF administration\n'
    printf -- '\nAVAILABLE COMMANDS\n'
    printf -- '%s\n' ----------------------------------------
    printf -- '%-29s %s\n' \
        list 'List configured environments' \
        'inspect <env>' 'Display environment configuration' \
        'status <env>' 'Check services and listeners' \
        'clone <source> <name>' 'Create a draft candidate' \
        'diff <source> <name>' 'Compare configuration values' \
        'validate <name>' 'Validate a draft manifest' \
        'plan <name>' 'Preview provisioning requirements' \
        'plan-promotion <cand> <dest>' 'Review production promotion blockers' \
        'snapshot <env>' 'Save a manifest-only snapshot' \
        'release <cand> <id> <ev>' 'Build a non-deployable release' \
        'promote <id> production' 'Verify readiness; fail closed'
    printf -- '%-36s %s\n' \
        'stage-nginx <args>' 'Stage private candidate Nginx configuration' \
        'stage-anubis <args>' 'Stage private candidate Anubis configuration' \
        'recover-crash experiment-01' 'Recover verified experimental processes' \
        'rollback-preflight <id> production' 'Verify checkpoint; never restore'
    printf -- '%-29s %s\n' \
        'preflight experiment-01' 'Inspect staged Nginx and Anubis configuration' \
        'release-inventory <cand>' 'Inspect candidate release inputs' \
        'verify-release <id>' 'Verify release integrity' \
        'checkpoint production' 'Capture protected Apache-only backup' \
        'verify-checkpoint <id>' 'Verify Apache-only checkpoint hashes' \
        'rehearse-checkpoint <id>' 'Verify scratch file reconstruction' \
        'provision <env>' 'Validate experimental deployment' \
        'start <env>' 'Start experimental deployment' \
        'stop <env>' 'Stop experimental deployment' \
        'recover <env>' 'Recover failed experiment' \
        'activate <id> production' 'Check activation gates; no changes' \
        'activate cutover-* production' 'Use guarded live adapter; requires approved migration plan' \
        'rollback <target> production' 'Verify recovery target; fail closed' \
        cutover-transaction-selftest 'Exercise durable transaction/recovery steps' \
        'rollback-targets production' 'Inspect registered recovery targets' \
        'recovery-prepare production' 'Verify live Apache baseline and record evidence' \
        'rollback-rehearsal apache-only' 'Boot recovered Apache on private listeners' \
        transaction-selftest 'Exercise isolated crash-state journal' \
        'rehearse-lifecycle frontend-candidate-0006' 'Test isolated activation and recovery' \
        'test <candidate>' 'Run approved isolated suite; save JSON and log' \
        'update <source> <new>' 'Copy frontend candidate to new draft revision' \
        'promote <cand> <id> <evidence>' 'Build verified non-deployable review release' \
        'verify-review <id>' 'Verify review release hashes and manifest' \
        production-gate 'Inspect prerequisites; never deploy' \
        'stage-socket <source> <new>' 'Create DynamicUser/Unix-socket draft' \
        'verify-socket <candidate>' 'Verify socket draft hashes and scope' \
        'build-cutover <cand> <id>' 'Generate versioned Nginx/Anubis systemd bundle' \
        'install-cutover <id> [--apply]' 'Install dedicated WAF unit/config files, no start' \
        'verify-cutover-install <id>' 'Check installed unit/config integrity' \
        'prepare-host-migration <bundle> <id> <ip>' 'Stage pinned real Apache/Nginx listener replacements' \
        'stage-host-migration <id> [--apply]' 'Stage verified listener inputs under /etc/isip-waf' \
        'verify-host-migration <id>' 'Check staged inputs and Apache original hashes' \
        'classroom <op> [candidate]' 'Apply, status or rollback classroom limits' \
        'policy-show' 'Display installed Anubis policy and fingerprint' \
        'policy-verify' 'Verify Anubis installed inputs against their receipt' \
        'policy-update <file> [--apply]' 'Validate or apply an Anubis policy replacement' \
        'policy-recover' 'Restore an interrupted policy update' \
        'research [inventory] [--json]' 'Inspect traffic research sources' \
        help 'Display available commands'
    printf -- '\nPLANNED CAPABILITIES\n'
    printf -- '%s\n' \
        ---------------------------------------- \
        'live activation, live rollback' \
        ----------------------------------------
}

# display help when no arguments were supplied
#
if [[ $# -eq 0 ]]; then

    # display the command interface
    #
    display_help

    # terminate successfully
    #
    exit 0
fi

# store the requested operation
#
COMMAND="$1"

# process help requests
#
if [[ "$COMMAND" == "help" || "$COMMAND" == "--help" ]]; then

    # reject extra arguments
    #
    if [[ $# -ne 1 ]]; then

        # report incorrect usage
        #
        printf 'error: help does not accept arguments\n' >&2

        # terminate unsuccessfully
        #
        exit 1
    fi

    # display the command interface
    #
    display_help

    # terminate successfully
    #
    exit 0
fi

# locate this program's directory
#
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

# BEGIN ISIP CLASSROOM DISPATCH
# Apply, inspect or restore a separate classroom configuration transaction.
#
if [[ "$COMMAND" == "classroom" ]]; then
    exec python3 "$SCRIPT_DIR/isip_waf_classroom_live.py" "${@:2}"
fi
# END ISIP CLASSROOM DISPATCH


# Delegate traffic research to its independent project directory.
#
if [[ "$COMMAND" == "research" ]]; then
    # Forward the exact argument list and preserve the Research exit status.
    #
    python3 "${SCRIPT_DIR}/../research/cli.py" "${@:2}"
    exit $?
fi

# Experimental recovery uses the embedded shell utility.

# Load shell functions only after a command has selected one.
#
run_shell_utility() {

    # Read the companion file from the resolved scripts directory.
    #
    if ! source "${SCRIPT_DIR}/isip_wafctl_utilities.sh"; then
        printf 'error: unable to load WAFctl shell utilities\n' >&2
        return 1
    fi

    # Invoke the selected function with its original arguments.
    #
    "$@"
}

# Inspect installed policy through the existing Anubis runtime helper.
#
if [[ "$COMMAND" == "policy-show" || "$COMMAND" == "policy-verify" ]]; then
    # Require a precise read-only operation.
    #
    if [[ $# -ne 1 ]]; then
        printf 'error: usage: %s %s\n' "${0##*/}" "$COMMAND" >&2
        exit 1
    fi

    # Forward the operation without reading the signing key into shell variables.
    #
    python3 "${SCRIPT_DIR}/isip_waf_prepare_active_anubis.py" "${COMMAND#policy-}"
    exit $?
fi

# Route policy replacement and interrupted-update recovery to one transaction.
#
if [[ "$COMMAND" == "policy-update" || "$COMMAND" == "policy-recover" ]]; then
    # Keep the supported argument forms explicit.
    #
    if [[ "$COMMAND" == "policy-recover" && $# -eq 1 ]]; then
        python3 "${SCRIPT_DIR}/isip_waf_policy_update.py" recover
        exit $?
    fi
    if [[ "$COMMAND" == "policy-update" && ( $# -eq 2 || ( $# -eq 3 && "$3" == "--apply" ) ) ]]; then
        python3 "${SCRIPT_DIR}/isip_waf_policy_update.py" update "${@:2}"
        exit $?
    fi
    printf 'error: usage: policy-update <file> [--apply] | policy-recover\n' >&2
    exit 1
fi

# Report the installed production services and current web listeners.
#
if [[ "$COMMAND" == "status" && $# -eq 2 && "$2" == "production" ]]; then
    # Preserve inspection failures while allowing every section to be displayed.
    #
    status_result=0
    systemctl show --no-pager \
        --property=Id,LoadState,ActiveState,SubState,MainPID,MemoryCurrent \
        httpd.service isip-waf-nginx.service isip-waf-anubis.service \
        fail2ban.service firewalld.service || status_result=1

    # Include loopback and public web listener ownership.
    #
    ss -ltnp '( sport = :80 or sport = :443 )' || status_result=1

    # Report the configured frontend jail using its actual daemon state.
    #
    fail2ban-client status isip-waf-bytespider || status_result=1
    exit "$status_result"
fi

# Apply the common usage check before loading a fixed-arity handler.
#
run_fixed_shell_utility() {

    # Extract the handler, count, and usage text from the route.
    #
    local handler="$1" count="$2" usage="$3"
    shift 3

    # Report the original command usage if the count differs.
    #
    if [[ $# -ne $count ]]; then
        printf 'error: usage: %s %s\n' "${0##*/}" "$usage" >&2
        return 1
    fi

    # Forward validated arguments without changing their boundaries.
    #
    run_shell_utility "$handler" "$@"
}

# Build the concrete Nginx and Anubis production service configuration files.
# This stage writes only into cutover-bundles and never modifies host services.
#
if [[ "$COMMAND" == "build-cutover" ]]; then
    # Reject ambiguous or incomplete source or release arguments.
    #
    if [[ $# -ne 3 ]]; then
        printf '[FAIL] Usage: build-cutover <candidate> <cutover-id>\n' >&2
        exit 1
    fi

    # Call the checksum-validated service configuration generator.
    #
    python3 "${SCRIPT_DIR}/isip_waf_build_cutover_bundle.py" "$2" "$3"
    exit $?
fi

# Prepare exact Apache loopback and public Nginx binding replacements.
# This operation only creates checksum-pinned staging files, never edits /etc.
#
if [[ "$COMMAND" == "prepare-host-migration" ]]; then
    # Require an exact bundle, new migration identity, and public address.
    #
    if [[ $# -ne 4 ]]; then
        printf '[FAIL] Usage: prepare-host-migration <cutover-id> <migration-id> <public-ip>\n' >&2
        exit 1
    fi

    # Resolve the current host listener configuration without switching it.
    #
    python3 "${SCRIPT_DIR}/isip_waf_prepare_host_migration.py" "$2" "$3" --public-ip "$4"
    exit $?
fi

# Install or verify the new dedicated service files, never touch live listeners.
#
if [[ "$COMMAND" == "install-cutover" || "$COMMAND" == "verify-cutover-install" ]]; then
    # Enforce precise arguments and explicit --apply for host mutations.
    #
    if [[ "$COMMAND" == "install-cutover" ]]; then
        if [[ $# -eq 2 ]]; then
            python3 "${SCRIPT_DIR}/isip_waf_install_cutover.py" install "$2"
            exit $?
        fi
        if [[ $# -eq 3 && "$3" == "--apply" ]]; then
            python3 "${SCRIPT_DIR}/isip_waf_install_cutover.py" install "$2" --apply
            exit $?
        fi
        printf '[FAIL] Usage: install-cutover <bundle-id> [--apply]\n' >&2
        exit 1
    fi
    if [[ $# -ne 2 ]]; then
        printf '[FAIL] Usage: verify-cutover-install <bundle-id>\n' >&2
        exit 1
    fi
    python3 "${SCRIPT_DIR}/isip_waf_install_cutover.py" verify "$2"
    exit $?
fi

# Stage and verify exact checksum-pinned host migration inputs without a service switch.
#
if [[ "$COMMAND" == "stage-host-migration" || "$COMMAND" == "verify-host-migration" ]]; then
    # Require the exact generated migration identifier.
    #
    if [[ "$COMMAND" == "verify-host-migration" && $# -eq 2 ]]; then
        python3 "${SCRIPT_DIR}/isip_waf_install_host_migration.py" verify "$2"
        exit $?
    fi
    if [[ "$COMMAND" == "stage-host-migration" && $# -eq 2 ]]; then
        python3 "${SCRIPT_DIR}/isip_waf_install_host_migration.py" stage "$2"
        exit $?
    fi
    if [[ "$COMMAND" == "stage-host-migration" && $# -eq 3 && "$3" == "--apply" ]]; then
        python3 "${SCRIPT_DIR}/isip_waf_install_host_migration.py" stage "$2" --apply
        exit $?
    fi
    printf '[FAIL] Usage: stage-host-migration <id> [--apply] | verify-host-migration <id>\n' >&2
    exit 2
fi

# Stage and verify a new candidate socket design without host changes.
#
if [[ "$COMMAND" == "stage-socket" || "$COMMAND" == "verify-socket" ]]; then

    # Forward only the explicit operation to the fail-closed helper.
    #
    if [[ "$COMMAND" == "stage-socket" ]]; then
        if [[ $# -ne 3 ]]; then
            printf '[FAIL] Usage: stage-socket <source> <new>\n' >&2
            exit 1
        fi
        python3 "${SCRIPT_DIR}/isip_waf_socket_stage.py" stage "$2" "$3"
        exit $?
    fi

    # Require one candidate for a static verification.
    #
    if [[ $# -ne 2 ]]; then
        printf '[FAIL] Usage: verify-socket <candidate>\n' >&2
        exit 1
    fi
    python3 "${SCRIPT_DIR}/isip_waf_socket_stage.py" verify "$2"
    exit $?
fi

# Create a new draft revision without updating any deployed service.
#
if [[ "$COMMAND" == "update" ]]; then
    if [[ $# -ne 3 ]]; then
        printf '[FAIL] Usage: update <source-candidate> <new-candidate>\n' >&2
        exit 1
    fi
    run_shell_utility wafctl_frontend_review_workflow update "$2" "$3"
    exit $?
fi

# Promote tested candidate content into an explicitly non-deployable review release.
# The legacy promote <release-id> production gate is still dispatched below.
#
if [[ "$COMMAND" == "promote" && $# -eq 4 ]]; then
    run_shell_utility wafctl_frontend_review_workflow promote-review "$2" "$3" "$4"
    exit $?
fi

# Verify a review release without confusing it with legacy deployable release IDs.
#
if [[ "$COMMAND" == "verify-review" ]]; then
    if [[ $# -ne 2 ]]; then
        printf '[FAIL] Usage: verify-review <release-id>\n' >&2
        exit 1
    fi
    run_shell_utility wafctl_frontend_review_workflow verify-review "$2"
    exit $?
fi

# Route only the explicit, evidence-producing candidate test command.
#
if [[ "$COMMAND" == "test" ]]; then

    # Reject missing or extra arguments without changing anything.
    #
    if [[ $# -ne 2 ]]; then
        printf '[FAIL] Usage: test frontend-candidate-0006\n' >&2
        exit 1
    fi

    # Invoke only the approved isolated adapter.
    #
    run_shell_utility wafctl_test_candidate "$2"
    exit $?
fi

# Route only the new, explicitly named isolated lifecycle rehearsal.
#
if [[ "$COMMAND" == "rehearse-lifecycle" ]]; then

    # Reject missing or additional arguments.
    #
    if [[ $# -ne 2 ]]; then
        printf '[FAIL] Usage: rehearse-lifecycle frontend-candidate-0006\n' >&2
        exit 1
    fi

    # Run only the disposable rehearsal; never call production activate/rollback.
    #
    run_shell_utility wafctl_rehearse_lifecycle "$2"
    exit $?
fi

# Prioritize the versioned LIVE cutover adapter over the legacy
# consolidated production preflight dispatcher. No service is changed
# unless the adapter verifies its approved plan and installed artifacts.
#
if [[ "$COMMAND" == "activate" && $# -eq 3 && "$2" == cutover-* ]]; then
    # Refuse any environment other than production.
    #
    if [[ "$3" != "production" || "$EUID" -ne 0 ]]; then
        printf '[BLOCKED] Root and explicit production target required\n' >&2
        exit 2
    fi
    # Use the durable transaction and host adapter.
    #
    python3 "${SCRIPT_DIR}/isip_waf_cutover_transaction.py" activate "$2" "$3"
    exit $?
fi

# Route real Apache-only rollback to the matching recorded live transaction.
#
if [[ "$COMMAND" == "rollback" && $# -eq 3 && "$2" == "apache-only" ]]; then
    # Require explicit production authorization context.
    #
    if [[ "$3" != "production" || "$EUID" -ne 0 ]]; then
        printf '[BLOCKED] Root and explicit production target required\n' >&2
        exit 2
    fi
    # Recover ONLY the active transaction recorded by WAFctl.
    #
    python3 "${SCRIPT_DIR}/isip_waf_cutover_transaction.py" rollback "$2" "$3"
    exit $?
fi

# Dispatch private staging and legacy preflight operations.
#
if [[ "$COMMAND" == "stage-nginx" ]]; then
    run_shell_utility wafctl_stage_nginx "${@:2}"
    exit $?
fi

if [[ "$COMMAND" == "stage-anubis" ]]; then
    run_shell_utility wafctl_stage_anubis "${@:2}"
    exit $?
fi

if [[ "$COMMAND" == "recover-crash" ]]; then
    run_shell_utility wafctl_crash_recover recover "${@:2}"
    exit $?
fi

if [[ "$COMMAND" == "promote" ]]; then
    run_shell_utility wafctl_promote "${@:2}"
    exit $?
fi

if [[ "$COMMAND" == "activate" ]]; then
    run_shell_utility wafctl_activate "${@:2}"
    exit $?
fi

if [[ "$COMMAND" == "rollback-preflight" ]]; then
    run_shell_utility wafctl_rollback_preflight "${@:2}"
    exit $?
fi

# perform experimental preflight checks
#
if [[ "$COMMAND" == "preflight" ]]; then

    # require one experiment name
    #
    if [[ $# -ne 2 ]]; then
        printf 'usage: isip_wafctl.sh preflight experiment-01\n' >&2
        exit 2
    fi

    # invoke the embedded preflight checker
    #
    run_shell_utility wafctl_preflight "$2"

    # preserve the preflight result
    #
    exit $?
fi


# Dispatch the isolated, browser-tested HTTPS staging environment.
# Keep the original experiment-01 and production safety gates unchanged.
if [[ "$COMMAND" == "provision" || "$COMMAND" == "start" ||
      "$COMMAND" == "stop" || "$COMMAND" == "status" ]]; then
    if [[ "${2:-}" == "https-stage" ]]; then
        # Only startup accepts an explicitly selected policy.
        if [[ "$COMMAND" == "start" ]]; then
            [[ $# -eq 2 || $# -eq 3 || $# -eq 4 ]] || {
                printf 'error: usage: %s start https-stage [compatibility|staging] [https-stage-NNNN]\n' "${0##*/}" >&2
                exit 1
            }
        else
            [[ $# -eq 2 ]] || {
                printf 'error: usage: %s %s https-stage\n' "${0##*/}" "$COMMAND" >&2
                exit 1
            }
        fi
        run_shell_utility wafctl_lifecycle "$@"
        exit $?
    fi
fi



# Load only the configuration library for environment discovery.
#
wafctl_list() (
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
    if [[ ! -f "$CONFIG_LIB" || ! -r "$CONFIG_LIB" ||
          -L "$CONFIG_LIB" ]]; then

        # report the missing trusted dependency
        #
        printf 'error: configuration library unavailable\n' >&2

        # terminate unsuccessfully
        #
        exit 1
    fi

    # source the trusted configuration library
    #
    source "$CONFIG_LIB"

    # define the location of the environment manifests
    #
    ENV_DIR="${WAF_ROOT}/config/environments"

    # discover environments containing a matching manifest
    #
    list_environments() {

        # display the environment listing heading
        #
        printf '\nISIP WAF ENVIRONMENTS\n'

        # display the heading separator
        #
        printf '%s\n' '----------------------------------------'

        # inspect each entry in the environment directory
        #
        for directory in "$ENV_DIR"/*; do

            # ignore entries that are not directories
            #
            if [[ ! -d "$directory" ]]; then

                # continue searching for environments
                #
                continue
            fi

            # determine the environment name
            #
            local name="${directory##*/}"

            # reject names containing unsupported characters
            #
            if ! waf_config_valid_name "$name"; then

                # continue searching for environments
                #
                continue
            fi

            # verify that the environment has a manifest
            #
            if [[ -f "$directory/$name.env" ]]; then

                # display the discovered environment
                #
                printf '%s\n' "$name"
            fi
        done
    }

    # verify that the manifest directory is accessible
    #
    if [[ ! -d "$ENV_DIR" || ! -r "$ENV_DIR" ]]; then

        # report that the manifest directory is unavailable
        #
        printf 'error: environment directory unavailable\n' >&2

        # terminate with an error
        #
        exit 1
    fi

    # list the available environments
    #
    list_environments

    # terminate successfully
    #
    exit 0
)

# process environment listing requests
#
if [[ "$COMMAND" == "list" ]]; then

    # require exactly one argument
    #
    if [[ $# -ne 1 ]]; then

        # report incorrect usage
        #
        printf 'error: usage: %s list\n' "${0##*/}" >&2

        # terminate unsuccessfully
        #
        exit 1
    fi

    # list registered environments
    #
    wafctl_list

    # preserve the operation result
    #
    exit $?
fi

# Select the inspect handler.
#
if [[ "$COMMAND" == "inspect" ]]; then
    run_fixed_shell_utility wafctl_inspect 1 'inspect <env>' "${@:2}"
    exit $?
fi

# process experimental lifecycle requests
#
if [[ "$COMMAND" == "provision" ||
      "$COMMAND" == "start" ||
      "$COMMAND" == "stop" ]]; then

    # Require one environment name.
    #
    if [[ $# -ne 2 ]]; then
        printf 'error: usage: %s %s <env>\n' \
            "${0##*/}" "$COMMAND" >&2
        exit 1
    fi

    # Never route production environments to this test module.
    #
    if [[ "$2" != "experiment-01" ]]; then
        printf 'error: lifecycle restricted to experiment-01\n' >&2
        exit 1
    fi

    # Delegate the operation to the tested lifecycle utility.
    #
    run_shell_utility wafctl_lifecycle "$COMMAND" "$2"
    exit $?
fi

# process experimental crash recovery requests
#
if [[ "$COMMAND" == "recover" ]]; then

    # Require the isolated experimental environment.
    #
    if [[ $# -ne 2 || "$2" != "experiment-01" ]]; then
        printf 'error: usage: %s recover experiment-01\n' "${0##*/}" >&2
        exit 1
    fi

    # Delegate to the identity-checked recovery utility.
    #
    run_shell_utility wafctl_crash_recover recover "$2"
    exit $?
fi

# process environment status requests
#
if [[ "$COMMAND" == "status" ]]; then

    # require one environment name
    #
    if [[ $# -ne 2 ]]; then

        # report incorrect usage
        #
        printf 'error: usage: %s status <env>\n' "${0##*/}" >&2

        # terminate unsuccessfully
        #
        exit 1
    fi

    # inspect the environment's running state
    #
    # Route the isolated experiment to lifecycle status.
    #
    if [[ "$2" == "experiment-01" ]]; then
        run_shell_utility wafctl_lifecycle status "$2"
        exit $?
    fi

    # Retain the existing registered-environment status.
    #
    run_shell_utility wafctl_inspect --status "$2"

    # preserve the operation result
    #
    exit $?
fi

# Select the clone handler.
#
if [[ "$COMMAND" == "clone" ]]; then
    run_fixed_shell_utility wafctl_clone 2 'clone <source> <name>' "${@:2}"
    exit $?
fi

# Select the diff handler.
#
if [[ "$COMMAND" == "diff" ]]; then
    run_fixed_shell_utility wafctl_diff 2 'diff <source> <name>' "${@:2}"
    exit $?
fi

# Select the validate handler.
#
if [[ "$COMMAND" == "validate" ]]; then
    run_fixed_shell_utility wafctl_validate 1 'validate <name>' "${@:2}"
    exit $?
fi

# Select the plan handler.
#
if [[ "$COMMAND" == "plan" ]]; then
    run_fixed_shell_utility wafctl_plan 1 'plan <name>' "${@:2}"
    exit $?
fi

# Select the snapshot handler.
#
if [[ "$COMMAND" == "snapshot" ]]; then
    run_fixed_shell_utility wafctl_snapshot 1 'snapshot <env>' "${@:2}"
    exit $?
fi

# Select the plan-promotion handler.
#
if [[ "$COMMAND" == "plan-promotion" ]]; then
    run_fixed_shell_utility wafctl_plan_promotion 2 'plan-promotion <candidate> production' "${@:2}"
    exit $?
fi

# Select the release handler.
#
if [[ "$COMMAND" == "release" ]]; then
    run_fixed_shell_utility wafctl_release_build 3 'release <candidate> <release-id> <evidence>' "${@:2}"
    exit $?
fi

# inspect candidate release artifacts without modifying files
#
if [[ "$COMMAND" == "release-inventory" ]]; then

    # require exactly one candidate name
    #
    if [[ $# -ne 2 ]]; then
        printf 'usage: isip_wafctl.sh release-inventory <candidate>\n' >&2
        exit 1
    fi

    # invoke the embedded read-only inventory
    #
    run_shell_utility wafctl_release_inventory "$2"

    # preserve the inventory exit status
    #
    exit $?
fi

# Select the verify-release handler.
#
if [[ "$COMMAND" == "verify-release" ]]; then
    run_fixed_shell_utility wafctl_release_verify 1 'verify-release <release-id>' "${@:2}"
    exit $?
fi

# Exercise crash-state and compensation behavior using disposable files.
#
if [[ "$COMMAND" == "cutover-transaction-selftest" ]]; then

    # Reject unexpected arguments.
    #
    if [[ $# -ne 1 ]]; then
        printf '[FAIL] Usage: cutover-transaction-selftest\n' >&2
        exit 1
    fi

    # Run only the local transaction fixture.
    #
    python3 "${SCRIPT_DIR}/isip_waf_cutover_transaction.py" selftest
    exit $?
fi

# Verify that a Python helper exists before running it.
# Reuse existing project helpers without introducing another controller.
#
run_python_helper() {

    # Store the helper name, then forward its arguments unchanged.
    #
    local helper="${SCRIPT_DIR}/$1"
    shift

    # Refuse missing or linked helper scripts.
    #
    if [[ ! -f "$helper" || ! -r "$helper" || -L "$helper" ]]; then
        printf '[FAIL] Required helper missing or unsafe: %s\n' "${helper##*/}" >&2
        return 1
    fi

    # Run the helper in the current foreground process tree.
    #
    python3 "$helper" "$@"
}

# Require privileges for protected recovery metadata and service tests.
#
require_recovery_root() {

    # Prevent unprivileged recovery preparation or checkpoint access.
    #
    if [[ "$EUID" -ne 0 ]]; then
        printf '[BLOCKED] This operation requires sudo\n' >&2
        return 2
    fi
}

# Prepare authenticated recovery evidence without changing production.
#
if [[ "$COMMAND" == "recovery-prepare" ]]; then

    # Require an explicitly selected production environment.
    #
    if [[ $# -ne 2 || "$2" != "production" ]]; then
        printf '[FAIL] Usage: recovery-prepare production\n' >&2
        exit 1
    fi

    # Require root for the protected baseline and preparation record.
    #
    require_recovery_root || exit $?

    # Reuse the existing checkpoint and live-drift preparation tool.
    #
    run_python_helper isip_waf_recovery_prepare.py
    exit $?
fi

# Rehearse real checkpoint-derived Apache startup without a cutover.
#
if [[ "$COMMAND" == "rollback-rehearsal" ]]; then

    # Rehearsal only supports the registered Apache-only baseline.
    #
    if [[ $# -ne 2 || "$2" != "apache-only" ]]; then
        printf '[FAIL] Usage: rollback-rehearsal apache-only\n' >&2
        exit 1
    fi

    # Access to the protected checkpoint requires root.
    #
    require_recovery_root || exit $?

    # Run the existing authenticated checkpoint recovery runtime test.
    # This opens temporary loopback ports but never changes public listeners.
    #
    run_python_helper ../tests/isip_waf_checkpoint_runtime_test.py
    exit $?
fi

# Exercise the durable journal's interruption and safety behavior.
#
if [[ "$COMMAND" == "transaction-selftest" ]]; then

    # Reject unexpected arguments and all production paths.
    #
    if [[ $# -ne 1 ]]; then
        printf '[FAIL] Usage: transaction-selftest\n' >&2
        exit 1
    fi

    # Test only the journal's private temporary storage.
    #
    run_python_helper isip_waf_transaction_journal.py selftest
    exit $?
fi

# Evaluate the existing fail-closed production readiness gate.
#
if [[ "$COMMAND" == "production-gate" ]]; then

    # The readiness gate never accepts a deployment authorization flag.
    #
    if [[ $# -ne 1 ]]; then
        printf '[FAIL] Usage: production-gate\n' >&2
        exit 1
    fi

    # The gate must inspect the protected deployment registry.
    #
    require_recovery_root || exit $?

    # Exit status 2 means the known deployment blockers remain in place.
    #
    run_python_helper isip_waf_production_gate.py
    exit $?
fi

# ISIP_WAF_DUAL_ROLLBACK_V1
# Select and verify registered recovery targets without changing production.
#
if [[ "$COMMAND" == "rollback-targets" ]]; then

    # Require an explicit production destination.
    if [[ $# -ne 2 || "$2" != "production" ]]; then
        printf '[FAIL] Usage: rollback-targets production\n' >&2
        exit 1
    fi

    # Require privileged access to the protected deployment registry.
    if [[ "$EUID" -ne 0 ]]; then
        printf '[BLOCKED] Recovery-target inspection requires sudo\n'
        exit 2
    fi

    # Inspect both targets through the registered verifier.
    run_python_helper isip_waf_recovery_targets.py targets
    exit $?
fi

# Route named rollback targets to their protected verification preflights.
#
if [[ "$COMMAND" == "rollback" && $# -ge 2 ]]; then

    # Recognize exactly the two named recovery modes.
    if [[ "$2" == "previous" || "$2" == "apache-only" ]]; then

        # Require a complete, explicit production command.
        if [[ $# -ne 3 || "$3" != "production" ]]; then
            printf '[FAIL] Usage: rollback <previous|apache-only> production\n' >&2
            exit 1
        fi

        # Require privileged access to protected recovery metadata.
        if [[ "$EUID" -ne 0 ]]; then
            printf '[BLOCKED] Recovery planning requires sudo\n'
            exit 2
        fi

        # Display the selected recovery target.
        printf 'ISIP WAF ROLLBACK TARGET: %s\n' "$2"

        # Run the protected, read-only recovery-target verification.
        run_python_helper isip_waf_recovery_targets.py plan "$2"
        plan_status=$?
        if [[ "$plan_status" -ne 0 ]]; then
            exit "$plan_status"
        fi

        # Never claim a rollback occurred from a planning command.
        printf '[BLOCKED] Live systemd rollback transaction not proven or enabled\n'
        printf '[INFO] Production services and listeners unchanged\n'
        exit 2
    fi
fi

# validate production rollback readiness without touching services
#
if [[ "$COMMAND" == "rollback" ]]; then

    # require an explicit checkpoint and production destination
    #
    if [[ $# -ne 3 ]]; then
        # refuse malformed rollback requests
        #
        echo 'usage: isip_wafctl.sh rollback <checkpoint-id> production' >&2
        # return input failure
        #
        exit 1
    fi

    # invoke only the dedicated read-only rollback preflight
    #
    run_shell_utility wafctl_rollback_preflight "$2" "$3"

    # preserve the preflight result
    #
    exit $?
fi

# process protected Apache-only checkpoint operations
#
if [[ "$COMMAND" == "checkpoint" ||
      "$COMMAND" == "verify-checkpoint" ||
      "$COMMAND" == "rehearse-checkpoint" ]]; then

    # require one argument, never infer the target environment
    #
    if [[ $# -ne 2 ]]; then
        echo 'error: checkpoint command requires one argument' >&2
        exit 1
    fi

    # require the production baseline for capture
    #
    if [[ "$COMMAND" == "checkpoint" ]]; then
        if [[ "$2" != "production" ]]; then
            echo 'error: checkpoint capture target must be production' >&2
            exit 1
        fi
        python3 "${SCRIPT_DIR}/isip_waf_checkpoint.py" capture
        exit $?
    fi

    # pass strict identifiers to the verifier
    #
    if [[ "$COMMAND" == "verify-checkpoint" ]]; then
        python3 "${SCRIPT_DIR}/isip_waf_checkpoint.py" verify "$2"
        exit $?
    fi

    # reconstruct files only in private scratch storage
    #
    python3 "${SCRIPT_DIR}/isip_waf_checkpoint.py" rehearse "$2"
    exit $?
fi

# report unsupported commands
#
printf 'error: unknown command: %s\n' "$COMMAND" >&2

# suggest the built-in help command
#
printf 'use: %s help\n' "${0##*/}" >&2

# terminate unsuccessfully
#
exit 1

#
# end of file
