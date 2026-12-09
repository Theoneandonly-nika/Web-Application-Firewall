#!/bin/bash
# Public reference export: identifiers and deployment pins normalized.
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

# Identify the deployed helper directory.
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

# Identify the WAFctl project root.
WAF_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

# Identify the existing checksummed release verifier.
VERIFY_SCRIPT="${SCRIPT_DIR}/isip_waf_release_verify.sh"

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
if [[ ! -f "$VERIFY_SCRIPT" || ! -r "$VERIFY_SCRIPT" || -L "$VERIFY_SCRIPT" ]]; then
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
if ! bash "$VERIFY_SCRIPT" "$RELEASE_ID"; then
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

# end of file
