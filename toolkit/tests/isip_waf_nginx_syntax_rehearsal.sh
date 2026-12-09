#!/bin/bash
# Public reference export: identifiers and deployment pins normalized.
#
# file: isip_waf/tests/isip_waf_nginx_syntax_rehearsal.sh
#
# revision history:
# 20261106 (NE): initial isolated multi-domain Nginx syntax rehearsal.
#
# Validate the generated Nginx frontend using disposable TLS credentials.
#
# Never read production TLS keys, modify generated release drafts,
# bind network listeners, or change production services.
#
#------------------------------------------------------------------------------

# Enable strict shell execution and private permissions.
#
set -euo pipefail
umask 077

# Resolve project paths.
#
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

# Identify the immutable source draft.
#
FRONT="${ROOT}/staging/production-cutover/frontend-draft-0002"
SOURCE="${FRONT}/nginx/nginx.conf"

# Initialize the private working directory.
#
TEST_DIR=""

#------------------------------------------------------------------------------
# Report errors.
#

fail() {

    # Print the error and exit.
    #
    printf '[FAIL] %s\n' "$*" >&2
    exit 1
}

#------------------------------------------------------------------------------
# Remove disposable rehearsal credentials and configuration.
#

cleanup() {

    # Only remove a temporary directory created by this execution.
    #
    if [[ -n "$TEST_DIR" &&
          -d "$TEST_DIR" &&
          ! -L "$TEST_DIR" &&
          "$TEST_DIR" == "${ROOT}/staging/production-cutover/nginx-syntax."* ]]; then

        # Delete the temporary certificate, key and generated configuration.
        #
        rm -rf -- "$TEST_DIR"
    fi
}

# Register cleanup.
#
trap cleanup EXIT

#------------------------------------------------------------------------------
# Verify execution prerequisites.
#

# Require an unprivileged user.
#
[[ "$EUID" -ne 0 ]] ||
    fail 'Do not run this rehearsal as root.'

# Require the original frontend draft.
#
[[ -d "$FRONT" && ! -L "$FRONT" ]] ||
    fail 'Frontend draft unavailable.'

# Require a regular source configuration file.
#
[[ -f "$SOURCE" && ! -L "$SOURCE" ]] ||
    fail 'Nginx configuration unavailable.'

# Check required programs.
#
for command_name in nginx openssl python3 sha256sum mktemp; do

    # Refuse missing dependencies.
    #
    command -v "$command_name" >/dev/null ||
        fail "Required program unavailable: ${command_name}"

done

#------------------------------------------------------------------------------
# Verify the immutable frontend draft.
#

printf '\n=== FRONTEND DRAFT INTEGRITY ===\n'

# Validate all four previously generated frontend artifacts.
#
(
    cd -- "$FRONT"

    sha256sum -c SHA256SUMS

) || fail 'Frontend draft integrity verification failed.'

#------------------------------------------------------------------------------
# Create disposable TLS credentials.
#

printf '\n=== DISPOSABLE TLS CREDENTIALS ===\n'

# Allocate a private working directory.
#
TEST_DIR="$(mktemp -d \
    "${ROOT}/staging/production-cutover/nginx-syntax.XXXXXXXX")" ||
    fail 'Unable to allocate rehearsal directory.'

# Create a short-lived self-signed certificate.
#
openssl req \
    -x509 \
    -newkey rsa:2048 \
    -sha256 \
    -nodes \
    -days 1 \
    -subj '/CN=localhost' \
    -keyout "${TEST_DIR}/test.key" \
    -out "${TEST_DIR}/test.crt" \
    >/dev/null 2>&1 ||
    fail 'Unable to create disposable TLS credentials.'

# Restrict the disposable private key.
#
chmod 600 "${TEST_DIR}/test.key"

# Report successful credential generation.
#
printf '[PASS] Disposable certificate and key generated.\n'

#------------------------------------------------------------------------------
# Generate a temporary, unprivileged Nginx configuration.
#

printf '\n=== ISOLATED NGINX CONFIGURATION ===\n'

# Supply the source and target locations to Python.
#
WAF_SOURCE="$SOURCE" WAF_TEST_DIR="$TEST_DIR" python3 - <<'PY'
#!/usr/bin/env python3
#
# Generate a private test copy of the Nginx frontend.
#
# Python 3.6-compatible implementation.
#------------------------------------------------------------------------------

# import standard libraries
#
import os
from pathlib import Path
import re
import sys

# define source and destination paths
#
source = Path(os.environ["WAF_SOURCE"])
test_dir = Path(os.environ["WAF_TEST_DIR"])
destination = test_dir / "nginx.conf"

# read only the generated Nginx draft
#
content = source.read_text()

#------------------------------------------------------------------------------
# Replace a directive by its complete line.
#

def replace_directive(text, directive, replacement, expected):

    # Match the specified directive at the start of a line.
    #
    pattern = (
        r"^[ \t]*"
        + re.escape(directive)
        + r"[ \t]+[^;\r\n]*;[ \t]*$"
    )

    # Replace matching lines without changing other directives.
    #
    updated, count = re.subn(
        pattern,
        lambda match: replacement,
        text,
        flags=re.MULTILINE,
    )

    # Refuse unexpected configuration structure.
    #
    if count != expected:
        raise RuntimeError(
            "{}: expected {}, found {}".format(
                directive,
                expected,
                count,
            )
        )

    return updated


#------------------------------------------------------------------------------
# Replace every production certificate reference with a test certificate.
#

content = replace_directive(
    content,
    "ssl_certificate",
    "        ssl_certificate {};".format(test_dir / "test.crt"),
    15,
)

#------------------------------------------------------------------------------
# Replace every production private-key reference with a disposable key.
#

content = replace_directive(
    content,
    "ssl_certificate_key",
    "        ssl_certificate_key {};".format(test_dir / "test.key"),
    15,
)

#------------------------------------------------------------------------------
# Redirect the Nginx PID and logs into the temporary directory.
#

content = replace_directive(
    content,
    "pid",
    "pid {};".format(test_dir / "nginx.pid"),
    1,
)

# Redirect the error log.
#
content = replace_directive(
    content,
    "error_log",
    "error_log {} warn;".format(test_dir / "error.log"),
    1,
)

# Redirect the access log.
#
content = replace_directive(
    content,
    "access_log",
    "access_log {};".format(test_dir / "access.log"),
    1,
)

#------------------------------------------------------------------------------
#------------------------------------------------------------------------------
# Redirect Nginx runtime temporary directories into private staging.
#

# Define the temporary directory classes used by Nginx.
#
temporary_names = (
    "client_body",
    "proxy",
    "fastcgi",
    "uwsgi",
    "scgi",
)

# Refuse existing temp-path overrides to avoid duplicate directives.
#
for name in temporary_names:
    directive = name + "_temp_path"

    if re.search(
        r"^\s*" + directive + r"\s+",
        content,
        flags=re.MULTILINE,
    ):
        raise RuntimeError(
            "Unexpected existing temporary-path directive: " + directive
        )

# Create private runtime directories before validating configuration.
#
temporary_directives = []

for name in temporary_names:
    directory = test_dir / ("tmp_" + name)
    directory.mkdir(mode=0o700)

    temporary_directives.append(
        "    {}_temp_path {};".format(name, directory)
    )

# Inject temporary paths into the existing Nginx http context.
#
content, count = re.subn(
    r"^(\s*http\s*\{)[ \t]*$",
    lambda match: (
        match.group(1)
        + "\n"
        + "\n".join(temporary_directives)
    ),
    content,
    count=1,
    flags=re.MULTILINE,
)

# Refuse unexpected configuration structure.
#
if count != 1:
    raise RuntimeError("Expected one Nginx http context")

print("[PASS] Nginx temporary directories redirected")

# Publish only the isolated test configuration.
#

# Write the temporary configuration with private permissions.
#
destination.write_text(content)
os.chmod(str(destination), 0o600)

# Report the substitution inventory.
#
print("[PASS] 15 certificate references substituted")
print("[PASS] 15 private-key references substituted")
print("[PASS] PID path redirected")
print("[PASS] Error log redirected")
print("[PASS] Access log redirected")
print("[PASS] Original frontend configuration preserved")

# end of file
PY

#------------------------------------------------------------------------------
# Run the real Nginx configuration syntax test.
#

printf '\n=== NGINX SYNTAX TEST ===\n'

# Validate the temporary configuration without starting Nginx.
#
nginx \
    -t \
    -e "${TEST_DIR}/bootstrap.log" \
    -p "${TEST_DIR}/" \
    -c "${TEST_DIR}/nginx.conf" ||
    fail 'Nginx rejected the isolated configuration.'

#------------------------------------------------------------------------------
# Report the result and remaining limitations.
#

printf '\n[PASS] Generated multi-domain Nginx syntax rehearsal succeeded.\n'
printf '[PASS] Original frontend draft remains unchanged.\n'
printf '[INFO] Disposable TLS credentials removed during cleanup.\n'
printf '[BLOCKED] Production TLS permissions and hostname coverage unverified.\n'
printf '[BLOCKED] Apache backend and Anubis runtime remain untested.\n'
printf '[BLOCKED] Production activation is not authorized by this test.\n'

# end of file
