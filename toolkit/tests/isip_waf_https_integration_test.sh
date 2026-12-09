#!/bin/bash
# Public reference export: identifiers and deployment pins normalized.
#
# file: isip_waf/tests/isip_waf_https_integration_test.sh
#
# revision history:
# 20261104 (NE): isolate experimental PID and Nginx log paths.
# 20261104 (NE): add eight-domain HTTP and HTTPS integration tests.
#
# Test the staged multi-domain Nginx -> Anubis -> Apache firewall.
#
# Generate a private experimental TLS certificate and a test-only
# Nginx configuration. Verify HTTP and HTTPS routing for all eight
# approved hostnames and rejection of unknown hostnames.
#
# Do not modify production configurations or systemd services.
#
#------------------------------------------------------------------------------
# initialize paths and hostnames
#
set -euo pipefail

umask 077

STAGE="${HOME}/isip_waf/staging/experiment-01"

SOURCE_CONF="${STAGE}/nginx.conf"
TEST_CONF="${STAGE}/nginx-https-test.conf"

CERT="${STAGE}/tls-test.crt"
KEY="${STAGE}/tls-test.key"

TEST_PID_FILE="${STAGE}/nginx-https-test.pid"

ANUBIS_ENV="${STAGE}/anubis.env"
ANUBIS_LOG="${STAGE}/anubis-https-test.log"

NGINX_LOG="${STAGE}/nginx-https-test-error.log"
NGINX_ACCESS_LOG="${STAGE}/nginx-https-test-access.log"

NGINX_PID=""
ANUBIS_PID=""

HOSTS=(
    research.example.test
    www.research.example.test
    publisher.example.test
    www.publisher.example.test
    conference.example.test
    www.conference.example.test
    data.example.test
    www.data.example.test
)

#------------------------------------------------------------------------------
# inspect experimental listeners
#
listeners_present() {

    ss -H -lnt \
        '( sport = :8084 or sport = :8445 or sport = :8926 or sport = :9093 )' \
        | grep -q .
}

#------------------------------------------------------------------------------
# stop experimental processes
#
cleanup() {

    local pid

    # Stop only processes started by this test.
    #
    for pid in "$NGINX_PID" "$ANUBIS_PID"; do

        if [[ -n "$pid" ]]; then
            kill -TERM "$pid" 2>/dev/null || true
        fi
    done

    # Wait for our direct child processes to exit.
    #
    for pid in "$NGINX_PID" "$ANUBIS_PID"; do

        if [[ -n "$pid" ]]; then
            wait "$pid" 2>/dev/null || true
        fi
    done

    # Remove only the test-specific PID file, if owned by us.
    #
    if [[ -f "$TEST_PID_FILE" &&
          ! -L "$TEST_PID_FILE" &&
          -O "$TEST_PID_FILE" ]]; then

        rm -f -- "$TEST_PID_FILE"
    fi

    # Report remaining experimental listeners.
    #
    if listeners_present; then

        echo "[WARN] Experimental listeners remain active."
        echo "[WARN] Inspect their owners before taking action."

    else

        echo "[PASS] No experimental listeners remain."
    fi
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

#------------------------------------------------------------------------------
# validate execution environment
#
if [[ "$EUID" -eq 0 ]]; then

    echo "[FAIL] Run this test without root privileges." >&2
    exit 1
fi

# Require the staging directory.
#
if [[ ! -d "$STAGE" || -L "$STAGE" ]]; then

    echo "[FAIL] Invalid staging directory: $STAGE" >&2
    exit 1
fi

# Require existing, regular, non-symlink inputs.
#
for path in "$SOURCE_CONF" "$ANUBIS_ENV"; do

    if [[ ! -f "$path" ||
          -L "$path" ||
          ! -r "$path" ]]; then

        echo "[FAIL] Invalid staging input: $path" >&2
        exit 1
    fi
done

# Refuse already occupied experimental ports.
#
if listeners_present; then

    echo "[FAIL] An experimental port is already occupied." >&2
    exit 1
fi

# Refuse an existing experimental PID file.
#
if [[ -e "$TEST_PID_FILE" || -L "$TEST_PID_FILE" ]]; then

    echo "[FAIL] HTTPS test PID file already exists." >&2
    echo "[INFO] Inspect: $TEST_PID_FILE" >&2

    exit 1
fi

#------------------------------------------------------------------------------
# generate experimental TLS certificate
#
if [[ ! -e "$CERT" &&
      ! -e "$KEY" &&
      ! -L "$CERT" &&
      ! -L "$KEY" ]]; then

    # Generate a self-signed certificate for the eight domains.
    #
    openssl req \
        -x509 \
        -newkey rsa:2048 \
        -sha256 \
        -nodes \
        -days 7 \
        -keyout "$KEY" \
        -out "$CERT" \
        -subj '/CN=research.example.test' \
        -addext 'subjectAltName=DNS:research.example.test,DNS:www.research.example.test,DNS:publisher.example.test,DNS:www.publisher.example.test,DNS:conference.example.test,DNS:www.conference.example.test,DNS:data.example.test,DNS:www.data.example.test' \
        >/dev/null 2>&1

    # Restrict access to experimental TLS material.
    #
    chmod 600 "$CERT" "$KEY"
fi

# Require both certificate files to be valid local files.
#
for path in "$CERT" "$KEY"; do

    if [[ ! -f "$path" ||
          -L "$path" ||
          ! -r "$path" ]]; then

        echo "[FAIL] Invalid experimental TLS file: $path" >&2
        exit 1
    fi
done

#------------------------------------------------------------------------------
# prepare experimental Nginx configuration
#
python3 - \
    "$SOURCE_CONF" \
    "$TEST_CONF" \
    "$CERT" \
    "$KEY" \
    "$STAGE" <<'PY'
#
# Import standard Python modules.
#
from pathlib import Path
import re
import sys

#
# Read command-line paths.
#
source, destination, cert, key, stage = map(
    Path,
    sys.argv[1:]
)

#
# Read the original staged Nginx configuration.
#
original = source.read_text()

#
# Define original TLS paths.
#
old_cert = (
    "/etc/nginx/shadow-multidomain/certs/shadow.crt"
)

old_key = (
    "/etc/nginx/shadow-multidomain/certs/shadow.key"
)

#
# Define isolated experimental TLS paths.
#
new_cert = str(cert)
new_key = str(key)

#
# Define original and experimental PID paths.
#
old_pid = str(stage / "nginx.pid")
new_pid = str(stage / "nginx-https-test.pid")

#
# Define original and experimental error-log paths.
#
old_error = str(stage / "nginx-error.log")
new_error = str(stage / "nginx-https-test-error.log")

#
# Define original and experimental access-log paths.
#
old_access = str(stage / "nginx-access.log")
new_access = str(stage / "nginx-https-test-access.log")

#
# Validate the expected source configuration layout.
#
checks = {
    "certificate references": (
        original.count(old_cert),
        2
    ),
    "private-key references": (
        original.count(old_key),
        2
    ),
    "HTTP listeners": (
        len(
            re.findall(
                r"(?m)^\s*listen\s+127\.0\.0\.1:8084(?:\s|;)",
                original
            )
        ),
        2
    ),
    "HTTPS listeners": (
        len(
            re.findall(
                r"(?m)^\s*listen\s+127\.0\.0\.1:8445(?:\s|;)",
                original
            )
        ),
        2
    ),
    "Anubis upstream references": (
        original.count(
            "proxy_pass http://127.0.0.1:8926;"
        ),
        2
    ),
    "HTTP configuration block": (
        len(
            re.findall(
                r"(?m)^\s*http\s*\{",
                original
            )
        ),
        1
    ),
}

#
# Stop if the staged configuration differs from expectations.
#
for label, (actual, expected) in checks.items():

    if actual != expected:

        raise SystemExit(
            f"[FAIL] Unexpected {label}: "
            f"{actual}, expected {expected}"
        )

#
# Require the original PID directive exactly once.
#
pid_pattern = (
    r"(?m)^([ \t]*)pid[ \t]+"
    + re.escape(old_pid)
    + r";[ \t]*$"
)

#
# Verify the original PID directive.
#
if len(re.findall(pid_pattern, original)) != 1:

    raise SystemExit(
        "[FAIL] Unexpected original PID directive."
    )

#
# Verify the original log paths exist in the source.
#
for old_path in (old_error, old_access):

    if old_path not in original:

        raise SystemExit(
            f"[FAIL] Missing expected log path: {old_path}"
        )

#
# Refuse already defined temporary-path directives.
#
temp_names = (
    "client_body",
    "proxy",
    "fastcgi",
    "uwsgi",
    "scgi",
)

#
# Check that temporary-path directives are not duplicated.
#
for name in temp_names:

    directive = name + "_temp_path"

    if re.search(
        r"(?m)^\s*" + directive + r"\s",
        original
    ):

        raise SystemExit(
            f"[FAIL] Source defines {directive}."
        )

#
# Replace original TLS certificate and key paths.
#
replacement = original.replace(
    old_cert,
    new_cert
)

replacement = replacement.replace(
    old_key,
    new_key
)

#
# Replace the PID directive with an independent test PID.
#
replacement = re.sub(
    pid_pattern,
    lambda match: (
        match.group(1)
        + "pid "
        + new_pid
        + ";"
    ),
    replacement,
    count=1
)

#
# Replace original error-log paths.
#
replacement = replacement.replace(
    old_error,
    new_error
)

#
# Replace original access-log paths.
#
replacement = replacement.replace(
    old_access,
    new_access
)

#
# Prepare private temporary-path directives.
#
temp_directives = "\n".join(
    f"    {name}_temp_path {stage}/tmp/{name};"
    for name in temp_names
)

#
# Add temporary-path directives to the HTTP block.
#
http_pattern = r"(?m)^([ \t]*)http\s*\{"

replacement, count = re.subn(
    http_pattern,
    lambda match: (
        match.group(0)
        + "\n"
        + temp_directives
    ),
    replacement,
    count=1
)

#
# Verify the HTTP block was updated.
#
if count != 1:

    raise SystemExit(
        "[FAIL] Could not inject private temporary paths."
    )

#
# Refuse a symlink as the generated configuration.
#
if destination.is_symlink():

    raise SystemExit(
        "[FAIL] Generated configuration is a symbolic link."
    )

#
# Write the experimental configuration.
#
destination.write_text(replacement)

#
# Restrict access to the generated configuration.
#
destination.chmod(0o600)

#
# end of embedded Python
#
PY

#------------------------------------------------------------------------------
# prepare private Nginx temporary directories
#
mkdir -p "$STAGE/tmp"

chmod 700 "$STAGE/tmp"

# Create separate temporary directories for all Nginx modules.
#
for name in client_body proxy fastcgi uwsgi scgi; do

    mkdir -p "$STAGE/tmp/$name"

    chmod 700 "$STAGE/tmp/$name"
done

#------------------------------------------------------------------------------
# validate Nginx configuration
#
if ! nginx -t \
    -p "$STAGE/" \
    -c "$TEST_CONF" \
    -e "$NGINX_LOG"; then

    echo "[FAIL] HTTPS Nginx configuration validation failed." >&2
    exit 1
fi

echo "[PASS] Eight-domain Nginx configuration validated."

#------------------------------------------------------------------------------
# start experimental Anubis
#
(
    # Export the previously validated staging environment.
    #
    set -a

    source "$ANUBIS_ENV"

    set +a

    # Run Anubis as the current ordinary user.
    #
    exec /usr/bin/anubis

) > "$ANUBIS_LOG" 2>&1 &

ANUBIS_PID=$!

# Wait for the experimental Anubis listener.
#
for ((i = 0; i < 20; i++)); do

    if ! kill -0 "$ANUBIS_PID" 2>/dev/null; then

        echo "[FAIL] Anubis exited during startup." >&2
        exit 1
    fi

    if ss -H -lnt '( sport = :8926 )' | grep -q .; then
        break
    fi

    sleep 0.5
done

# Verify Anubis startup.
#
if ! kill -0 "$ANUBIS_PID" 2>/dev/null ||
   ! ss -H -lnt '( sport = :8926 )' | grep -q .; then

    echo "[FAIL] Anubis did not open port 8926." >&2
    exit 1
fi

echo "[PASS] Experimental Anubis started."

#------------------------------------------------------------------------------
# start experimental Nginx
#
nginx \
    -p "$STAGE/" \
    -c "$TEST_CONF" \
    -e "$NGINX_LOG" \
    -g 'daemon off;' &

NGINX_PID=$!

# Wait for both experimental Nginx listeners.
#
for ((i = 0; i < 20; i++)); do

    if ! kill -0 "$NGINX_PID" 2>/dev/null; then

        echo "[FAIL] Nginx exited during startup." >&2
        exit 1
    fi

    if ss -H -lnt '( sport = :8084 )' | grep -q . &&
       ss -H -lnt '( sport = :8445 )' | grep -q .; then
        break
    fi

    sleep 0.5
done

# Verify Nginx is alive and both listeners are active.
#
if ! kill -0 "$NGINX_PID" 2>/dev/null ||
   ! ss -H -lnt '( sport = :8084 )' | grep -q . ||
   ! ss -H -lnt '( sport = :8445 )' | grep -q .; then

    echo "[FAIL] Nginx did not open both listeners." >&2
    exit 1
fi

echo "[PASS] Experimental Nginx started on HTTP and HTTPS."

#------------------------------------------------------------------------------
# test eight approved hostnames
#
for host in "${HOSTS[@]}"; do

    # Test the experimental HTTP listener.
    #
    http_code=$(curl \
        --noproxy '*' \
        --silent \
        --show-error \
        --max-time 10 \
        --output /dev/null \
        --write-out '%{http_code}' \
        --header "Host: $host" \
        http://127.0.0.1:8084/)

    # Test HTTPS with the experimental certificate.
    #
    https_code=$(curl \
        --noproxy '*' \
        --silent \
        --show-error \
        --max-time 10 \
        --output /dev/null \
        --write-out '%{http_code}' \
        --cacert "$CERT" \
        --resolve "$host:8445:127.0.0.1" \
        "https://$host:8445/")

    # Accept successful responses and redirects.
    #
    if [[ ! "$http_code" =~ ^[23][0-9][0-9]$ ||
          ! "$https_code" =~ ^[23][0-9][0-9]$ ]]; then

        echo "[FAIL] $host HTTP=$http_code HTTPS=$https_code" >&2
        exit 1
    fi

    echo "[PASS] $host HTTP=$http_code HTTPS=$https_code"
done

#------------------------------------------------------------------------------
# test unknown HTTP and HTTPS hostnames
#
for scheme in http https; do

    code=""
    result=0

    # Test the HTTP default server.
    #
    if [[ "$scheme" == "http" ]]; then

        code=$(curl \
            --noproxy '*' \
            --silent \
            --max-time 10 \
            --output /dev/null \
            --write-out '%{http_code}' \
            --header 'Host: unknown.invalid' \
            http://127.0.0.1:8084/) || result=$?

    # Test the HTTPS default server.
    #
    else

        code=$(curl \
            --noproxy '*' \
            --silent \
            --max-time 10 \
            --output /dev/null \
            --write-out '%{http_code}' \
            --cacert "$CERT" \
            --resolve 'research.example.test:8445:127.0.0.1' \
            --header 'Host: unknown.invalid' \
            https://research.example.test:8445/) || result=$?
    fi

    # Nginx return 444 should produce Curl status 52 and HTTP 000.
    #
    if [[ "$result" -ne 52 ||
          "$code" != "000" ]]; then

        echo "[FAIL] Unknown $scheme hostname was not rejected." >&2
        echo "[INFO] Curl status: $result" >&2
        echo "[INFO] HTTP status: $code" >&2

        exit 1
    fi

    echo "[PASS] Unknown $scheme hostname rejected."
done

#------------------------------------------------------------------------------
# report integration results
#
echo ""
echo "ISIP WAF EIGHT-DOMAIN HTTPS INTEGRATION"
echo "----------------------------------------"

echo "[PASS] Experimental Anubis startup"
echo "[PASS] Experimental Nginx HTTP and HTTPS startup"
echo "[PASS] Eight approved HTTP hostnames"
echo "[PASS] Eight approved HTTPS hostnames"
echo "[PASS] Experimental TLS certificate validation"
echo "[PASS] Unknown HTTP hostname rejection"
echo "[PASS] Unknown HTTPS hostname rejection"

echo "[INFO] Experimental process cleanup now running."

#
# end of file
