#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: isip_waf/tests/isip_waf_apache_multidomain_test.py
#
# revision history:
# 20261106 (NE): initial isolated multi-domain Apache HTTPS rehearsal.
#
# Read the real HTTPS virtual-host names and aliases from Backend Draft
# 0002. Construct 15 isolated Apache HTTPS virtual hosts using disposable
# certificates and independent document roots.
#
# Verify hostname-based routing without modifying production Apache,
# opening production private keys, or loading production application code.
#
# Compatible with Python 3.6.
#
#------------------------------------------------------------------------------

# import standard libraries
#
import hashlib
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

# define project paths
#
ROOT = Path(__file__).resolve().parent.parent
BASE = ROOT / "staging" / "production-cutover"
BACKEND = BASE / "draft-0002"
SOURCE = BACKEND / "proposed" / "virtualhost.conf"

# define the isolated Apache listener
#
HOST = "127.0.0.1"
PORT = 18443

# define expected Apache virtual-host inventory
#
EXPECTED_HOSTS = 15

# define installed utilities
#
HTTPD = shutil.which("httpd")
CURL = shutil.which("curl")
OPENSSL = shutil.which("openssl")

# define installed Apache modules
#
MODULE_DIR = Path("/usr/lib64/httpd/modules")

#------------------------------------------------------------------------------
# Report a test failure.
#

def fail(message):

    # Raise a controlled test failure.
    #
    raise RuntimeError(message)


#------------------------------------------------------------------------------
# Calculate a file's SHA-256 fingerprint.
#

def digest(path):

    # Initialize the fingerprint.
    #
    result = hashlib.sha256()

    # Read the selected file in chunks.
    #
    with path.open("rb") as stream:

        for chunk in iter(lambda: stream.read(1048576), b""):
            result.update(chunk)

    # Return the hexadecimal fingerprint.
    #
    return result.hexdigest()


#------------------------------------------------------------------------------
# Verify backend draft integrity before using its configuration.
#

def verify_backend():

    # Require an unprivileged execution context.
    #
    if os.geteuid() == 0:
        fail("Do not run this test as root")

    # Verify the draft directories are present.
    #
    if not BASE.is_dir() or BASE.is_symlink():
        fail("Production-cutover staging unavailable")

    if not BACKEND.is_dir() or BACKEND.is_symlink():
        fail("Backend Draft 0002 unavailable")

    # Verify the required configuration files.
    #
    checksums = BACKEND / "SHA256SUMS"

    if not checksums.is_file() or checksums.is_symlink():
        fail("Backend checksum inventory unavailable")

    if not SOURCE.is_file() or SOURCE.is_symlink():
        fail("Proposed Apache virtual-host configuration unavailable")

    # Require the complete expected checksum inventory.
    #
    expected = {
        "manifest.json",
        "original/httpd.conf",
        "original/ssl.conf",
        "original/virtualhost.conf",
        "proposed/httpd.conf",
        "proposed/ssl.conf",
        "proposed/virtualhost.conf",
    }

    # Parse the existing checksums.
    #
    entries = {}

    for line in checksums.read_text().splitlines():

        match = re.fullmatch(
            r"([0-9a-f]{64})  ([A-Za-z0-9_./-]+)",
            line,
        )

        if match is None:
            fail("Invalid backend checksum inventory")

        fingerprint, name = match.groups()

        if name in entries:
            fail("Duplicate backend checksum entry")

        entries[name] = fingerprint

    # Refuse an incomplete inventory.
    #
    if set(entries) != expected:
        fail("Unexpected backend checksum inventory")

    # Verify every original and proposed artifact.
    #
    for name in sorted(expected):

        path = BACKEND / name

        if not path.is_file() or path.is_symlink():
            fail("Missing or linked backend artifact: " + name)

        if digest(path) != entries[name]:
            fail("Backend fingerprint mismatch: " + name)

    print("[PASS] Backend Draft 0002 integrity verified")


#------------------------------------------------------------------------------
# Inspect execution prerequisites.
#

def preflight():

    # Validate project artifacts.
    #
    verify_backend()

    # Require all command-line dependencies.
    #
    for name, command in (
        ("httpd", HTTPD),
        ("curl", CURL),
        ("openssl", OPENSSL),
    ):

        if not command:
            fail("Required executable unavailable: " + name)

    # Check required Apache modules.
    #
    for name in (
        "mod_mpm_event.so",
        "mod_unixd.so",
        "mod_authz_core.so",
        "mod_ssl.so",
        "mod_socache_shmcb.so",
    ):

        if not (MODULE_DIR / name).is_file():
            fail("Required Apache module unavailable: " + name)

    # Refuse an already-occupied backend port.
    #
    with socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM,
    ) as sock:

        sock.settimeout(1)

        if sock.connect_ex((HOST, PORT)) == 0:
            fail("Private HTTPS backend listener already occupied")

    print("[PASS] Isolated runtime prerequisites verified")


#------------------------------------------------------------------------------
# Discover real HTTPS names and aliases from Apache Backend Draft 0002.
#

def discover_hosts():

    # Read only the proposed virtual-host configuration.
    #
    content = SOURCE.read_text()

    # Remove full-line comments before inspecting virtual hosts.
    #
    active = "\n".join(
        line
        for line in content.splitlines()
        if not line.lstrip().startswith("#")
    )

    # Extract the proposed private HTTPS virtual hosts.
    #
    blocks = re.findall(
        r"<VirtualHost\s+\*:18443\s*>(.*?)</VirtualHost\s*>",
        active,
        flags=re.IGNORECASE | re.DOTALL,
    )

    # Count opening declarations separately.
    #
    declared = len(
        re.findall(
            r"<VirtualHost\s+\*:18443\s*>",
            active,
            flags=re.IGNORECASE,
        )
    )

    # Reject incomplete block extraction.
    #
    if len(blocks) != declared:
        fail("Unable to isolate every private HTTPS virtual host")

    if len(blocks) != EXPECTED_HOSTS:
        fail(
            "Expected {} HTTPS virtual hosts, found {}".format(
                EXPECTED_HOSTS,
                len(blocks),
            )
        )

    # Track discovered primary hostnames.
    #
    hosts = []
    primary_names = set()

    # Extract each original Apache hostname declaration.
    #
    for block in blocks:

        names = re.findall(
            r"^\s*ServerName\s+(\S+)\s*$",
            block,
            flags=re.IGNORECASE | re.MULTILINE,
        )

        # Require one explicit primary hostname.
        #
        if len(names) != 1:
            fail("HTTPS virtual host lacks one explicit ServerName")

        hostname = names[0].lower()

        # Reject unsafe or duplicated primary hostnames.
        #
        if not re.fullmatch(r"[a-z0-9.-]+", hostname):
            fail("Invalid HTTPS hostname: " + hostname)

        if hostname in primary_names:
            fail("Duplicate primary HTTPS hostname: " + hostname)

        # Extract existing ServerAlias declarations.
        #
        aliases = []

        for line in re.findall(
            r"^\s*ServerAlias\s+(.+?)\s*$",
            block,
            flags=re.IGNORECASE | re.MULTILINE,
        ):

            for value in line.split():

                alias = value.lower()

                # Reject wildcard or malformed aliases.
                #
                if not re.fullmatch(r"[a-z0-9.-]+", alias):
                    fail("Unsupported HTTPS alias: " + alias)

                if alias not in aliases:
                    aliases.append(alias)

        # Preserve original block ordering.
        #
        hosts.append({
            "hostname": hostname,
            "aliases": aliases,
        })

        primary_names.add(hostname)

    print(
        "[PASS] Discovered {} real Apache HTTPS virtual hosts".format(
            len(hosts)
        )
    )

    return hosts


#------------------------------------------------------------------------------
# Generate a disposable self-signed TLS certificate.
#

def generate_certificate(work):

    # Define private certificate locations.
    #
    certificate = work / "test.crt"
    key = work / "test.key"

    # Generate disposable TLS credentials.
    #
    result = subprocess.run(
        [
            OPENSSL,
            "req",
            "-x509",
            "-newkey", "rsa:2048",
            "-sha256",
            "-nodes",
            "-days", "1",
            "-subj", "/CN=localhost",
            "-keyout", str(key),
            "-out", str(certificate),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
    )

    # Reject credential generation failures.
    #
    if result.returncode != 0:
        fail("Disposable TLS generation failed")

    # Restrict access to the private key.
    #
    os.chmod(str(key), 0o600)

    print("[PASS] Disposable TLS credentials generated")

    return certificate, key


#------------------------------------------------------------------------------
# Prepare an independent Apache configuration with real hostnames.
#

def prepare(work, hosts, certificate, key):

    # Define local directories.
    #
    logs = work / "logs"
    sites = work / "sites"

    # Create private runtime directories.
    #
    logs.mkdir(mode=0o700)
    sites.mkdir(mode=0o700)

    # Define the minimal Apache configuration.
    #
    lines = [
        'ServerRoot "{}"'.format(work),
        'ServerName localhost',
        'Listen {}:{} https'.format(HOST, PORT),
        'PidFile "{}/httpd.pid"'.format(logs),
        'ErrorLog "{}/error_log"'.format(logs),
        'LogLevel warn',
        '',
        'LoadModule mpm_event_module "{}/mod_mpm_event.so"'.format(MODULE_DIR),
        'LoadModule unixd_module "{}/mod_unixd.so"'.format(MODULE_DIR),
        'LoadModule authz_core_module "{}/mod_authz_core.so"'.format(MODULE_DIR),
        'LoadModule socache_shmcb_module "{}/mod_socache_shmcb.so"'.format(MODULE_DIR),
        'LoadModule ssl_module "{}/mod_ssl.so"'.format(MODULE_DIR),
        '',
        'SSLSessionCache "shmcb:{}/sslcache(512000)"'.format(logs),
        '',
        '<Directory />',
        '    Require all denied',
        '</Directory>',
        '',
    ]

    # Build one independent test document root per Apache virtual host.
    #
    for number, host in enumerate(hosts, 1):

        # Define a unique directory and marker for this host.
        #
        www = sites / "host-{:02d}".format(number)
        www.mkdir(mode=0o700)

        marker = "ISIP_WAF_VHOST_{:02d}_OK".format(number)

        # Write a distinct test document.
        #
        (www / "index.html").write_text(marker + "\n")

        # Record the expected response for later verification.
        #
        host["marker"] = marker

        # Construct a separate HTTPS virtual-host block.
        #
        lines.extend([
            '<Directory "{}">'.format(www),
            '    AllowOverride None',
            '    Require all granted',
            '</Directory>',
            '',
            '<VirtualHost {}:{}>'.format(HOST, PORT),
            '    ServerName {}'.format(host["hostname"]),
        ])

        # Preserve original Apache aliases for routing tests.
        #
        if host["aliases"]:
            lines.append(
                '    ServerAlias {}'.format(
                    " ".join(host["aliases"])
                )
            )

        # Add independent TLS and document-root configuration.
        #
        lines.extend([
            '    SSLEngine on',
            '    SSLCertificateFile "{}"'.format(certificate),
            '    SSLCertificateKeyFile "{}"'.format(key),
            '    DocumentRoot "{}"'.format(www),
            '</VirtualHost>',
            '',
        ])

    # Write the isolated Apache configuration.
    #
    config = work / "httpd.conf"
    config.write_text("\n".join(lines) + "\n")

    print("[PASS] Generated isolated 15-host Apache configuration")

    return config


#------------------------------------------------------------------------------
# Send HTTPS requests using each original hostname as SNI and Host.
#

def verify_requests(process, hosts):

    # Verify each primary hostname.
    #
    for number, host in enumerate(hosts, 1):

        # Construct the hostname-specific loopback request.
        #
        hostname = host["hostname"]

        command = [
            CURL,
            "--silent",
            "--show-error",
            "--insecure",
            "--noproxy", "*",
            "--connect-timeout", "2",
            "--max-time", "5",
            "--resolve", "{}:{}:{}".format(hostname, PORT, HOST),
            "--output", "-",
            "--write-out", "\n%{http_code}",
            "https://{}:{}/index.html".format(hostname, PORT),
        ]

        # Track the latest request failure.
        #
        last_error = ""

        # Allow Apache a short startup interval.
        #
        for attempt in range(20):

            # Refuse unexpected process termination.
            #
            if process.poll() is not None:
                fail("Apache exited before HTTPS routing validation")

            # Send a local HTTPS request.
            #
            response = subprocess.run(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                universal_newlines=True,
            )

            # Separate the response body from the HTTP status.
            #
            body, separator, status = response.stdout.rpartition("\n")

            # Require HTTP 200 and this host's unique marker.
            #
            if (
                response.returncode == 0
                and separator
                and status.strip() == "200"
                and body.strip() == host["marker"]
            ):

                print(
                    "[PASS] HTTPS vhost {:02d}: {}".format(
                        number,
                        hostname,
                    )
                )

                break

            # Retain non-sensitive failure details.
            #
            last_error = (
                response.stderr.strip()
                or "Unexpected response or virtual-host selection"
            )

            time.sleep(0.2)

        else:

            # Report the first failed hostname.
            #
            print("[INFO] Last request error:", last_error[:500])

            fail(
                "HTTPS virtual-host routing failed: {}".format(
                    hostname
                )
            )

    print("[PASS] All primary HTTPS hostnames routed correctly")


#------------------------------------------------------------------------------
# Stop the isolated Apache process group.
#

def stop_process(process):

    # Skip cleanup if Apache was never started.
    #
    if process is None:
        return

    # Signal only the process group created by this test.
    #
    if process.poll() is None:

        try:
            os.killpg(process.pid, signal.SIGTERM)

        except ProcessLookupError:
            pass

    # Wait for clean termination.
    #
    try:
        process.wait(timeout=5)

    except subprocess.TimeoutExpired:

        # Force-stop the isolated process group if needed.
        #
        try:
            os.killpg(process.pid, signal.SIGKILL)

        except ProcessLookupError:
            pass

        process.wait()


#------------------------------------------------------------------------------
# Execute the isolated multi-domain HTTPS rehearsal.
#

def main():

    # Validate project artifacts and runtime prerequisites.
    #
    preflight()

    # Read the actual Apache HTTPS hostname inventory.
    #
    hosts = discover_hosts()

    # Allocate a private test directory.
    #
    work = Path(
        tempfile.mkdtemp(
            prefix="apache-multidomain.",
            dir=str(BASE),
        )
    )

    # Initialize runtime state.
    #
    process = None
    log = None
    success = False

    try:

        # Generate disposable TLS credentials.
        #
        certificate, key = generate_certificate(work)

        # Prepare all 15 independent HTTPS virtual hosts.
        #
        configuration = prepare(
            work,
            hosts,
            certificate,
            key,
        )

        # Validate Apache syntax before startup.
        #
        check = subprocess.run(
            [
                HTTPD,
                "-t",
                "-f", str(configuration),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
        )

        if check.returncode != 0:
            print(check.stderr.strip())

            fail("Isolated multi-domain Apache configuration rejected")

        print("[PASS] Multi-domain Apache syntax accepted")

        # Open a private process log.
        #
        log = (work / "logs" / "startup.log").open("w")

        # Start Apache in its own process session.
        #
        process = subprocess.Popen(
            [
                HTTPD,
                "-X",
                "-f", str(configuration),
            ],
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )

        # Verify every original primary hostname over HTTPS.
        #
        verify_requests(process, hosts)

        # Mark successful validation.
        #
        success = True

    finally:

        # Stop only the test-owned Apache process group.
        #
        stop_process(process)

        # Close the private startup log.
        #
        if log is not None:
            log.close()

        # Preserve diagnostic files if validation failed.
        #
        if not success:

            print("[INFO] Diagnostic directory: {}".format(work))

            for name in ("startup.log", "error_log"):

                path = work / "logs" / name

                if path.is_file():
                    print("[INFO] {}:".format(name))
                    print(
                        path.read_text(
                            errors="replace"
                        )[-3000:]
                    )

        else:

            # Remove disposable configuration and TLS credentials.
            #
            shutil.rmtree(str(work))

            print("[PASS] Isolated Apache stopped")
            print("[PASS] Disposable rehearsal files removed")

        print("[INFO] Production Apache not intentionally modified")

    # Report completion.
    #
    print("[PASS] Multi-domain Apache HTTPS rehearsal completed")

    return 0


#------------------------------------------------------------------------------
# Main entry point.
#

if __name__ == "__main__":

    try:
        sys.exit(main())

    except (OSError, RuntimeError) as error:
        print("[FAIL] {}".format(error))
        sys.exit(1)

# end of file
