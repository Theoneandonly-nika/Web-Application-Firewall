#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: isip_waf/tests/isip_waf_apache_https_test.py
#
# revision history:
# 20261106 (NE): initial isolated Apache HTTP/HTTPS runtime test.
#
# Verify independent Apache HTTP and HTTPS listeners using disposable
# TLS credentials, a private configuration, and private runtime files.
#
# Never access production TLS keys, modify system services, or
# interfere with the existing Apache instance.
#
# Compatible with Python 3.6.
#
#------------------------------------------------------------------------------

# import standard libraries
#
import os
from pathlib import Path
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

# define independent listener settings
#
HOST = "127.0.0.1"
HTTP_PORT = 18081
HTTPS_PORT = 18443

# define expected test content
#
MARKER = "ISIP_WAF_APACHE_HTTPS_REHEARSAL_OK"

# define required commands
#
HTTPD = shutil.which("httpd")
OPENSSL = shutil.which("openssl")
CURL = shutil.which("curl")

# define installed Apache module directory
#
MODULE_DIR = Path("/usr/lib64/httpd/modules")

#------------------------------------------------------------------------------
# report errors
#

def fail(message):

    # report the failure
    #
    print("[FAIL] {}".format(message))

    # terminate unsuccessfully
    #
    raise RuntimeError(message)


#------------------------------------------------------------------------------
# verify the execution environment
#

def preflight():

    # refuse privileged execution
    #
    if os.geteuid() == 0:
        fail("Do not run as root")

    # require all executables
    #
    if not HTTPD or not OPENSSL or not CURL:
        fail("Required program unavailable")

    # require the existing project staging directory
    #
    if not BASE.is_dir() or BASE.is_symlink():
        fail("Production-cutover staging directory unavailable")

    # verify Apache modules needed by this isolated test
    #
    modules = (
        "mod_mpm_event.so",
        "mod_unixd.so",
        "mod_authz_core.so",
        "mod_dir.so",
        "mod_ssl.so",
        "mod_socache_shmcb.so",
    )

    for name in modules:

        # require the installed module
        #
        if not (MODULE_DIR / name).is_file():
            fail("Missing Apache module: {}".format(name))

    # reject occupied private listener ports
    #
    for port in (HTTP_PORT, HTTPS_PORT):

        # inspect the TCP listener
        #
        with socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM,
        ) as sock:

            sock.settimeout(1)

            if sock.connect_ex((HOST, port)) == 0:
                fail("Port already occupied: {}".format(port))

    print("[PASS] Apache rehearsal prerequisites verified")


#------------------------------------------------------------------------------
# create disposable TLS credentials
#

def generate_certificate(work):

    # define certificate locations
    #
    certificate = work / "test.crt"
    private_key = work / "test.key"

    # generate a self-signed certificate
    #
    command = [
        OPENSSL,
        "req",
        "-x509",
        "-newkey", "rsa:2048",
        "-sha256",
        "-nodes",
        "-days", "1",
        "-subj", "/CN=localhost",
        "-keyout", str(private_key),
        "-out", str(certificate),
    ]

    # execute the certificate generator
    #
    result = subprocess.run(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
    )

    # reject certificate generation failures
    #
    if result.returncode != 0:
        fail("Disposable TLS certificate generation failed")

    # protect the temporary private key
    #
    os.chmod(str(private_key), 0o600)

    print("[PASS] Disposable TLS credentials generated")

    # return the certificate paths
    #
    return certificate, private_key


#------------------------------------------------------------------------------
# create private Apache configuration and web content
#

def prepare(work, certificate, private_key):

    # define runtime directories
    #
    www = work / "htdocs"
    logs = work / "logs"

    # create private directories
    #
    www.mkdir(mode=0o700)
    logs.mkdir(mode=0o700)

    # create the expected test page
    #
    (www / "index.html").write_text(MARKER + "\n")

    # construct an independent configuration
    #
    configuration = """
ServerRoot "{root}"
ServerName localhost

Listen {host}:{http_port}
Listen {host}:{https_port} https

PidFile "{root}/logs/httpd.pid"
ErrorLog "{root}/logs/error_log"
LogLevel warn

LoadModule mpm_event_module "{modules}/mod_mpm_event.so"
LoadModule unixd_module "{modules}/mod_unixd.so"
LoadModule authz_core_module "{modules}/mod_authz_core.so"
LoadModule dir_module "{modules}/mod_dir.so"
LoadModule socache_shmcb_module "{modules}/mod_socache_shmcb.so"
LoadModule ssl_module "{modules}/mod_ssl.so"

SSLSessionCache "shmcb:{root}/logs/sslcache(512000)"

DocumentRoot "{www}"
DirectoryIndex index.html

<Directory />
    AllowOverride None
    Require all denied
</Directory>

<Directory "{www}">
    AllowOverride None
    Require all granted
</Directory>

<VirtualHost {host}:{https_port}>
    ServerName localhost

    SSLEngine on
    SSLCertificateFile "{certificate}"
    SSLCertificateKeyFile "{private_key}"

    DocumentRoot "{www}"
</VirtualHost>
""".format(
        root=work,
        host=HOST,
        http_port=HTTP_PORT,
        https_port=HTTPS_PORT,
        modules=MODULE_DIR,
        www=www,
        certificate=certificate,
        private_key=private_key,
    )

    # save the independent Apache configuration
    #
    path = work / "httpd.conf"
    path.write_text(configuration)

    # return its location
    #
    return path


#------------------------------------------------------------------------------
# issue one local HTTP or HTTPS test request
#

def request(port, secure):

    # select the request protocol
    #
    scheme = "https" if secure else "http"

    # construct the local test URL
    #
    url = "{}://{}:{}/index.html".format(
        scheme,
        HOST,
        port,
    )

    # construct the curl command
    #
    command = [
        CURL,
        "--silent",
        "--show-error",
        "--noproxy", "*",
        "--connect-timeout", "1",
        "--max-time", "2",
    ]

    # accept only the disposable self-signed certificate
    # for this isolated test.
    #
    if secure:
        command.append("--insecure")

    # append the target URL
    #
    command.append(url)

    # execute the request
    #
    return subprocess.run(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
    )


#------------------------------------------------------------------------------
# verify that the private Apache listeners serve test content
#

def verify_requests(process):

    # define the required connections
    #
    targets = (
        ("HTTP", HTTP_PORT, False),
        ("HTTPS", HTTPS_PORT, True),
    )

    # test each listener
    #
    for name, port, secure in targets:

        # track whether this listener succeeds
        #
        passed = False
        last_error = ""

        # bound the number of connection attempts
        #
        for attempt in range(30):

            # detect premature Apache process termination
            #
            if process.poll() is not None:
                fail("Apache exited before {} validation".format(name))

            # request the independent test document
            #
            response = request(port, secure)

            # verify the exact expected document
            #
            if (
                response.returncode == 0
                and response.stdout.strip() == MARKER
            ):
                passed = True
                break

            # retain useful non-sensitive diagnostics
            #
            last_error = (
                response.stderr.strip()
                or "Unexpected response content"
            )

            # wait before retrying
            #
            time.sleep(0.2)

        # reject an unresponsive listener
        #
        if not passed:
            print("[INFO] Last {} error: {}".format(
                name,
                last_error[:500],
            ))
            fail("{} request failed".format(name))

        # report successful connectivity
        #
        print("[PASS] Private Apache {} request succeeded".format(name))

    # report full connection success
    #
    print("[PASS] HTTP and HTTPS returned expected test content")


#------------------------------------------------------------------------------
# stop only the Apache process group started by this test
#

def stop_process(process):

    # refuse an uninitialized child process
    #
    if process is None:
        return

    # terminate the isolated process group if still running
    #
    if process.poll() is None:

        try:
            os.killpg(process.pid, signal.SIGTERM)

        except ProcessLookupError:
            pass

    # wait for the child process
    #
    try:
        process.wait(timeout=5)

    except subprocess.TimeoutExpired:

        # force-stop only our own process group
        #
        try:
            os.killpg(process.pid, signal.SIGKILL)

        except ProcessLookupError:
            pass

        process.wait()


#------------------------------------------------------------------------------
# execute the isolated Apache HTTP/HTTPS rehearsal
#

def main():

    # require valid prerequisites
    #
    preflight()

    # create a private working directory
    #
    work = Path(
        tempfile.mkdtemp(
            prefix="apache-https.",
            dir=str(BASE),
        )
    )

    # initialize process and evidence state
    #
    process = None
    log = None
    success = False

    try:

        # generate disposable TLS material
        #
        certificate, private_key = generate_certificate(work)

        # generate the independent Apache configuration
        #
        configuration = prepare(
            work,
            certificate,
            private_key,
        )

        # validate Apache configuration syntax
        #
        check = subprocess.run(
            [HTTPD, "-t", "-f", str(configuration)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
        )

        # refuse syntax failures
        #
        if check.returncode != 0:
            print(check.stderr.strip())
            fail("Apache HTTPS configuration rejected")

        print("[PASS] Apache HTTP/HTTPS syntax accepted")

        # open a private startup log
        #
        log = (work / "logs" / "startup.log").open("w")

        # launch Apache in isolated single-process mode
        #
        process = subprocess.Popen(
            [HTTPD, "-X", "-f", str(configuration)],
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )

        # verify both network paths
        #
        verify_requests(process)

        # mark the rehearsal successful
        #
        success = True

    finally:

        # stop only our own Apache process
        #
        stop_process(process)

        # close the private startup log
        #
        if log is not None:
            log.close()

        # preserve evidence on failure
        #
        if not success:

            print("[INFO] Diagnostic directory: {}".format(work))

            for name in ("startup.log", "error_log"):

                # inspect only our private test logs
                #
                path = work / "logs" / name

                if path.is_file():
                    print("[INFO] {}:".format(name))

                    print(
                        path.read_text(
                            errors="replace"
                        )[-3000:]
                    )

        else:

            # remove disposable test credentials and configuration
            #
            shutil.rmtree(str(work))

            print("[PASS] Isolated Apache process stopped")
            print("[PASS] Disposable test files removed")

        # preserve production status
        #
        print("[INFO] Production Apache not intentionally modified")

    # report successful completion
    #
    print("[PASS] Independent Apache HTTP/HTTPS rehearsal completed")

    return 0


#------------------------------------------------------------------------------
# main entry point
#

if __name__ == "__main__":

    try:
        sys.exit(main())

    except (OSError, RuntimeError) as error:
        print("[FAIL] {}".format(error))
        sys.exit(1)

# end of file
