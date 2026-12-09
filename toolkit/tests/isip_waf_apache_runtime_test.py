#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: isip_waf/tests/isip_waf_apache_runtime_test.py
#
# revision history:
# 20261106 (NE): initial isolated Apache HTTP runtime test.
#
# Verify that a non-root Apache instance can serve a static document
# using a private configuration, listener, and runtime directory.
#
# Never modify production Apache services or configuration files.
# Retain diagnostic evidence when the test fails.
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

# define project and test settings
#
ROOT = Path(__file__).resolve().parent.parent
BASE = ROOT / "staging" / "production-cutover"

HOST = "127.0.0.1"
PORT = 18081
MARKER = "ISIP_WAF_APACHE_REHEARSAL_OK"

# define the Apache executable
#
HTTPD = shutil.which("httpd")
CURL = shutil.which("curl")

#------------------------------------------------------------------------------
# report a failure
#

def fail(message):
    print("[FAIL] " + message)
    return 1


#------------------------------------------------------------------------------
# verify prerequisites
#

def preflight():

    # refuse root execution
    #
    if os.geteuid() == 0:
        raise RuntimeError("Run as a non-root user")

    # require Apache and curl
    #
    if not HTTPD or not CURL:
        raise RuntimeError("httpd or curl unavailable")

    # require private staging
    #
    if not BASE.is_dir() or BASE.is_symlink():
        raise RuntimeError("Production-cutover staging unavailable")

    # reject an already occupied TCP listener
    #
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(1)

        if sock.connect_ex((HOST, PORT)) == 0:
            raise RuntimeError("Private Apache port already occupied")


#------------------------------------------------------------------------------
# create an independent Apache configuration
#

def prepare(work):

    # define private directories
    #
    www = work / "htdocs"
    logs = work / "logs"

    # create directories
    #
    www.mkdir(mode=0o700)
    logs.mkdir(mode=0o700)

    # write the static test document
    #
    (www / "index.html").write_text(MARKER + "\n")

    # define the isolated Apache configuration
    #
    config = """
ServerRoot "{root}"
ServerName localhost

Listen {host}:{port}

PidFile "{root}/logs/httpd.pid"
ErrorLog "{root}/logs/error_log"
LogLevel info

LoadModule mpm_event_module /usr/lib64/httpd/modules/mod_mpm_event.so
LoadModule unixd_module /usr/lib64/httpd/modules/mod_unixd.so
LoadModule authz_core_module /usr/lib64/httpd/modules/mod_authz_core.so
LoadModule dir_module /usr/lib64/httpd/modules/mod_dir.so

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
""".format(
        root=work,
        host=HOST,
        port=PORT,
        www=www,
    )

    # save the independent configuration
    #
    path = work / "httpd.conf"
    path.write_text(config)

    return path


#------------------------------------------------------------------------------
# test local HTTP connectivity
#

def request():

    # request the explicit test file rather than a directory
    #
    result = subprocess.run(
        [
            CURL,
            "--silent",
            "--show-error",
            "--noproxy", "*",
            "--connect-timeout", "1",
            "--max-time", "2",
            "http://{}:{}/index.html".format(HOST, PORT),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
    )

    # return the observed request result
    #
    return result


#------------------------------------------------------------------------------
# run the Apache rehearsal
#

def main():

    # check prerequisites before creating files
    #
    preflight()

    # create a unique private test directory
    #
    work = Path(
        tempfile.mkdtemp(
            prefix="apache-runtime.",
            dir=str(BASE),
        )
    )

    # initialize process and test state
    #
    process = None
    log = None
    success = False

    try:

        # prepare the isolated configuration
        #
        config = prepare(work)

        # test Apache syntax without starting services
        #
        check = subprocess.run(
            [HTTPD, "-t", "-f", str(config)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
        )

        if check.returncode != 0:
            print("[FAIL] Apache syntax validation failed")
            print(check.stderr.strip())
            return 1

        print("[PASS] Isolated Apache syntax accepted")

        # create the private startup log
        #
        log = (work / "logs" / "startup.log").open("w")

        # start the private Apache process in its own process group
        #
        process = subprocess.Popen(
            [HTTPD, "-X", "-f", str(config)],
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )

        # attempt a bounded number of HTTP requests
        #
        for attempt in range(30):

            # detect an early Apache process exit
            #
            if process.poll() is not None:
                print(
                    "[FAIL] Apache exited with status {}".format(
                        process.returncode
                    )
                )
                break

            # request the static test document
            #
            response = request()

            # verify the exact expected body
            #
            if (
                response.returncode == 0
                and response.stdout.strip() == MARKER
            ):
                print("[PASS] Private Apache served index.html")
                print("[PASS] Expected response content verified")
                success = True
                break

            # wait briefly before another attempt
            #
            time.sleep(0.2)

        if not success:
            print("[FAIL] Isolated Apache HTTP request failed")

        return 0 if success else 1

    finally:

        # terminate only the process group created for this test
        #
        if process is not None:

            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass

            # wait for controlled shutdown
            #
            try:
                process.wait(timeout=5)

            except subprocess.TimeoutExpired:

                # force termination only of our private process group
                #
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass

                process.wait()

        # close the private startup log
        #
        if log is not None:
            log.close()

        # preserve useful evidence on failure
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

            # remove disposable files after a successful test
            #
            shutil.rmtree(str(work))

            print("[PASS] Isolated test process stopped")
            print("[PASS] Disposable test files removed")

        print("[INFO] Production Apache was not intentionally changed")


#------------------------------------------------------------------------------
# main entry point
#

if __name__ == "__main__":

    try:
        sys.exit(main())

    except (OSError, RuntimeError) as error:
        sys.exit(fail(str(error)))

# end of file
