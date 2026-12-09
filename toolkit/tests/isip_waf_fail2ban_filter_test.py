#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: tests/isip_waf_fail2ban_filter_test.py
#
# revision history:
# 20261106 (NE): test a proposed Fail2Ban filter without daemon access.
#
# Purpose:
#   Test a proposed WAF security-event filter using synthetic log records.
#   Verify that explicit abuse events match while benign, untrusted,
#   malformed, and attacker-controlled examples do not match.
#
# Safety:
#   - No sudo commands.
#   - No connections to the Fail2Ban administrative socket.
#   - No production log or configuration modifications.
#   - No firewall modifications or actual bans.
#   - All temporary files are automatically removed.
#
# Notes:
#   The event format is hypothetical. Neither Nginx nor Anubis is
#   currently configured to produce these verified-abuse records.
#
#   This test verifies regex behavior only. It does not establish
#   the trustworthiness of a future event producer.
#
#   Compatible with Python 3.6.
#
#------------------------------------------------------------------------------

# import standard libraries
#
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


# define test addresses from documentation-only IP ranges
#
GOOD_1 = "192.0.2.41"
GOOD_2 = "198.51.100.29"
FORGED = "203.0.113.77"


# define the proposed Fail2Ban filter
#
# this is not a production-ready jail configuration
#
FILTER = r"""
# Prototype only. Do not deploy as a production jail.
#
# An actual trusted event producer must first be implemented.
#
[Definition]

failregex = ^\s*wafctl-security event=verified_abuse source=nginx client=<HOST> peer=127\.0\.0\.1 reason=(?:credential_stuffing|rate_limit_evasion)$

ignoreregex =

# end of file
"""


# define positive and negative synthetic security events
#
RECORDS = [

    # positive: explicit credential-stuffing abuse event
    #
    (
        "2026-11-06 12:00:00 "
        "wafctl-security event=verified_abuse source=nginx "
        "client={} peer=127.0.0.1 "
        "reason=credential_stuffing".format(GOOD_1)
    ),

    # positive: explicit rate-limit evasion abuse event
    #
    (
        "2026-11-06 12:00:01 "
        "wafctl-security event=verified_abuse source=nginx "
        "client={} peer=127.0.0.1 "
        "reason=rate_limit_evasion".format(GOOD_2)
    ),

    # negative: an ordinary challenge is not an abuse event
    #
    (
        "2026-11-06 12:00:02 "
        "wafctl-security event=challenge source=nginx "
        "client={} peer=127.0.0.1 "
        "reason=credential_stuffing".format(FORGED)
    ),

    # negative: an ordinary denial is not enough to justify a ban
    #
    (
        "2026-11-06 12:00:03 "
        "wafctl-security event=deny source=nginx "
        "client={} peer=127.0.0.1 "
        "reason=credential_stuffing".format(FORGED)
    ),

    # negative: an untrusted event source
    #
    (
        "2026-11-06 12:00:04 "
        "wafctl-security event=verified_abuse source=untrusted "
        "client={} peer=127.0.0.1 "
        "reason=credential_stuffing".format(FORGED)
    ),

    # negative: unexpected forwarding peer
    #
    (
        "2026-11-06 12:00:05 "
        "wafctl-security event=verified_abuse source=nginx "
        "client={} peer=203.0.113.25 "
        "reason=credential_stuffing".format(FORGED)
    ),

    # negative: a single HTTP 403 is not verified abuse
    #
    (
        "2026-11-06 12:00:06 "
        "wafctl-security event=verified_abuse source=nginx "
        "client={} peer=127.0.0.1 "
        "reason=single_403".format(FORGED)
    ),

    # negative: forged headers inside an ordinary access log
    #
    (
        '2026-11-06 12:00:07 '
        '127.0.0.1 - - "GET /index.html HTTP/1.1" 403 0 '
        '"X-Forwarded-For: {}"'.format(FORGED)
    ),

    # negative: unexpected trailing content
    #
    (
        "2026-11-06 12:00:08 "
        "wafctl-security event=verified_abuse source=nginx "
        "client={} peer=127.0.0.1 "
        "reason=credential_stuffing "
        "extra=attacker_controlled".format(FORGED)
    ),

]


# report an explicit failure
#
def fail(message):

    raise RuntimeError(message)


# execute the offline Fail2Ban regex test
#
def test_filter(work):

    # locate fail2ban-regex
    #
    executable = shutil.which("fail2ban-regex")

    # refuse to claim success if the utility is missing
    #
    if executable is None:

        fail("fail2ban-regex was not found in PATH")

    # define temporary file locations
    #
    filter_file = work / "wafctl-verified-abuse.conf"
    log_file = work / "synthetic-events.log"

    # write the temporary filter
    #
    filter_file.write_text(FILTER)

    # write the synthetic test log
    #
    log_file.write_text("\n".join(RECORDS) + "\n")

    # build the offline regex command
    #
    # -o ip prints matching extracted addresses
    #
    # --usedns no prevents hostname resolution
    #
    command = [
        executable,
        "--usedns",
        "no",
        "-o",
        "ip",
        str(log_file),
        str(filter_file),
    ]

    # execute fail2ban-regex without administrative access
    #
    result = subprocess.run(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
    )

    # reject command failures
    #
    if result.returncode != 0:

        fail(
            "fail2ban-regex exited with status {}\n"
            "stdout:\n{}\n"
            "stderr:\n{}".format(
                result.returncode,
                result.stdout,
                result.stderr,
            )
        )

    # collect extracted addresses
    #
    addresses = [
        line.strip()
        for line in result.stdout.splitlines()
        if line.strip()
    ]

    # define the expected positive matches
    #
    expected = sorted([
        GOOD_1,
        GOOD_2,
    ])

    # compare the actual and expected addresses
    #
    if sorted(addresses) != expected:

        fail(
            "Unexpected regex results.\n"
            "Expected: {}\n"
            "Received: {}\n"
            "stdout:\n{}\n"
            "stderr:\n{}".format(
                expected,
                sorted(addresses),
                result.stdout,
                result.stderr,
            )
        )

    # report verified behavior
    #
    print("[PASS] fail2ban-regex executed successfully")

    print("[PASS] Disposable Fail2Ban filter loaded")

    print("[PASS] Credential-stuffing event matched")

    print("[PASS] Rate-limit evasion event matched")

    print("[PASS] Ordinary challenge did not match")

    print("[PASS] Ordinary denial did not match")

    print("[PASS] Untrusted source did not match")

    print("[PASS] Unexpected forwarding peer did not match")

    print("[PASS] Single HTTP 403 did not match")

    print("[PASS] Forged access-log header did not match")

    print("[PASS] Malformed event did not match")

    print("[PASS] Exactly two expected client addresses extracted")

    print("[INFO] All test records were synthetic")


# execute the test inside a disposable directory
#
def main():

    # display the test banner
    #
    print("====================================================")

    print(" ISIP WAF - OFFLINE FAIL2BAN FILTER REHEARSAL")

    print("====================================================")

    print("[INFO] No sudo, daemon access, firewall changes, or bans")

    # create disposable test files
    #
    with tempfile.TemporaryDirectory(
        prefix="isip-waf-f2b-"
    ) as location:

        # perform offline filter verification
        #
        test_filter(Path(location))

    # confirm temporary directory cleanup
    #
    print("[PASS] Temporary filter and log files removed")

    # report remaining work
    #
    print(
        "[BLOCKED] Trusted abuse-event producer and "
        "production jail integration untested"
    )

    print(
        "[BLOCKED] Backend isolation and actual "
        "Fail2Ban enforcement untested"
    )

    # return successful test status
    #
    return 0


# execute main with explicit failure reporting
#
if __name__ == "__main__":

    try:

        sys.exit(main())

    except Exception as error:

        print(
            "[FAIL] {}".format(error),
            file=sys.stderr,
        )

        sys.exit(1)


# end of file
