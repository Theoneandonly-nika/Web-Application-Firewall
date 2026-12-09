# Operator runbook

> Sanitized historical reference. Identifiers and deployment pins are illustrative. Historical verification does not validate this public export. Some referenced private artifacts are intentionally absent.


> Update: dependent Nginx restoration is now implemented and fixture-tested. See [policy frontend recovery](../AAREADME.policy-frontend.md) for the current behavior; this supersedes older pending/manual-start statements below.

[Return to the operations index](../AAREADME.operations.md)

These are individual procedures, not a script to execute top to bottom.
Work from `/opt/isip-waf` on `example-host-3` unless a different directory is stated.
Select the narrowest operation and record its result.

## 1. Routine health inspection

```bash
cd /opt/isip-waf
sudo systemctl show httpd isip-waf-anubis isip-waf-nginx \
    -p Id -p ActiveState -p SubState
sudo ss -ltnp '( sport = :80 or sport = :443 )'
sudo bash scripts/isip_wafctl.sh classroom status
sudo journalctl -u isip-waf-nginx -u isip-waf-anubis -u httpd \
    -n 80 --no-pager
```

Expected ownership is Nginx on the public IPv4 web address and Apache on
loopback. All three services should be active. Classroom status should show
committed and a matching classroom hash unless a later intended change
superseded it. A passing service check does not establish application behavior.

The absent BioSignal Analytics DocumentRoot warning concerns a sold-domain
configuration. Record it separately; do not alter that domain incidentally.
The existing `status production` route provides broader inspection but may
fail on legacy dependencies or drift. Read the specific failure rather than
assuming that a classroom receipt makes all old verifiers pass.

## 2. Inspect rejection activity without printing requests

```bash
sudo tail -n 20000 /var/log/isip-waf/nginx-error.log |
awk '
/limiting requests/ { rate++ }
/limiting connections/ { connections++ }
END {
    printf "Rate rejections=%d Connection rejections=%d\n", rate, connections
}'
```

This is a sample of log lines, not a specified time interval or count of users.
For comparisons also record timestamps and zone names. Rotation/log levels
affect the sample. Raw errors can contain IPs, data paths and query strings.
Prefer aggregate summaries for shared reports.

## 3. Browser compatibility

Use a fresh private browser session. Visit a protected homepage, allow
JavaScript, complete the challenge, then use an actual course page and inspect
its images. Existing clearance and caches can hide first-visit problems.
Local developer-tools pausing can help inspect presentation; re-enable script
execution to test the actual challenge. Do not change the live difficulty just
to hold a screenshot on screen.

## 4. Full, ranged and resumed download check

On an external client, use a private temporary work directory:

```bash
work=$(mktemp -d)
chmod 700 "$work"
url='https://research.example.test/courses/temple/ece_1111/resources/data/text/data_v00.txt'
wget -O "$work/full.txt" "$url" &&
curl -q --noproxy '*' --connect-timeout 5 --max-time 20 \
    --fail --silent --show-error --range 0-1023 \
    -D "$work/range.headers" -o "$work/resume.txt" "$url" &&
grep -Ei '^HTTP/|^Content-Range:' "$work/range.headers" &&
curl -q --noproxy '*' --connect-timeout 5 --max-time 30 \
    --fail --silent --show-error --continue-at - \
    -o "$work/resume.txt" "$url" &&
cmp "$work/full.txt" "$work/resume.txt" &&
echo '[PASS] Resumed and full files match'
```

The file was 1,276,235 bytes during testing. If instructors replace it, establish
new expected bytes rather than treating that size as permanent. The range
check should return 206 and bytes 0–1023. A final exact comparison establishes
more than a successful HTTP status. Remove temporary files after retaining
the needed evidence. This sample does not prove every dataset/client works.

## 5. Academic access and restricted-data denial

```bash
for path in \
    /publications/_index.shtml \
    /projects/_index.shtml \
    /courses/_index.shtml \
    /patents/_index.shtml \
    /projects/datasets/data/tuh_eeg/ \
    /projects/datasets/data/tuh_eeg/TEST
do
    curl -q --compressed --noproxy '*' \
        --connect-timeout 5 --max-time 15 \
        -sS -o /dev/null -w "$path HTTP=%{http_code}\n" \
        "https://research.example.test$path"
done
```

Established expectations were 200 on the four section pages and 401 on the
two EEG resources without credentials. Check a representative nested restricted
file separately. Directory/TEST denial does not prove every alias, hostname,
dataset and authenticated workflow is correct.

Authenticated checks need an owner-approved account and small test file.
Never paste passwords into command history or publish Authorization headers.
Authenticated end-to-end EEG downloading is not established by these denial
checks and remains a separate acceptance item.

## 6. Distinguish a challenge from another 429

Capture protected-homepage headers/body in owner-only temporary files and
look for `anubis_challenge`. Include `--compressed` in challenge probes.
Earlier Anubis behavior for clients without gzip support produced a misleading
different status. A homepage 429 with challenge HTML is expected for an
uncleared script. A course-file 429 needs policy and rate/connection-zone
investigation. A 429 alone is not proof of an Anubis challenge or an attack.

## 7. Policy updates — intentional live service transition

Start from the installed policy, not an old staging file that lacks later
exceptions. Protect editable copies and preserve rule ordering.

Preview without applying:

```bash
sudo bash scripts/isip_wafctl.sh policy-update /absolute/path/candidate.yaml
```

Preview initializes real Anubis with disposable signing material and isolated
networking. External dependencies need separate staging. An underlying verifier
can print a generic `[BLOCKED] No process test or production authorization
implied` informational line even in successful workflows. Inspect final output
and exit status; do not reinterpret every BLOCKED line as a failed apply.

For an intended update, preserve Nginx's previous active/offline state:

```bash
nginx_was_active=0
sudo systemctl is-active --quiet isip-waf-nginx.service && nginx_was_active=1
result=0
sudo bash scripts/isip_wafctl.sh policy-update \
    /absolute/path/candidate.yaml --apply || result=$?
if [ "$nginx_was_active" -eq 1 ]; then
    sudo systemctl start isip-waf-nginx.service
fi
printf 'Policy update exit status: %s\n' "$result"
sudo systemctl is-active httpd isip-waf-anubis isip-waf-nginx
```

Nginx was observed to stop when the required Anubis service restarted. The
current policy updater does not guarantee restoring Nginx itself. Never start
an intentionally offline WAF without first understanding listener ownership.
A Nginx start failure remains a separate error even if policy apply returned 0.

Policy changes preserve the signing key and retain history in
`/etc/isip-waf/policy-history/`. A failed operation attempts restoration. An
interrupted pending update is recovered with:

```bash
sudo bash scripts/isip_wafctl.sh policy-recover
```

This handles the pending transaction, not arbitrary selection of a completed
history item. Inspect all service states afterward. The policy updater's
200–499 runtime response check is not proof of intended route decisions;
run ALLOW/DENY/CHALLENGE and actual browser/download tests separately.

## 8. Classroom overlay commands

```text
sudo bash scripts/isip_wafctl.sh classroom status
sudo bash scripts/isip_wafctl.sh classroom apply /absolute/path/nginx.candidate.conf
sudo bash scripts/isip_wafctl.sh classroom rollback
```

Only status is a routine inspection. Apply requires a prepared exact candidate
matching the live source. It takes the cutover lock, verifies hashes and scope,
checks services/syntax and ten public baseline contracts, creates recovery
material, journals intent, atomically installs the config, checks syntax again,
and gracefully reloads only the dedicated Nginx unit. Services, public probes
and the final file hash must pass before commit. Apache/Anubis are not restarted.

Failed apply attempts exact recovery plus reload/probes. Failed recovery leaves
`recovery_required`. A kill or power loss can leave a pending phase; inspect
status before rollback. Unrelated current-file drift or a tampered backup is
refused instead of overwritten.

Rollback restores the pre-classroom Nginx config and can restore restrictive
limits. It is not Apache-only rollback. Do not invoke it as a public test.
Do not run policy/classroom/manual configuration changes concurrently; not
every subsystem shares the same transaction lock.

## 9. Neutral Anubis package operations

These commands belong to the extracted neutral release directory, historically
`~/isip-waf-neutral-anubis`, not necessarily the main project scripts directory:

```text
sudo python3 scripts/isip_waf_install_neutral_anubis.py preview
sudo python3 scripts/isip_waf_install_neutral_anubis.py verify
sudo python3 scripts/isip_waf_install_neutral_anubis.py apply
sudo python3 scripts/isip_waf_install_neutral_anubis.py restore
```

Preview/verify differ from apply/restore. Apply and restore transition Anubis
and Nginx and can briefly interrupt traffic. They preserve the packaged binary,
Apache, policy and signing key within their documented scope.
Restore reverses the custom executable override, not the plain CSS or all
later policy/config changes. Original stock catalog text can return.

Upgrading the package does not automatically replace the separate active
custom executable. Preserve patched source, license, generated assets,
toolchain identity, fingerprints and content tests for a deliberate rebuild.

## 10. Full Apache-only rollback — disruptive recovery

Only when reversing the WAF is the intended action:

```bash
cd /opt/isip-waf
sudo bash scripts/isip_wafctl.sh rollback apache-only production
```

The adapter validates historical backups, stops dedicated WAF services,
restores original Apache/Nginx files, restarts Apache and verifies baseline
responses. Confirm Apache owns public ports and both WAF units are inactive.

Those backups predate later overlays and the `%a` log-format correction.
Separate remote-IP includes, custom unit overrides, classroom receipts and
Fail2Ban rules may remain. Recheck logging and trust after rollback. It does
not undo EEG authentication/permissions or every policy file.

If recovery is incomplete, preserve the journal/backups and inspect states.
Do not improvise a start order that puts Apache and Nginx on the same public
ports. Old cutover activation is not a classroom-settings command. Reactivation
after overlays needs explicit reconciliation of approved inputs and recovery.

## 11. Terminating connections during a data incident

During the EEG access incident, a fast TERM to dedicated Nginx followed by stop
interrupted public connections. Origin directory/TEST denial was verified and
Nginx restarted. This was disruptive, specifically authorized incident response.
It is not a routine test or proof that all origin-side jobs and alternate
transfer paths terminated. A graceful reload normally lets existing requests
drain and must not be described as killing downloads.

## 12. Troubleshooting

| Symptom | First evidence | Avoid |
| --- | --- | --- |
| Connection refused | States, listener ownership, journal phase | Repeated blind activation |
| 502 | Upstream readiness/socket permissions/Anubis logs | Assuming rate rejection |
| Homepage 429 | Challenge marker and policy | Calling every 429 an outage |
| Course-file 429 | Policy plus limit-zone logs | User-Agent whitelisting |
| Broken cross-host images | Exact URL, redirects, MIME, fresh browser | Blaming cache without HTTP evidence |
| Visitor count of 1 | Client field/trust/log format | Modifying unrelated download numbers |
| Download GB drop | Successful transfers and route/status mix | Claiming all blocked traffic was malicious |
| Fingerprint mismatch | Owning receipt and known overlays | Rewriting historical approval hashes |
| Missing .htaccess | Authorization and filesystem provenance | Assuming the WAF explains or fixes deletion |
| Private test permission error | Startup log and every temp path | Running it as root to hide isolation errors |

## 13. Record after each change

Record purpose, operator/timezone, exact source and installed hashes, backup
and receipt paths, tests and their limitations, service transitions, public
checks, failure/recovery outcomes and unresolved follow-up. A running process
is one result, not full acceptance.
