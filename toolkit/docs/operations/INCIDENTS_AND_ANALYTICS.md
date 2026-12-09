# Incident history, analytics definitions and historical repair

> Sanitized historical reference. Identifiers and deployment pins are illustrative. Historical verification does not validate this public export. Some referenced private artifacts are intentionally absent.


[Return to the operations index](../AAREADME.operations.md)

## 1. Apache scoreboard exhaustion

The pre-deployment website timeout investigation found repeated Apache
scoreboard exhaustion errors. Apache remained running but was unable to serve
incoming traffic normally. Configuration was checked, the service restarted,
and a successful HTTPS response plus available idle workers verified recovery.

This motivated resource controls, but it does not by itself prove a particular
bot, request or dataset caused all exhaustion. The operational lesson is that
process-active status is weaker than useful application service. Preserve
error timestamps, worker data and traffic evidence before making causal claims.

## 2. First cutover failures and fixes

### Nginx runtime directory

Candidate syntax was valid, but `nginx -t` failed opening
`/run/isip-waf-nginx/nginx.pid` because the runtime directory did not exist.
The dedicated unit declares RuntimeDirectory, but a standalone pre-start
validation can run before systemd creates it. A transient mkdir is not a
persistent deployment strategy. Runtime-directory provisioning must be explicit
where standalone validation requires it.

### Anubis readiness

The first attempt reached a 502 rather than expected challenge 429. Nginx
logged that the Unix socket did not exist. Type=simple service activation did
not mean Anubis had created a usable listener. A readiness wait/probe was added
before making the frontend serve traffic, and adapter scratch recovery tests
passed. Subsequent activation completed.

### Gzip-dependent response

A later attempt expected 429 but got 200 on a protected hostname. Anubis logs
reported a client without gzip support. Adding `--compressed` to challenge
probes corrected this client compatibility issue. It was not evidence to
disable TLS or change expected statuses indiscriminately.

### Apache transition interval

During cutover Apache was observed deactivating and public connections were
refused temporarily. Its configured stop timeout was 90 seconds. Later service
and listener checks plus a committed journal established the completed state.
A browser failure observed mid-transition is different from a persistent
post-commit failure. Read the final transaction result and current sockets.

## 3. Images and automated downloads

Fresh browsers showed missing conference logos. Developer tools established
429 responses with text/html and Anubis cookies for image requests on the WWW
ISIP hostname. Direct Apache returned 301 to the canonical host followed by
200 with correct image MIME. Exact image ALLOW rules, including both hosts,
resolved the tested assets; two more logos were added after further checks.

Later a real homework wget request returned challenge HTML rather than the
text data. Direct origin access was 200, text/plain, 1,276,235 bytes. This proved
that browser verification blocked a legitimate script, rather than a missing
file or corrupt download converter. Exact-file exceptions were recognized as
an impractical long-term response. GET/HEAD access was expanded to the four
academic sections. Full/ranged/resumed tests passed and EEG denial remained.

The lesson is to test actual user workflows early. A challenge-all staging
policy that initializes successfully can still be unsuitable for a research
website serving command-line clients and cross-host assets.

## 4. EEG .htaccess incident

Professor Picone reported that the top-level `.htaccess` in the TUH EEG tree
had disappeared, exposing browsing/downloading without the intended gate.
He restored protection and restricted Natus read permission as a precaution.
He requested termination of active downloads. The operator interrupted public
Nginx connections, checked origin directory/TEST denial, and restored the
frontend. Later external requests also returned 401.

`.htaccess` is Apache per-directory configuration when allowed by the parent
configuration. Its absence can remove rules supplied there, but the resulting
access depends on inherited directives, other authorization and permissions.
It is not universally equivalent to “all files are public.” Do not rely only
on a browser challenge as replacement for dataset authorization.

Observed storage mapping on example-host-4:

| Item | Value |
| --- | --- |
| Client mount | `/srv/www/isip/projects/datasets/data` |
| NFS source | `example-host-2:/mnt/data0/www-data/data` |
| Storage-side EEG path | `/mnt/data0/www-data/data/tuh_eeg` |

The local data3/data4 ZFS datasets on example-host-4 were not the backing snapshots
for that NFS path. Snapshot investigation needs the actual storage host's
dataset mapping and authorized access. Sudo on example-host-4 does not automatically
grant SSH/root rights on example-host-2.

Possible deletion causes include deployment/synchronization mistakes, manual
operations, restore mistakes, software defects or unauthorized access. No
empirical probability or intrusion finding was established. Earlier cron/search
checks were performed on example-host-4 and cannot exclude activity on other hosts.
HTTP requests for `.htaccess` are not proof that clients can delete it; access
logs generally do not identify a filesystem unlink operation.

Snapshots can bound the last snapshot with the file and first without it, not
necessarily the exact deletion time or actor. Because the file was restored,
“newest snapshot where it exists” can identify the restoration period instead
of the pre-deletion state. Record creation times, snapshot coverage, file
metadata/content and restoration context. Storage snapshot access and the
deletion/provenance conclusion remain pending.

## 5. Visitor logging failure

After proxying, Apache normal access logs initially showed loopback. A sample
reported Records=1000, Loopback=1000, DistinctRecordedAddresses=1. AWStats's
visitor/session calculation then collapsed to one for affected days.

The remoteip module was available. A loopback-only trusted-header include was
added and Apache reloaded. Diagnostics showed interpreted client `%a` was
correct while legacy `%h` remained loopback. Three LogFormat definitions in
httpd.conf were changed from `%h` to `%a`, preserving the combined layout.

The public spoof test sent `X-Real-IP: 192.0.2.123` and matching XFF. A marked
request matched one Nginx and one Apache record, their client addresses agreed,
and neither loopback nor the forged test address was recorded. This establishes
the tested public header/logging path, not every possible internal caller.

Historical Apache lines do not acquire real IPs when future logging is fixed.
Likewise, an existing AWStats database does not repair earlier days simply
because the next update reads correct addresses.

## 6. How approximate visitor recovery was performed

The edge log retained client addresses but lacked hostname and shared request
IDs. A read-only audit compared request, status, bytes, referrer and user-agent
fingerprints with edge completion timestamps within roughly -2/+5 seconds of
the origin record. A single candidate IP was a plausible match, not proof of
request identity. Cross-host collisions, cancellations, escaping, compression,
long transfers and timing differences limit the method.

The staged reconstruction substituted candidate addresses only where there
was one candidate IP, retained loopback otherwise, sorted reconstructed lines,
and ran AWStats 7.9 in a private directory. The source log snapshot sizes were
fixed even while files grew. It included October 31 warmup and the preceding
archive to cover early November 1. Production logs were not rewritten.

| Date | Candidate IP substitutions | Unresolved loopback retained |
| --- | ---: | ---: |
| Nov 21 | 4,393 | 249 |
| Nov 22 | 31,307 | 1,118 |
| Nov 23 | 22,277 | 859 |
| Total | 57,977 | 2,226 |

About 96.3% of affected loopback records received single-IP candidates. That
percentage is not a statistical confidence level or a percentage of verified
human visitors. DNS lookup was disabled in staging, and a whole-month rebuild
showed some differences on earlier dates as well.

Private work: `/var/tmp/isip-awstats-stage-lna8i38x`.
Report: `report.json`. Candidate data:
`data/awstats112026.isip-recovery.txt`.

The recovery was much heavier than needed for a three-day reporting objective.
It scanned several GB, exported/matched/sorted records, then spent more than
2,612 seconds in AWStats. The reconstructed log was about 1.90 GiB. Progress
messages measured work, not estimated remaining time. Do not repeat that full
rebuild as a routine repair or nightly task.

## 7. What was actually installed in AWStats

The private reconstructed database was **not** copied wholesale over production.
An attempted private incremental catch-up was interrupted during old-record
search; it did not apply a live database replacement.

Instead, the live November database was backed up, its three daily visit values
were adjusted, monthly TotalVisits was increased correspondingly, and the
position-map byte offsets were recomputed before atomic replacement. The
receipt prevents accidental application of the same repair twice.

| Day | Reviewed baseline | Staged estimate | Applied additive correction |
| --- | ---: | ---: | ---: |
| Nov 21 | 35,423 | 37,218 | +1,795 |
| Nov 22 | 1 | 12,777 | +12,776 |
| Nov 23 | 1 at the earlier database snapshot | 9,732 through reconstruction cutoff | +9,731 to the live value at repair |

Total added to monthly TotalVisits by this procedure: 24,302. November 23
retained newly accumulated live visits, so do not assert its final installed
value was exactly 9,732 without reading the actual receipt/database.
The published graph confirmed Nov 22 at 12,777.

**This is a partial reporting repair.** Per-host histories, TotalUnique and
every other AWStats breakdown were not reconstructed in the installed database.
They may disagree with corrected visit totals. Do not present this as an exact
unique-human count or a fully internally reconciled AWStats rebuild. If full
internal reconstruction becomes a future requirement, plan it separately using
preserved raw evidence and explicit resource/time budgets.

The existing nightly graph generator remains in use. A proposed permanent
graph-offset wrapper was not established as installed: its attempted edit of
the shared scripts directory failed read-only. No cron redirection was recorded.
The installed database repair is what supports graph regeneration.

## 8. Analytics data flow and paths

```mermaid
flowchart TD
    L["Apache access_log"] --> W["AWStats database update"]
    W --> V["Visitor converter and public visits JSON"]
    L --> E["Recent-day extraction and download converter"]
    E --> M["Private monthly download archives"]
    M --> B["Public rolling download JSON"]
```

| Component | Path / schedule |
| --- | --- |
| Visitor generator | `/srv/example-tools/master/admin/scripts/isip_web_gen_visits.sh` |
| Visitor converter inputs | `/usr/share/awstats/wwwroot/cgi-bin/awstats*.research.example.test.txt` |
| November database | `/usr/share/awstats/wwwroot/cgi-bin/awstats112026.research.example.test.txt` |
| Public visitor JSON | `/srv/www/isip/projects/neuronix/analytics/awstats_public/awstats_visits.json` |
| Download generator | `/srv/example-tools/master/admin/scripts/isip_web_gen_downloads.sh` |
| Download converter | `/srv/example-tools/linux_x64/nfc/bin/nedc_bytes_convert` |
| Download history | `/var/lib/neuronix_downloads/awstats_bytes_YYYYMM.json` |
| Public download JSON | `/srv/www/isip/projects/neuronix/analytics/awstats_public/awstats_bytes.json` |
| Root cron graph generation | Both generators observed at 23:59 daily |

The visitor script calls `nedc_awstats_convert -m 100000 -n 30` and redirects
to its public JSON. That script's direct output redirection is not transactional
publication: a converter failure can leave empty/incomplete output. It was not
patched as part of the successful database repair. Atomic visitor publication
is an explicit follow-up, not a completed feature.

The AWStats updater is a distinct job. A malformed-looking entry was observed
in `/etc/crontab` with extra stars and no obvious username. Since the actual
database was updating, no causal conclusion or cron correction was made.
Identify the real updater owner/schedule separately. Do not conflate nightly
graph conversion with AWStats database ingestion.

## 9. Download counting rules

The inspected converter counts a request only when it is GET, status 200/206,
has positive recorded bytes, and the request path (query stripped,
case-insensitive) ends in zip, gz, tgz, tar, bz2, xz, 7z, rar, iso, edf or pdf.
Bot exclusion was disabled. The filter does not use IP for eligibility.

GB is decimal bytes/1e9, rounded to three decimals in JSON. JSON output caps GB
at the configured maximum; the generator supplied 1,500. Counts are request
counts, not distinct completed files, people, sessions or unique datasets.
Resumed/range downloads can contribute multiple successful requests. Other
file extensions such as txt, dat and npy are not included by these rules.
The classifier for traffic limits is deliberately different from this analytics
definition; do not silently equate the two.

The generator extracts recent successful requests from the active Apache log,
uses two update days and a rolling 30-day display, preserves private monthly
archives, and uses a lock/temporary files. Its coverage check avoids replacing
a historical day when the active log begins too late. It does not yet ingest
all rotated log files for a comprehensive retrospective recomputation. Changes
to coverage/date logic and converter definitions must be tested together.

Independent direct counting produced:

| Date | Qualifying requests | GB |
| --- | ---: | ---: |
| Nov 21 | 19,374 | 402.133 |
| Nov 22 | 339 | 6.391 |
| Nov 23 at the supplied count time | 468 | 8.572 |

Nov 22 agreed with the chart's approximately 6.4 GB and 339 requests. The
single-IP problem did not corrupt that definition's totals. WAF challenges,
authentication restoration, traffic restrictions and changed demand could all
reduce actual successful downloads. Failed/challenged attempts are not data
that was successfully transferred and must not be fabricated as downloads.

## 10. Interpreting the charts

AWStats visits are inferred sessions, not verified human identities. Many
small page requests can coexist with little dataset bandwidth. Automated
clients can use exempt routes. The visitor graph's recovery and later changes
also affect interpretation. A higher visit line with a low GB line does not
prove all scraping stopped or the WAF is ineffective.

To investigate causes, compare route/status mix, challenge outcomes, limit
rejections, authentication responses, successful bytes, date coverage and
known policy/access-control changes. Retain uncertainty when logs lack request
IDs/hostnames. Avoid assigning empirical probabilities without evidence.

## 11. Backup and performance lessons

Successful focused analytics backup:
`/var/tmp/isip-analytics-november.5QZDom/state.tar.gz`.
The earlier broad backup was interrupted; do not assume its archive is usable.
Private visitor database repair backups and receipts are listed in the state
inventory. `/var/tmp` may survive a reboot but is not guaranteed off-host backup.

During root-only directory searches, expand wildcards inside the privileged
shell. `sudo ls /root-only-directory/*` can fail because the unprivileged shell
tries expansion first. Example for metadata only:

```bash
sudo bash -c 'ls -lh /var/log/httpd/access_log*'
```

Inspect first/last timestamps rather than assuming a rotated filename's month.
The file named access_log-20261101 contained October through early November 1.
Avoid concurrent expensive scans on the live host and make runtime costs
explicit before another historical analysis.
