# Deployed state, files, receipts and ownership

> Sanitized historical reference. Identifiers and deployment pins are illustrative. Historical verification does not validate this public export. Some referenced private artifacts are intentionally absent.


[Return to the operations index](../AAREADME.operations.md)

## 1. Platform and component versions

| Component | Last established value | Qualification |
| --- | --- | --- |
| Production host | `example-host-3`, Rocky Linux 8.10 | Server output and operating history |
| Nginx | 1.24.0, distribution AppStream | Confirm package before upgrade |
| Apache | 2.4.37 previously recorded; event MPM and http2 modules observed | Runtime build/package release should be refreshed |
| Anubis package | `anubis-1.28.2-1.x86_64` | Supplied rpm query |
| Running custom build | `v1.28.2-isip-neutral-en1` | Neutral installer verification passed |
| AWStats | 7.9, build 20230108 | Supplied `awstats.pl -version` |
| Host Python used in operations | Python 3.6 | Helpers deliberately use compatible syntax |
| TLS library previously recorded | OpenSSL 1.1.1k FIPS | Not a current vulnerability assessment |

`httpd -M` showed event MPM, http2 and proxy_http2. No explicit ServerLimit,
ThreadsPerChild, MaxRequestWorkers or related settings were found by the
provided grep in the selected `.conf` trees. This is **not** evidence of a
particular measured worker capacity; includes, defaults and effective runtime
need deliberate inspection if capacity is being changed.

## 2. Authoritative installed paths

| Path | Purpose |
| --- | --- |
| `/etc/isip-waf/nginx.conf` | Active dedicated frontend; includes classroom/presentation changes |
| `/etc/isip-waf/nginx.next.conf` | Historical staged listener input used by the cutover adapter |
| `/etc/isip-waf/anubis.env` | Sensitive runtime settings; do not publish contents |
| `/etc/isip-waf/anubis-policy.yaml` | Installed access/challenge policy |
| `/etc/isip-waf/anubis-runtime-receipt.json` | Anubis input/runtime preparation receipt |
| `/etc/isip-waf/install-receipt.json` | Original installed-bundle inventory |
| `/etc/isip-waf/live-cutover-plan.json` | Approved installed migration plan |
| `/etc/isip-waf/host-migration-stage-receipt.json` | Staged-input fingerprints |
| `/etc/isip-waf/approvals/ISIP-WAF-20261116.json` | Original separate approval evidence |
| `/etc/httpd/conf/httpd.conf` | Apache main config, including corrected log formats |
| `/etc/httpd/conf.d/ssl.conf` | Apache TLS listener configuration |
| `/etc/httpd/conf.d/virtualhost.conf` | Origin document roots/virtual hosts |
| `/etc/httpd/conf.d/zz-isip-waf-client-ip.conf` | Permanent loopback trust for the client-IP header |
| `/etc/systemd/system/isip-waf-nginx.service` | Dedicated Nginx unit |
| `/etc/systemd/system/isip-waf-anubis.service` | Dedicated Anubis unit |
| `/etc/systemd/system/isip-waf-anubis.service.d/10-isip-signing.conf` | Signing-key staging helper override |
| `/etc/systemd/system/isip-waf-anubis.service.d/20-isip-neutral-text.conf` | Custom executable / forced-English override |

The project working tree is editable source and tooling. Canonical installed
configuration under `/etc` is live state. A working draft is not automatically
installed. Conversely, editing `/etc` outside a managed operation may leave the
project and its receipts stale. Keep secrets/logs as real protected paths,
not symlinks into an editable checkout.

## 3. Runtime and logs

| Path | Purpose |
| --- | --- |
| `/run/isip-waf-nginx/nginx.pid` | Dedicated Nginx PID file |
| `/run/isip-waf-anubis/anubis.sock` | Private frontend-to-Anubis socket |
| `/run/isip-waf-anubis/policy.yaml` | Runtime-staged policy path used by update checks |
| `/var/log/isip-waf/nginx-access.log` | Edge requests; observed default combined format |
| `/var/log/isip-waf/nginx-error.log` | Proxy errors and budget rejection evidence |
| `/var/log/httpd/access_log` | Active origin combined log used by analytics |
| `/var/log/httpd/access_log-YYYYMM01` | Historical rotated files; suffix marks rotation, not necessarily contained month |
| `/var/log/httpd/isip-ip-diagnostic.log` | Temporary client-IP diagnostic log; cleanup not confirmed |

An earlier diagnostic configuration `zz-isip-ip-diagnostic.conf` added a
conditional GlobalLog for marked test requests. Its removal was not recorded.
Do not confuse it with the permanent `zz-isip-waf-client-ip.conf`. Inspect and
remove only the temporary diagnostic once an intentional cleanup is scheduled.

The current edge combined log lacks hostname and a shared request ID. That
limited historical correlation. Preserve the existing Apache combined field
order until analytics parsers are updated in the same change.

## 4. Recovery and change records

| Record | Owner of the change / recovery scope |
| --- | --- |
| `/var/lib/isip-waf/live-cutover/current.json` | Original listener/config cutover and Apache-only recovery |
| `/var/lib/isip-waf/live-cutover/backup-*` | Attempt-specific verified Apache/Nginx originals |
| `/etc/isip-waf/policy-update-pending.json` | Interrupted policy update state |
| `/etc/isip-waf/policy-history/` | Completed policy backups/history |
| `/var/lib/isip-waf/plain-page/receipt.json` | Separate presentation overlay record |
| `/var/lib/isip-waf/neutral-anubis/receipt.json` | Separate custom binary/service-override record |
| `/var/lib/isip-waf/client-ip-backups/` | Apache log-format backup material |
| `/var/lib/isip-waf/visitor-db-repair-20261121-23.json` | Approximate AWStats daily/monthly visit repair receipt |
| `/var/lib/isip-waf/visitor-db-backups/` | Pre-repair AWStats database backup |
| `/var/lib/isip-waf/classroom-live/current.json` | Most recent classroom transaction and status |
| `/var/lib/isip-waf/classroom-live/change-*` | Classroom exact source config and plan snapshots |

Original cutover backups are not a current snapshot of every subsequent
overlay, Apache log-format edit, authentication rule, cron job or firewall jail.
Do not treat one recovery directory as a complete machine backup.

## 5. Exact classroom change evidence

Candidate:
`/var/lib/isip-waf/classroom-v1-1umk4kxq/nginx.candidate.conf`

Plan:
`/var/lib/isip-waf/classroom-v1-1umk4kxq/plan.json`

Committed backup:
`/var/lib/isip-waf/classroom-live/change-ne4peg79/nginx.before.conf`

Dispatcher backup:
`/home/example-user/isip_waf/scripts/isip_wafctl.sh.before-classroom-20261126T025252909515Z`

Confirmed output:

```text
[PASS] Classroom configuration activated with dedicated Nginx reload
Phase: committed
Matches classroom config: True
Matches previous config: False
```

The receipt stores actual hashes. This documentation intentionally does not
invent their values or substitute a package checksum for the installed hash.
The read-only `classroom status` command compares the current installed file
with those recorded values (the helper requires sudo for protected state).

## 6. Neutral binary provenance

| Item | Recorded value |
| --- | --- |
| Installed custom executable | `/usr/local/libexec/isip-waf/anubis-neutral-1.28.2` |
| Source revision | `a1384fbf42e331652b6f5cc89fdbcdc255d25b8e` |
| Version | `v1.28.2-isip-neutral-en1` |
| Toolchain | Go 1.27.3; CGO disabled; GOAMD64=v1 |
| Custom binary SHA-256 in release manifest | `c3b20fb5359f1db871bd2bb42beffcd410522febc52b853287116c915f65e301` |
| Preserved stock binary SHA-256 in manifest | `1c006a6c1b9dd364df66e5a55c8a9eea4413f071726e41416a2de582e88710f4` |

These are artifact manifest fingerprints, not a newly captured live inventory.
The release retains source, assets, license, content tests and recovery tests.
A package upgrade does not automatically update the separate override binary.

## 7. Domain inventory and exclusions

The historical thirteen protected names were publisher.example.test,
www.research.example.test, research.example.test, www.publisher.example.test,
conference.example.test, images.example.test, www.conference.example.test,
www.images.example.test, www.git.example.test, git.example.test,
data.example.test, www.data.example.test and admin.example.test.

BioSignal Analytics domains were excluded from the cutover target inventory
and reported as sold. Biofilm Image Library domains were later also identified
by the operator as sold and excluded from the compatibility sweep, while their
existing frontend blocks remained. Do not silently delete those blocks, manage
their DNS, or modify destination servers as part of classroom work. Domain
ownership and current routing need a separate inventory decision.

GitLab's observed 503 predated the WAF. PMA's observed 401 is an authentication
contract, not necessarily an outage. A blanket “all hosts must return 200” check
would misclassify these situations.

## 8. Freshness checks to perform on the server

Use current runtime state for decisions, not this snapshot alone:

```bash
cd /opt/isip-waf
sudo systemctl show httpd isip-waf-anubis isip-waf-nginx \
    -p Id -p ActiveState -p SubState
sudo ss -ltnp '( sport = :80 or sport = :443 )'
sudo bash scripts/isip_wafctl.sh classroom status
```

When collecting evidence for another person, record timestamps, host, command,
exit status and interpretation. Do not publish raw environment files, signing
keys, credentials, private data URLs or unredacted client access logs.
