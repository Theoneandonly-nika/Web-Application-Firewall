# ISIP WAF operations runbook

> Sanitized historical reference. Identifiers and deployment pins are illustrative. Historical verification does not validate this public export. Some referenced private artifacts are intentionally absent.


Run project commands from `~/isip_waf` on `example-host-3`. Commands marked
`sudo` require an operator account with the corresponding host privileges.

## Deployment at a glance

| Layer | Cutover configuration |
|---|---|
| Public HTTP | Nginx on `198.51.100.11:80`. The 13 protected names redirect to HTTPS with `308`. Other HTTP names receive `404`. |
| Public HTTPS | Nginx on `198.51.100.11:443`. Protected names use their staged certificates. Unknown TLS names are rejected. |
| Bot policy | `isip-waf-anubis.service`, running as a systemd dynamic user. Nginx reaches `/run/isip-waf-anubis/anubis.sock` through the `nginx` group and socket mode `0660`. |
| Origin | `httpd.service` on `127.0.0.1:80` and `127.0.0.1:443`. Anubis verifies Apache's TLS identity. |
| Edge banning | Fail2Ban jail `isip-waf-bytespider` watches `/var/log/isip-waf/nginx-access.log`. It matches Bytespider in the User-Agent field. The host IPv4 rule test passed for TCP 80 and 443 in firewalld's `trusted` zone. |

Both BioSignal Analytics names resolved to `198.51.100.12` during preparation.
Their DNS, destination servers, certificates, and Apache vhost files are outside
the change. Requests deliberately sent to `198.51.100.11` under either excluded
name receive the default Nginx behavior after the switch.

## Preflight and activation

The approved change is `ISIP-WAF-20261116`, bundle `cutover-0008`, migration
`host-migration-0008`. Joseph Picone approved the November 16 cutover. Nika
Erkomaishvili is the operator. Use the WAFctl version selected for the change.

Verify the staged replacements, installed Anubis inputs, and active plan.

```bash
cd ~/isip_waf
sudo python3 scripts/isip_waf_install_host_migration.py verify host-migration-0008
sudo python3 scripts/isip_waf_prepare_active_anubis.py verify
sudo python3 scripts/isip_waf_live_adapter.py check cutover-0008
```

The final check should print `[PASS] Pinned live migration plan and installed bundle verified`.
Resolve any `[BLOCKED]` or `[FAIL]` before switching traffic. The approval date
is an operator restriction. Running the adapter's check does not enforce the
calendar window.

On **Monday, November 16, 2026**, at the approved cutover time, run:

```bash
cd ~/isip_waf &&
sudo python3 scripts/isip_waf_live_adapter.py check cutover-0008 &&
sudo bash scripts/isip_wafctl.sh activate cutover-0008 production
```

The adapter checks the live Apache baseline, saves and verifies recovery
copies, moves Apache to loopback, and starts Anubis and Nginx. It commits the
transaction after the public HTTPS probes match the plan. An activation error
after live changes starts automatic recovery. Read the final result before
retrying or invoking rollback.

## Verify the public result

```bash
sudo ss -ltnp '( sport = :80 or sport = :443 )'
sudo systemctl show -p Id -p ActiveState httpd isip-waf-anubis isip-waf-nginx
sudo fail2ban-client status isip-waf-bytespider
```

- Confirm Nginx owns the public IPv4 listeners and Apache owns only the two
  loopback listeners. Confirm the three services are active.
- From a browser, follow an HTTP redirect, complete the Anubis challenge,
  and verify the expected application response. Verify application workflows
  such as download and authenticated access where applicable.
- Compare all 13 protected names with the approved plan. The unauthenticated
  HTTPS probe expects `429` for the tested Anubis challenge. That status does
  not establish origin health or successful browser challenge completion.
- Plain `git.example.test` returned `503` before cutover. Track that as an
  existing application issue. PMA returned `401`; verify its authorized
  login workflow separately.
- Check the edge access log and jail status if host enforcement needs review.
  The manual host ban/unban check established rule changes in firewalld.
  The earlier disposable rehearsal established packet blocking in isolation.

## Roll back to Apache-only

If the live cutover needs reversal, use the recorded transaction:

```bash
cd ~/isip_waf
sudo bash scripts/isip_wafctl.sh rollback apache-only production
```

The adapter verifies the backups, stops the dedicated WAF units, restores the
original Apache and Nginx configs, restarts Apache, and rechecks the protected
Apache baselines. Confirm Apache owns the public listeners again and both
dedicated WAF units are inactive. The separate WAF Fail2Ban jail is outside the
adapter's rollback and may remain loaded.

If activation reports `RECOVERY INCOMPLETE` or rollback reports that recovery
requires intervention, retain the journal and backup directory. Review the
recorded phase, service logs, and current listener ownership before acting.

## Files and diagnostics

| Path | Role |
|---|---|
| `/etc/isip-waf/live-cutover-plan.json` | Approved input read by the adapter. Holds baseline and post-switch expectations. |
| `/etc/isip-waf/approvals/ISIP-WAF-20261116.json` | Approval record for the change and bundle |
| `/etc/isip-waf/host-migration-stage-receipt.json` | Checksums of staged inputs |
| `/etc/isip-waf/nginx.next.conf` | Staged input from which the adapter renders the final frontend |
| `/etc/isip-waf/nginx.conf` | Active dedicated Nginx configuration |
| `/etc/isip-waf/anubis.env` | Installed Anubis runtime settings |
| `/var/lib/isip-waf/live-cutover/current.json` | Live transaction journal. Recovery copies are stored alongside it in attempt-specific directories. |
| `cutover-0008.review.json` | Project-side review draft. The adapter reads the installed plan above. |

```bash
sudo journalctl -u isip-waf-anubis -u isip-waf-nginx -u httpd -n 80 --no-pager
sudo tail -n 50 /var/log/isip-waf/nginx-error.log
```

For rebuilds, consult WAFctl help for `build-cutover`, `install-cutover`,
`prepare-host-migration`, `stage-host-migration`, and their verification
commands. Installation and staging prepare files. Activation owns the live
listener switch. Rehearse the exact changed inputs and review the new hashes
before replacing an approved plan.
