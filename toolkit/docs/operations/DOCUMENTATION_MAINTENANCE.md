# Keeping this documentation accurate

> Sanitized historical reference. Identifiers and deployment pins are illustrative. Historical verification does not validate this public export. Some referenced private artifacts are intentionally absent.


[Return to the operations index](../AAREADME.operations.md)

## 1. Source and freshness

This release was prepared from the operator's supplied command output, inspected
local copies of the relevant helper/release sources, the earlier November 19
command reference, and confirmed browser/download results. No direct SSH audit
of example-host-3 was performed by the documentation authoring environment.

The documents are an engineering handover baseline, not a claim to have freshly
enumerated every repository file, cron source, application, permission or host.
Retain that distinction when reporting to faculty. Historical plans with
“NOT DEPLOYABLE,” “activation blocked,” or old staging descriptions can remain
in artifacts even after a later approved live operation. Do not erase history;
explain it and point to current receipts.

## 2. Refresh with bounded read-only observations

On example-host-3, capture output privately and record the host/timezone. Useful
individual observations include:

```bash
date -Is
hostname
rpm -q nginx httpd anubis
sudo /usr/sbin/httpd -M 2>/dev/null
sudo systemctl show httpd isip-waf-anubis isip-waf-nginx \
    -p Id -p ActiveState -p SubState
sudo ss -ltnp '( sport = :80 or sport = :443 )'
sudo bash scripts/isip_wafctl.sh classroom status
sudo sha256sum /etc/isip-waf/nginx.conf /etc/isip-waf/anubis-policy.yaml
```

Review effective units/drop-ins and runtime executable identity privately when
refreshing binary/service documentation. Never collect all environment variables,
signing keys, auth files or credentials into a shared report. Hashing a known
configuration is useful provenance but does not validate its security semantics.

Enumerate maintained docs/source entrypoints without following unrelated trees:

```bash
cd /opt/isip-waf
find docs scripts tests -type f -print
bash scripts/isip_wafctl.sh help
```

Ripgrep was not installed on the server; find/grep are available fallbacks.
Do not install a package just to generate documentation. Avoid large recursive
searches over dataset mounts or multi-GB log scans for routine doc refresh.

Keep raw inventory private until reviewed. The documentation package contains
public addresses, paths, component versions and protected backup locations,
but no signing-key or password contents. It is an internal operations manual,
not automatically a public web page or repository publication.

## 3. Update rules

For each change update the relevant architecture/state/runbook/test entries and
append an evidence record. Record an explicit outcome rather than overwriting
“pending” text with a vague success. A new receipt path/hash, successful command,
expected public behavior and remaining limitations should be discoverable.

Do not replace a historical evidence value with an estimate without labeling it.
Keep raw timestamps and timezone context; November host EST timestamps can be
the following date in UTC. Do not compare daily charts grouped under different
timezones without conversion. “Visits,” “unique visitors,” “requests,” and GB
are distinct measures and must not be interchanged in prose or graphs.

Use the change-record template in the handover chapter. Keep editable source
and documentation under the project's version-control workflow. Do not stage
secrets, runtime state or raw private logs in a broad `git add .` operation.

## 4. Installing this documentation release

The archive contains documentation only. It adds `docs/AAREADME.operations.md`
and `docs/operations/`. It does not replace the existing classroom AAREADMEs,
README, helper scripts or live files. Initial installation should refuse existing
same-named files rather than silently overwrite local edits:

```bash
cd /opt/isip-waf
tar --keep-old-files -xzf ~/isip-waf-operations-documentation-v1.tar.gz
```

Run as the ordinary project owner, not with sudo. If same-named files exist,
review the differences or back them up intentionally before an update. No
service command, policy apply, database rewrite, or daemon reload is required.
An extraction failure may have created some new documentation files; it cannot
be treated as atomic installation. Inspect before retrying.

`docs/operations/SHA256SUMS` inventories the documentation files in this release.
Verify from the project root with:

```bash
sha256sum -c docs/operations/SHA256SUMS
```

The inventory is a transfer-integrity record, not an approval for any operational
command printed in the manual. After intentional local documentation edits,
the release checksums naturally differ. Record a new documentation version
instead of claiming edited files still match the original release.

## 5. Review checklist

- Can a new operator identify the actual request path and trust boundary?
- Are current and historical policies separated?
- Are all privileged commands labeled by effect and recovery scope?
- Are service readiness and user compatibility both documented?
- Can actual candidate, backup and receipt paths be found?
- Does the analytics chapter explain the partial recovery honestly?
- Are sold domains and unrelated storage systems kept outside scope?
- Are credential/privacy limits clear?
- Are failure outcomes and incomplete work visible?
- Do code, help, tests and documentation describe the same active design?

## 6. Suggested faculty briefing

The WAF is operating with a private Apache origin and separate challenge/traffic
protection layers. Script access and download integrity were verified on the
academic sections; EEG directory/TEST authentication denial remains. Client-IP
logging was corrected and affected daily visitor totals were approximately
repaired. Shared-IP classroom limits passed a private 60-client workload and
were deployed with pre/post public checks and a recorded rollback snapshot.

Remaining work is integration/observability/maintenance: unify overlay-aware
generation and recovery, improve traffic attribution, maintain the custom binary,
and observe real institutional workflows. Do not report an exact recovered
unique-human count, proof that scraping stopped, or a universal classroom SLA.
