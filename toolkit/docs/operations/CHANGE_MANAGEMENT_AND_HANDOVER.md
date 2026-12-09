# Change management, recovery boundaries and maintainer handover

> Sanitized historical reference. Identifiers and deployment pins are illustrative. Historical verification does not validate this public export. Some referenced private artifacts are intentionally absent.


> Update: dependent Nginx restoration is now implemented and fixture-tested. See [policy frontend recovery](../AAREADME.policy-frontend.md) for the current behavior; this supersedes older pending/manual-start statements below.

[Return to the operations index](../AAREADME.operations.md)

## 1. Configuration has several layers

The running service is no longer represented by the original cutover bundle
alone. The installed system includes subsequent presentation, custom binary,
access-policy, Apache logging and classroom changes. Each layer has different
inputs and recovery material.

| Layer | Owning state | Current limitation |
| --- | --- | --- |
| Original cutover | Approved installed plan, staged/input receipts, live-cutover journal | Historical hashes do not describe every later overlay |
| Access policy | Runtime receipt, pending update record, policy history | Dependent Nginx start still needs explicit operational handling |
| Plain presentation | Plain-page receipt and Nginx CSS | Older explanatory comments can be stale relative to the custom binary |
| Custom Anubis | Neutral installer receipt and ExecStart drop-in | Stock upgrades do not update separate executable |
| Apache client logging | Config include and main-file backup | Not unified with original recovery inventory |
| Visitor repair | Private report, database backup, repair receipt | Approximate daily/monthly visits, not all AWStats statistics |
| Classroom limits | Classroom plan, current transaction and recovery snapshot | Legacy generation/verification is not overlay-aware |

Preserve historical approved artifacts as historical artifacts. Do not rewrite
their checksums or replace an approval record to make a newer installation
look identical. A future unified model should describe the base plus each
intentional transformation and the expected resulting installed hashes.

## 2. Required next integration work

The original `isip_waf_nginx_limits.py` remains unchanged and still emits the
original limits when bundles are generated. The classroom builder reads the
currently installed frontend and prepares a separately tracked candidate.
An old activation/rebuild can therefore omit classroom settings. A legacy
verifier may report legitimate overlay changes as unexpected drift.

Next implementation work should make generation, verification and rollback
understand the active layers. It must reproduce the installed behavior from
versioned sources, distinguish intended overlays from unknown edits, and refuse
silent loss of the classroom policy. This is **not yet completed** by adding
classroom dispatch commands or writing this documentation.

## 3. Transaction mechanics and limits

Classroom live state is root-owned/protected. Apply validates candidate and
source fingerprints, exact renderer output, two-host scope and current live
source before mutation. The helper shares the original cutover lock. It retains
the prior config, writes intent to an atomic/fsynced journal, installs by atomic
file replacement, reloads Nginx and validates final state. Backup hashes are
verified before restoration, and unrelated drift is refused.

Receipt phases include prepared, install_started, reload_started, committed,
restoring, rolled_back and recovery_required. A committed record is evidence
that the command's checks passed then; it does not exclude later drift. Status
compares the current file with source/applied hashes.

The policy updater uses its own lock/pending state. Manual root edits and other
subsystems may not share the cutover lock. Coordinate changes serially. A lock
in one helper is not a guarantee of cross-project concurrency safety.

Graceful Nginx reload lets old workers/requests drain. Old and new budgets may
briefly coexist, so do not describe transition-time counters as strict global
fairness guarantees. The helper tests failures but cannot promise recovery
after every disk error, power-loss boundary or independently modified file.

## 4. Rollback matrix

| Action | Reverses | Does not automatically reverse |
| --- | --- | --- |
| Classroom rollback | Latest recorded Nginx classroom change | Anubis policy/binary, Apache logging, EEG authorization, analytics |
| Policy recover | Pending policy/receipt update and applicable service recovery | Arbitrary completed history or all overlays |
| Neutral installer restore | Custom ExecStart override back to packaged executable | Plain CSS, academic ALLOW rules, classroom Nginx settings |
| Apache-only rollback | Original listener/config cutover | All later includes, jails, drop-ins, receipts, shared filesystem access rules |
| AWStats database backup restoration | Selected database bytes | Already generated JSON, logs, newer visits, other months or cron state |

Restoring an old whole database can discard newer observations. Restoring the
original httpd.conf can revert log formats even if the separate remote-IP include
survives. Leaving a WAF jail active after Apache-only rollback may still affect
public access. Before recovery decide which symptom and layer are being reversed.

## 5. Backup and evidence retention

Retain original cutover recovery snapshots, current receipts, active candidate
plans, prior exact configurations, neutral binary source/license/manifest,
policy history, analytics repair report and database backup, and test evidence.
Local `/tmp`/`/var/tmp` work is useful evidence but is not an off-host archive.
Separate package/source archives from production secrets.

An inventory checksum records content, not a complete restorable filesystem
snapshot. Permissions, owners, ACLs, SELinux labels, symlink status and service
dependencies also matter. A command that prints PASS for a partial archive is
not proof that an interrupted earlier archive is valid.

Do not put signing material, passwords, private environment contents or raw
client logs into Git or shared documentation. Metadata/hash inventories can
reference protected files without copying their contents. Record where the
authorized operator can find protected backups.

## 6. Custom binary security updates

The neutral executable is selected through a systemd drop-in. The RPM-owned
binary remains preserved. Replacing/upgrading `/usr/bin/anubis` alone does not
patch the active override. The maintenance procedure must track upstream
security releases, choose a compatible source revision/toolchain, reapply the
small content changes, build reproducibly enough to audit provenance, run native
content and recovery tests, and deliberately update the selected executable.

Verify effective ExecStart and the running process executable after installation,
not just rpm package version. Preserve prior recovery artifacts. Recheck socket
permissions, signing-key staging, policy compatibility, HTML/JSON neutrality,
browser proof-of-work completion and script exceptions. Document whether a
restore would reintroduce the stock catalog text.

## 7. Open-work register

| Priority | Item | Completion criterion |
| --- | --- | --- |
| High | Reconcile generation/verification/rollback with classroom and other overlays | Current service reproduced from maintained inputs; deliberate overlays recognized; unknown drift refused |
| High | Automatically handle policy service dependencies/readiness | Intended update restores Nginx after Anubis transition; failure recovery verified |
| High | Define custom binary update ownership/process | Named maintenance owner, source/version inventory, repeatable tested upgrade path |
| High | Observe actual institutional/classroom use | Real page/asset/dataset workflow and latency/error evidence reviewed |
| Medium | Improve rejection attribution | Challenge vs rate vs concurrency vs origin auth distinguished in reports |
| Medium | Add cross-layer request correlation | Hostname/request ID retained across edge/Anubis/origin and compatibility verified |
| Medium | Atomic visitor JSON publication | Failed converter cannot truncate last good public output; ownership/permissions preserved |
| Medium | Identify actual AWStats updater schedule | Runtime owner/schedule established independently of graph-generation cron |
| Medium | Confirm fail2ban/firewall state | Current jail/actions and IPv4/IPv6 scope documented; rollback interaction understood |
| Medium | Confirm effective Apache capacity and boot behavior | Runtime settings/resources/boot dependencies measured and recorded |
| Medium | Dataset deep-file/authenticated acceptance | Approved small credentialed transfer and unauthenticated nested-file denial tested |
| Medium | Finish .htaccess provenance investigation | Actual storage dataset/snapshot interval and evidence reviewed; no unsupported actor claim |
| Low | Remove obsolete conditional IP diagnostic | Permanent trust config retained; diagnostic config/log removed deliberately |
| Low | Retire stale headers/help and archived confusion | Docs/help label old deployment-blocked text and artifacts accurately |

Some items may become urgent under an active incident. This prioritization is
an operating snapshot, not authorization to alter unrelated domains or datasets.

## 8. Current Fail2Ban evidence

The November 19 reference documented an `isip-waf-bytespider` jail watching
the edge access log and a host IPv4 firewalld rule check, with a separate isolated
packet-blocking rehearsal. That is historical positive evidence, not a fresh
post-classroom enforcement audit. Other notes called enforcement outstanding,
so current effective state must be resolved by actual inventory rather than
selecting whichever older statement sounds preferable.

Do not claim the classroom helper manages that jail or reverses it. Its tests
do not exercise firewall enforcement. User-Agent matching is not verified bot
identity, and an IPv4 action test does not prove IPv6 enforcement.

## 9. New maintainer handover sequence

1. Read the operations index, architecture and incident history.
2. Obtain authorized SSH/sudo access and the project source/version history.
3. Inspect installed units, effective overrides, listeners and receipt phases.
4. Compare current hashes with the owning records; list intentional overlays.
5. Locate and verify protected recovery material without modifying it.
6. Run bounded representative browser/script/authentication checks.
7. Read the classroom and transaction tests, then run appropriate private fixtures.
8. Identify analytics updater/generator schedules and definitions.
9. Review the open-work register, actual monitoring evidence and ownership.
10. Make one scoped change at a time with a documented recovery route.

Successful handover means another authorized operator can explain the current
system, diagnose the common failures, select the correct recovery scope and
avoid blindly rerunning a historical activation recipe.

## 10. Change-record template

```text
Change ID / date / timezone:
Operator / reviewer:
Problem and user workflow:
Scope / excluded systems:
Exact maintained source version:
Before installed hashes and receipt owners:
Candidate artifacts and hashes:
Private checks and limitations:
Expected live transition:
Backup location and recovery command:
Actual command / exit status / journal phase:
Public/application verification:
Observed side effects:
After hashes / receipts:
Documentation updated:
Outstanding questions and monitoring:
```
