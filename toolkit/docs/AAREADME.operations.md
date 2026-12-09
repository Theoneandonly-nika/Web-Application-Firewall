# ISIP WAF — operations, design, maintenance, and handover

> Sanitized historical reference. Identifiers and deployment pins are illustrative. Historical verification does not validate this public export. Some referenced private artifacts are intentionally absent.


> Update: dependent Nginx restoration is now implemented and fixture-tested. See [policy frontend recovery](AAREADME.policy-frontend.md) for the current behavior; this supersedes older pending/manual-start statements below.

**Start here. Documentation snapshot following the classroom deployment on
November 25, 2026 local host time / November 26 UTC.**

Maintainer/operator: Nika Erkomaishvili. Responsible faculty contact:
Professor Joseph Picone. Primary production host: `example-host-3`.
Project working tree: `/opt/isip-waf`.

This is a documentation release, not a software installation or deployment.
It changes no services, traffic limits, access policy, firewall rules, secrets,
analytics databases, or cron entries.

## Read this first

The WAF is deployed. The public request path is Nginx → Anubis → Apache.
Nginx owns the observed public IPv4 web listeners. Apache serves the origin
on loopback. Browser challenges remain enabled outside explicit exceptions.
The academic sections Publications, Projects, Courses, and Patents permit
GET/HEAD clients without JavaScript challenges; Apache authentication still
applies. A separate classroom limits change has been committed on the two
ISIP hostnames. The legacy cutover generator does not yet reproduce this
classroom overlay.

This manual combines implementation inspected in the working artifacts and
results supplied from the production server. It is **not a fresh direct audit
of every file on example-host-3**. Each claim is classified below. Before a future
live operation, use the current server files, receipts, and observed behavior.

| Evidence label | Meaning |
| --- | --- |
| Confirmed result | Command output or observed behavior supplied in the operating session |
| Implementation | Behavior supported by the inspected helper source; execution may be narrower |
| Historical | Earlier configuration/result that may have been superseded |
| Pending | Needed work or verification; not claimed completed |

## Choose a reading path

| Reader/task | Read |
| --- | --- |
| Professor or project reviewer | This page, [tests/evidence](operations/TESTS_AND_EVIDENCE.md), [incidents/analytics](operations/INCIDENTS_AND_ANALYTICS.md), and [handover](operations/CHANGE_MANAGEMENT_AND_HANDOVER.md) |
| Operator checking current health | [Runbook](operations/RUNBOOK.md) and [current state](operations/CURRENT_STATE_AND_FILES.md) |
| Operator changing a policy or limit | [Architecture/security](operations/ARCHITECTURE_AND_SECURITY.md), [runbook](operations/RUNBOOK.md), and [change management](operations/CHANGE_MANAGEMENT_AND_HANDOVER.md) |
| Developer extending wafctl | [Command catalog](operations/COMMAND_CATALOG.md), [current state](operations/CURRENT_STATE_AND_FILES.md), and [change management](operations/CHANGE_MANAGEMENT_AND_HANDOVER.md) |
| New maintainer | All chapters, then [documentation maintenance](operations/DOCUMENTATION_MAINTENANCE.md) |

## Present operational position

| Area | Confirmed position / qualification |
| --- | --- |
| Production cutover | `cutover-0008` activated and reported verified; originally approved by Professor Picone |
| Services | Apache, dedicated Anubis, and dedicated Nginx were active in supplied checks |
| Plain verification UI | Neutral English custom Anubis and Nginx presentation changes installed; browser challenge observed working |
| Academic script access | Four section prefixes exempt from Anubis GET/HEAD challenges on the two ISIP hosts |
| Download integrity | Full wget download, 206 range, and exact resumed-file comparison passed for the test course file |
| Dataset access control | EEG directory and TEST file returned 401 without credentials, including from example-host-1 |
| Client addresses | Apache normal access log matched Nginx address; loopback and forged test IP were not recorded |
| Historical visitor totals | Three daily visit counts and monthly TotalVisits adjusted approximately; not a full per-host/unique-visitor restoration |
| Download totals | Direct Apache-log counting agreed with the displayed Nov 22 count and GB |
| Classroom limits | Private 60-client test passed; production change committed and active hash matched |
| Classroom public smoke checks | Ten routing/challenge/image/authentication checks passed before and after reload |
| Real classroom | Not yet observed with an actual class/exam application |
| Unified deployment model | Pending; multiple separate receipts remain and legacy checks are not overlay-aware |

## What this work achieved

The project installed a separate protected frontend without replacing the
distribution's generic Nginx service. It introduced verified cutover recovery
material, isolated tests, and policy preview/recovery. Post-deployment work
then corrected issues that deployment-only tests did not expose: missing
Anubis socket readiness, gzip-sensitive challenge probes, image challenges
across hostnames, command-line download incompatibility, and proxy-address
logging. Shared-IP classroom behavior now has a specific policy and fixture.

The maintenance goal is not simply to reject more requests. It is to preserve
normal browsing, teaching, research downloads, authentication, and useful
measurement while constraining concentrated activity.

## Distinguish the protection layers

- Anubis decides which requests need browser proof of work.
- Nginx enforces request/concurrency budgets and routes traffic.
- Apache enforces origin authentication and filesystem/web configuration.
- A separate host firewall/Fail2Ban layer may reject traffic before the HTTP
  services. Its current state must be inspected independently.
- Analytics count particular observed records; neither chart proves that a
  visitor is human or that all scraping has stopped.

A browser challenge is not a substitute for passwords. A WAF is not a backup
system, a guarantee against compromise, or proof that a missing `.htaccess`
was deleted by an attacker.

## Live operation rule

Commands in this manual are references, **not a script to run top to bottom**.
Read-only checks, private fixtures, policy transitions, graceful reloads, and
full listener cutover/rollback are distinct operations. Select the narrowest
appropriate operation. Do not test public rollback merely to demonstrate it.
Do not rerun the old cutover activation to apply the classroom overlay.

After a failure, inspect the journal phase, current listener ownership, and
service state before retrying. Preserve recovery files and original receipts.

## Existing project documentation

Keep the existing classroom worklogs:

- `docs/AAREADME.classroom-limits.md`
- `docs/AAREADME.classroom-deployment.md`

Their earlier “pending” statements may coexist with later appended confirmed
results. This manual records the successful classroom deployment explicitly.
The original November 19 command reference is preserved as historical material
under `operations/historical/`; its staging policy, scheduling language and
some deployment status are superseded. It must not override newer receipts.

## Immediate priorities after documentation

1. Unify active overlays with bundle generation, integrity verification and
   recovery. Do not silently rewrite historical approval hashes.
2. Improve rejection attribution and request correlation without changing the
   log format expected by existing analytics.
3. Observe real classroom and institutional download use before changing
   thresholds further.
4. Establish a deliberate security-update process for the custom Anubis binary.
5. Finish the separate `.htaccess` provenance investigation when storage-host
   snapshot access is available.

See the chapter-level limitations and the open-work register before concluding
that any of these items is already complete.
