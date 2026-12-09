# Classroom deployment and recovery operations

> Sanitized historical reference. Identifiers and deployment pins are illustrative. Historical verification does not validate this public export. Some referenced private artifacts are intentionally absent.


## Status and evidence

The private real-Nginx test passed on example-host-3 with 60 same-IP students,
300 successful responses, 60 matching synthetic dataset checksums, and 32
bulk requests held concurrently. Completion was 3.004 seconds; slowest
student 2.885 seconds. Bulk caps, independent-client access and recovery
passed. Files were retained at /tmp/isip-classroom-test-5cdkam5r.

The complete generated candidate passed nginx -t at:
/var/lib/isip-waf/classroom-v1-1umk4kxq/nginx.candidate.conf

The test harness required private startup-log and fastcgi/uwsgi/scgi temp
paths on Rocky's packaged Nginx. That fix is included in the updated package.
It tested Nginx limits with a synthetic HTTP backend, not the real application,
Apache/Anubis/TLS chain, HTTP/2, or authenticated users.

Development verification of the live helper: 10 scratch transaction/dispatcher
tests passed. External commands and probes were mocked. Apply and exact rollback,
candidate/source tampering, unrelated drift, reload failure, health failure,
interrupted-phase recovery and failed-recovery recording were exercised.
No production service was operated by those tests.

## Why a separate receipt

The original cutover plan and installation records are historical approvals.
Do not rewrite their hashes to pretend the classroom overlay was in that bundle.
The new helper writes /var/lib/isip-waf/classroom-live/current.json and private
recovery files under that directory. The receipt records source/applied hashes,
scope, policy, phases, source snapshot and outcome.

Legacy bundle validation is not made overlay-aware by this addition. It may
report drift for a changed installed file. The classroom status command exposes
the active overlay; do not bypass legacy checks or regenerate pins to hide it.
Future bundle regeneration/reactivation must explicitly reconcile this policy;
the old generator still emits the original limits. Emergency Apache-only rollback
remains a separate existing operation.

## Project CLI integration

Run the installer without sudo as the project owner:

    python3 scripts/isip_waf_classroom_install_cli.py

It backs up and patches only scripts/isip_wafctl.sh, adds help/dispatch, and runs
bash -n. It does not alter installed configuration or run a service command.
The original limits module and cutover adapter are unchanged.

Commands:

    sudo bash scripts/isip_wafctl.sh classroom status
    sudo bash scripts/isip_wafctl.sh classroom apply /absolute/path/nginx.candidate.conf
    sudo bash scripts/isip_wafctl.sh classroom rollback

Do not run rollback solely as an experiment against the public website.

## Apply sequence

The helper takes the existing live-cutover lock. It requires protected root-owned
candidate material, matches the prepared source hash against the installed file,
verifies policy/scope, and recomputes the exact scoped render. It checks all three
services are active, runs nginx -t, and checks current public health contracts.

It durably snapshots the current configuration, journals intent, atomically
installs the candidate while preserving ownership/mode/extended metadata, validates
again, and gracefully reloads only isip-waf-nginx.service. Apache and Anubis are
not restarted. Post-reload checks and the final hash must pass before commit.

Ten bounded public probes check the two homepage challenges, four academic
section pages, canonical WWW course redirect, an image, and EEG directory/TEST
authentication denial. These contracts reflect the observed site configuration;
an unexpected response blocks apply or triggers rollback rather than changing
the expected status to make the test pass.

A failed apply attempts exact configuration recovery plus a dedicated reload
and health probes. Recovery failure leaves phase recovery_required. Abrupt
termination can leave a pending phase; inspect status and use classroom rollback.
Rollback refuses a tampered backup or unrelated live configuration drift.

## Remaining operational limits

A successful reload/smoke test is not a guarantee of 60 real exam users or
server capacity. Large course files still use the classroom allowance. There
is no bandwidth cap or strict CPU/memory isolation. All-site overall concurrency
remains 128; unrelated hosts can compete for it. Graceful reload lets old requests
drain, so old and new limits may coexist briefly during transition.

The policy updater and unrelated manual edits do not necessarily use the same
transaction lock. Do not apply other configuration/policy changes concurrently.

After deployment, inspect response latency, CPU/memory, rate/connection rejection
logs, a real course page, and a resumed download. Record actual results in the
main AAREADME. No automatic public load test is performed by apply.

## Actual deployment result

Pending operator execution. No successful live activation is claimed here.
