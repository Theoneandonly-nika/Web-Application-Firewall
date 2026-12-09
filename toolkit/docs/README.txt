> Sanitized historical reference. Identifiers and deployment pins are illustrative. Historical verification does not validate this public export. Some referenced private artifacts are intentionally absent.

ISIP WAFCTL COMMANDS AND OPERATIONS
Updated November 19, 2026

Scope
This reference follows the current dispatcher, shared Bash utilities, and
policy-update patch. Run commands from ~/isip_waf on example-host-3.

Command prefix
  bash scripts/isip_wafctl.sh <command> <arguments>
Use sudo for installed-policy inspection, production status, privileged tests,
checkpoint access and host operations. Draft creation and legacy release building
require non-root execution. Individual commands enforce their own requirements.
Angle brackets identify values to supply. Square brackets identify optional args.
Command listings describe individual operations, not a sequence to execute.

Current administrative commands
  sudo bash scripts/isip_wafctl.sh status production
  sudo bash scripts/isip_wafctl.sh policy-show
  sudo bash scripts/isip_wafctl.sh policy-verify
  sudo bash scripts/isip_wafctl.sh policy-update <file>
  sudo bash scripts/isip_wafctl.sh policy-update <file> --apply
  sudo bash scripts/isip_wafctl.sh policy-recover

status production reports service states, PIDs, memory, public/loopback web
listeners and the isip-waf-bytespider jail. An inactive service is reported as
observed. A failed inspection command makes the inventory command fail.
policy-show describes the installed disk copy, which may differ from the runtime.

Current validation evidence
Policy preview passed on example-host-3 using the installed policy and real Anubis.
Production status and installation receipt verification also passed on the host.
Policy application and recovery passed disposable local tests using substitute
service operations. Their real host service transitions remain untested.

Legacy dependency
recover experiment-01 still expects scripts/isip_waf_recover.sh at its original
path. The earlier cleanup listing showed that path removed. Check or restore it
before using that route. recover-crash experiment-01 is a separate embedded
operation. Other private staging/test commands also require their existing test
runners and project artifacts, which were outside the latest uploaded archive.

Policy currently inspected
  /robots.txt and /favicon.ico are ALLOW exceptions.
  Other paths receive CHALLENGE using fast difficulty 2.
  Challenge HTTP status is 429.
  The observed Anubis cookie expiration is 168 hours (7 days).
  The policy file still describes itself as a staging policy.
  Automated clients and application-specific exceptions need explicit rules.
Changing difficulty can leave existing authorization cookies valid.


WAFCTL COMMAND REFERENCE


Run commands from ~/isip_waf with bash scripts/isip_wafctl.sh followed by a
command from the tables below. Use sudo bash scripts/isip_wafctl.sh for
privileged operations. Angle brackets mark values you supply. Square brackets
mark optional arguments. This reference follows the two-file WAFctl dispatcher,
including commands omitted from its built-in help.


INSPECT AND PREPARE CONFIGURATIONS


help or --help
  Show help. Running WAFctl with no arguments also shows help.

list
  List configured environments.

inspect <env>
  Display an environment's configuration.

status <env>
  Inspect service and listener status. https-stage has its own status handler.

clone <source> <name>
  Clone a configured environment into a draft candidate.

diff <source> <name>
  Compare an environment with a draft candidate.

validate <name>
  Validate a draft candidate manifest.

plan <name>
  Preview provisioning requirements for a candidate.

snapshot <env>
  Save a manifest-only snapshot. Use checkpoint for protected recovery files.

plan-promotion <candidate> production
  Inspect blockers for promoting a candidate to production.



PRIVATE STAGING AND TESTS


stage-nginx <candidate> <http-port> <https-port> <anubis-port> [source-copy]
  Stage a private Nginx configuration.

stage-anubis <candidate> <anubis-port> <metrics-port> <verified-source-env-copy>
  Stage private Anubis environment settings.

preflight experiment-01
  Check staged Nginx and Anubis inputs.

provision <env>
  Validate provisioning for experiment-01 or https-stage.

start experiment-01
  Start the private experiment.

start https-stage [compatibility|staging] [https-stage-NNNN]
  Start private HTTPS staging with optional policy and candidate selection.

stop <env>
  Stop experiment-01 or https-stage.

recover experiment-01
  Dispatch to the standalone recovery script. This route needs
  scripts/isip_waf_recover.sh at its original path.

recover-crash experiment-01
  Run the embedded recovery function for the isolated experiment.

stage-socket <source> <new>
  Create a dynamic-user and Unix-socket draft.

verify-socket <candidate>
  Verify that draft's checksums and host scope.

test frontend-candidate-0006
  Run the supported isolated candidate test suite and save evidence.

rehearse-lifecycle frontend-candidate-0006
  Rehearse activation and recovery in isolation.



RELEASE AND REVIEW ARTIFACTS


release-inventory <candidate>
  Inspect the candidate inputs needed for a release.

release <candidate> <release-id> <evidence>
  Build a checksummed release snapshot for review.

verify-release <release-id>
  Verify a release snapshot's integrity.

update <source-candidate> <new-candidate>
  Copy a frontend candidate into a new draft revision.

promote <frontend-candidate> <release-id> <test-result.json>
  Build a review release from test evidence.

verify-review <release-id>
  Verify the review release's manifest and hashes.

promote <release-id> production
  Run the legacy production promotion assessment.

production-gate
  Inspect the production readiness registry as root.



CUTOVER PREPARATION AND ACTIVATION


build-cutover <candidate> <cutover-id>
  Generate a versioned Nginx and Anubis service bundle.

install-cutover <bundle-id> [--apply]
  Preview installation or, with --apply, write the dedicated service files without
  starting the services.

verify-cutover-install <bundle-id>
  Check installed bundle files against their receipt.

prepare-host-migration <cutover-id> <migration-id> <public-ip>
  Generate checksum-pinned Apache loopback and public Nginx listener replacements.

stage-host-migration <migration-id> [--apply]
  Preview staging or, with --apply, write host migration inputs under /etc/isip-waf.

verify-host-migration <migration-id>
  Verify staged inputs and Apache original hashes.

activate <release-id> production
  For legacy release IDs, run the read-only activation assessment. The cutover-* form
  below takes precedence.

activate <cutover-id> production
  Switch live listeners. Requires a cutover-* ID, root, and an approved installed plan.



CHECKPOINTS AND RECOVERY


checkpoint production
  Capture a protected Apache-only checkpoint.

verify-checkpoint <checkpoint-id>
  Verify checkpoint integrity.

rehearse-checkpoint <checkpoint-id>
  Reconstruct verified files in private scratch storage.

rollback-targets production
  Inspect registered recovery targets as root.

recovery-prepare production
  Check the live Apache baseline and record recovery evidence.

rollback-rehearsal apache-only
  Boot checkpoint-derived Apache on private listeners.

rollback-preflight <checkpoint-id> production
  Check a protected checkpoint for recovery planning.

rollback <checkpoint-id> production
  Route a checkpoint ID to the read-only rollback preflight.

rollback previous production
  Inspect the registered previous target. This route ends with a blocked status.

rollback apache-only production
  Restore live Apache-only service using the recorded cutover transaction. Requires
  root.

transaction-selftest
  Test the journal with disposable state.

cutover-transaction-selftest
  Exercise the cutover transaction and recovery fixtures.


The approved-plan check for the live cutover is a direct helper invocation:


  sudo python3 scripts/isip_waf_live_adapter.py check cutover-0008


See the operations runbook (OPERATIONS.md) for when to run activation and
rollback, and how to verify the public result.


ANUBIS POLICY ADMINISTRATION


Run these commands with sudo from the project root.

policy-show
  Display the installed policy and SHA-256 fingerprint.

policy-verify
  Verify the installed Anubis inputs against the existing receipt.

policy-update <file>
  Validate a candidate in disposable Anubis without applying it.

policy-update <file> --apply
  Back up, validate and replace the policy and receipt. Restart and check Anubis when it
  was active.

policy-recover
  Restore a pending interrupted update from its saved policy and receipt.


Validation requires the installed Anubis binary, /usr/bin/unshare, and permission
to create a private network namespace. All probe listeners use temporary Unix
sockets. Replacement initialization runs with an empty backend target and a
fresh temporary signing key. Candidate policies with external dependencies may
require additional staging because validation has no external network access.

The existing installed signing key is preserved by updates and recovery. Browser
authorization cookies can remain valid after a difficulty change. Applications,
downloads, and browser challenge completion need their own acceptance checks.

Service checks compare the runtime policy bytes and accept an HTTP response in
the range 200–499. They detect connection failures and 5xx responses. A policy
that deliberately denies a page can pass this service check, so inspect intended
ALLOW, DENY and CHALLENGE behavior separately.

OPERATING PROCEDURES

ISIP WAF OPERATIONS RUNBOOK


Run project commands from ~/isip_waf on example-host-3. Commands marked
sudo require an operator account with the corresponding host privileges.


DEPLOYMENT AT A GLANCE


Public HTTP
  Nginx on 198.51.100.11:80. The 13 protected names redirect to HTTPS with 308. Other
  HTTP names receive 404.

Public HTTPS
  Nginx on 198.51.100.11:443. Protected names use their staged certificates. Unknown TLS
  names are rejected.

Bot policy
  isip-waf-anubis.service, running as a systemd dynamic user. Nginx reaches /run/isip-
  waf-anubis/anubis.sock through the nginx group and socket mode 0660.

Origin
  httpd.service on 127.0.0.1:80 and 127.0.0.1:443. Anubis verifies Apache's TLS
  identity.

Edge banning
  Fail2Ban jail isip-waf-bytespider watches /var/log/isip-waf/nginx-access.log. It
  matches Bytespider in the User-Agent field. The host IPv4 rule test passed for TCP 80
  and 443 in firewalld's trusted zone.


Both BioSignal Analytics names resolved to 198.51.100.12 during preparation.
Their DNS, destination servers, certificates, and Apache vhost files are outside
the change. Requests deliberately sent to 198.51.100.11 under either excluded
name receive the default Nginx behavior after the switch.


PREFLIGHT AND ACTIVATION


The approved change is ISIP-WAF-20261116, bundle cutover-0008, migration
host-migration-0008. Professor Picone approved the cutover, scheduled for Sunday. Nika
Erkomaishvili is the operator. Use the WAFctl version selected for the change.

Verify the staged replacements, installed Anubis inputs, and active plan.


  cd ~/isip_waf
  sudo python3 scripts/isip_waf_install_host_migration.py verify host-migration-0008
  sudo python3 scripts/isip_waf_prepare_active_anubis.py verify
  sudo python3 scripts/isip_waf_live_adapter.py check cutover-0008


The final check should print [PASS] Pinned live migration plan and installed bundle verified.
Resolve failures from the specific prerequisite check before switching traffic. The Anubis installation verifier also prints a generic [BLOCKED] informational line after a passing verification. The approval date
is an operator restriction. Running the adapter's check does not enforce the
calendar window.

At the approved Sunday cutover time, run:


  cd ~/isip_waf &&
  sudo python3 scripts/isip_waf_live_adapter.py check cutover-0008 &&
  sudo bash scripts/isip_wafctl.sh activate cutover-0008 production


The adapter checks the live Apache baseline, saves and verifies recovery
copies, moves Apache to loopback, and starts Anubis and Nginx. It commits the
transaction after the public HTTPS probes match the plan. An activation error
after live changes starts automatic recovery. Read the final result before
retrying or invoking rollback.


VERIFY THE PUBLIC RESULT



  sudo ss -ltnp '( sport = :80 or sport = :443 )'
  sudo systemctl show -p Id -p ActiveState httpd isip-waf-anubis isip-waf-nginx
  sudo fail2ban-client status isip-waf-bytespider


- Confirm Nginx owns the public IPv4 listeners and Apache owns only the two
  loopback listeners. Confirm the three services are active.
- From a browser, follow an HTTP redirect, complete the Anubis challenge,
  and verify the expected application response. Verify application workflows
  such as download and authenticated access where applicable.
- Compare all 13 protected names with the approved plan. The unauthenticated
  HTTPS probe expects 429 for the tested Anubis challenge. That status does
  not establish origin health or successful browser challenge completion.
- Plain git.example.test returned 503 before cutover. Track that as an
  existing application issue. PMA returned 401; verify its authorized
  login workflow separately.
- Check the edge access log and jail status if host enforcement needs review.
  The manual host ban/unban check established rule changes in firewalld.
  The earlier disposable rehearsal established packet blocking in isolation.


ROLL BACK TO APACHE-ONLY


If the live cutover needs reversal, use the recorded transaction:


  cd ~/isip_waf
  sudo bash scripts/isip_wafctl.sh rollback apache-only production


The adapter verifies the backups, stops the dedicated WAF units, restores the
original Apache and Nginx configs, restarts Apache, and rechecks the protected
Apache baselines. Confirm Apache owns the public listeners again and both
dedicated WAF units are inactive. The separate WAF Fail2Ban jail is outside the
adapter's rollback and may remain loaded.

If activation reports RECOVERY INCOMPLETE or rollback reports that recovery
requires intervention, retain the journal and backup directory. Review the
recorded phase, service logs, and current listener ownership before acting.


FILES AND DIAGNOSTICS


/etc/isip-waf/live-cutover-plan.json
  Approved input read by the adapter. Holds baseline and post-switch expectations.

/etc/isip-waf/approvals/ISIP-WAF-20261116.json
  Approval record for the change and bundle

/etc/isip-waf/host-migration-stage-receipt.json
  Checksums of staged inputs

/etc/isip-waf/nginx.next.conf
  Staged input from which the adapter renders the final frontend

/etc/isip-waf/nginx.conf
  Active dedicated Nginx configuration

/etc/isip-waf/anubis.env
  Installed Anubis runtime settings

/var/lib/isip-waf/live-cutover/current.json
  Live transaction journal. Recovery copies are stored alongside it in attempt-specific
  directories.

cutover-0008.review.json
  Project-side review draft. The adapter reads the installed plan above.



  sudo journalctl -u isip-waf-anubis -u isip-waf-nginx -u httpd -n 80 --no-pager
  sudo tail -n 50 /var/log/isip-waf/nginx-error.log


For rebuilds, consult WAFctl help for build-cutover, install-cutover,
prepare-host-migration, stage-host-migration, and their verification
commands. Installation and staging prepare files. Activation owns the live
listener switch. Rehearse the exact changed inputs and review the new hashes
before replacing an approved plan.


UPDATING ANUBIS POLICY


Save an editable copy of the installed policy outside /etc, restrict its write
permissions, and make the intended changes. Run a preview first.


  sudo bash scripts/isip_wafctl.sh policy-update /absolute/path/to/new-policy.yaml
  sudo bash scripts/isip_wafctl.sh policy-update /absolute/path/to/new-policy.yaml --apply
  sudo bash scripts/isip_wafctl.sh policy-verify
  sudo bash scripts/isip_wafctl.sh policy-show
  sudo bash scripts/isip_wafctl.sh status production


The update saves the old policy and installation receipt in a private durable
pending record before replacing either file. The receipt receives the new policy
hash. When Anubis is active, the command restarts it and checks the runtime copy
and Unix HTTP listener. When it is inactive, it stays inactive. The active restart
briefly interrupts Anubis requests.

On an ordinary replacement or service-check failure, the command restores the
previous policy, receipt, and running state, then reports failure. Successful
updates and recoveries retain the old data under /etc/isip-waf/policy-history/.
The signing key is preserved.

If an update is killed or interrupted, a later update refuses to proceed until
the pending recovery has completed.


  sudo bash scripts/isip_wafctl.sh policy-recover


Keep the recovery record until this command succeeds. If service recovery fails,
inspect journalctl -u isip-waf-anubis.service, resolve the service problem, and
retry recovery. An incomplete recovery continues to retain its pending record.

After an applied update, check representative browser and automated-client paths.
A running process and an HTTP response do not establish application compatibility.

ROUTINE CHECKS

  cd ~/isip_waf
  sudo bash scripts/isip_wafctl.sh status production
  sudo bash scripts/isip_wafctl.sh policy-verify
  sudo bash scripts/isip_wafctl.sh policy-show
  sudo journalctl -u isip-waf-anubis.service -n 80 --no-pager
  sudo journalctl -u isip-waf-nginx.service -n 80 --no-pager
  sudo tail -n 50 /var/log/isip-waf/nginx-access.log
  sudo tail -n 50 /var/log/isip-waf/nginx-error.log
  sudo fail2ban-client status isip-waf-bytespider

POLICY EDITING EXAMPLE

  cd ~/isip_waf
  sudo cat /etc/isip-waf/anubis-policy.yaml > policy-next.yaml
  chmod 600 policy-next.yaml
  $EDITOR policy-next.yaml
  sudo bash scripts/isip_wafctl.sh policy-update "$PWD/policy-next.yaml"

Review the preview result, then apply the intended replacement:

  sudo bash scripts/isip_wafctl.sh policy-update "$PWD/policy-next.yaml" --apply
  sudo bash scripts/isip_wafctl.sh policy-verify
  sudo bash scripts/isip_wafctl.sh status production

Set EDITOR to your chosen editor before running the example. Active Anubis
restarts briefly during application. Inactive Anubis stays inactive.

Policy update paths
  /etc/isip-waf/anubis-policy.yaml
  /etc/isip-waf/anubis-runtime-receipt.json
  /etc/isip-waf/policy-update.lock
  /etc/isip-waf/policy-update-pending.json
  /etc/isip-waf/policy-history/
  /run/isip-waf-anubis/policy.yaml

The pending record contains the previous policy and receipt. policy-recover
operates on a pending update. It does not select an arbitrary completed history
record. Retain history records for later manual restoration/review.

HEALTH-CHECK LIMITS

Policy update checks require a matching runtime policy and an HTTP response
from 200 through 499. A deliberately denied request can satisfy this check.
Test intended ALLOW, DENY and CHALLENGE behavior, browser completion and
application paths separately.

FILES TO KEEP TOGETHER

  scripts/isip_wafctl.sh
  scripts/isip_wafctl_utilities.sh
  scripts/isip_waf_prepare_active_anubis.py
  scripts/isip_waf_policy_update.py
  lib/isip_waf_config.sh

Other Python helpers and test runners remain dependencies of their corresponding
commands. Legacy standalone activate/promote/rollback shell scripts were moved to
scripts/archive/legacy-scripts/. The current dispatcher uses embedded functions
and Python adapters for those operations.

End of reference.
