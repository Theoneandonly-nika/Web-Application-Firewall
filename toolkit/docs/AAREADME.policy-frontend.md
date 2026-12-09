# Policy updater and dependent frontend recovery

> Sanitized historical reference. Identifiers and deployment pins are illustrative. Historical verification does not validate this public export. Some referenced private artifacts are intentionally absent.


Recorded UTC: 2026-11-26T04:16:10.784416+00:00

Policy updates now record Nginx's prior active/inactive state alongside
Anubis state before changing installed files.

After Anubis passes its runtime policy/readiness check, the updater
restores Nginx to that recorded state. Recovery also restores the frontend.
An intentionally stopped frontend is not started.

If frontend restoration fails during recovery, the pending record remains
available for a later recovery attempt. A legacy pending record without
frontend state emits a notice requiring manual Nginx verification.

Validation passed:
- Existing validator subprocess checks and nine policy transaction cases.
- Bounded commands targeting only the dedicated Nginx unit.
- Ten frontend cases covering active/offline states, inconsistent state,
  health failure, startup failure, failed recovery, interruption,
  malformed records and legacy records.

All frontend transaction operations were mocked. No production policy
was applied and no production service was restarted to test this patch.
Observe service state during the next genuinely required policy update.

This supersedes older handbook statements that policy updates require
a separate routine manual Nginx start. Legacy recovery notices and actual
service failures still require operator inspection.

Source: scripts/isip_waf_policy_update.py
Tests: tests/isip_waf_policy_update_selftest.py
       tests/isip_waf_policy_frontend_selftest.py
