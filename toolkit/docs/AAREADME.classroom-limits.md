# Classroom access and shared-IP limits

> Sanitized historical reference. Identifiers and deployment pins are illustrative. Historical verification does not validate this public export. Some referenced private artifacts are intentionally absent.


## Status

Prepared for private testing. Not deployed.

The legacy scripts/isip_waf_nginx_limits.py is unchanged. The companion
scripts/isip_waf_classroom.py prepares a candidate from the installed frontend,
with a source snapshot and SHA-256 plan. It never reloads or stops services.
This is not yet wired into bundle generation or wafctl activation.

## Why

A campus network can put many students behind one public IP. The original
10 requests/second, burst 40 and 16 active requests per IP were shared across
all protected sites. These budgets can reject a legitimate classroom.
The sample reviewed contained 8,387 rate-limit rejections and zero
connection-limit rejections in 20,000 error-log lines. It does not identify
human users or distinguish legitimate requests from abuse.

## Scope

Only research.example.test and www.research.example.test receive new limits.
Other server blocks keep their existing limits. Sold domains are not edited.
All thirteen existing overall concurrency directives remain at 128.
CSS presentation, Anubis proxy headers, authentication and challenge policy
are preserved by the renderer. Policy tests do not prove those features work
end to end; live low-volume compatibility checks remain necessary.

## Classification, in precedence order

1. /courses and /courses/ descendants are classroom traffic, including files
   under resources/data and archives such as exam.zip.
2. /projects/datasets/data and descendants are bulk traffic.
3. Outside /courses, zip, gz, tgz, tar, bz2, xz, 7z, rar, iso, edf, dat and npy
   extensions are bulk traffic, using a case-insensitive extension match.
4. Other paths are browsing traffic, including ordinary images, CSS, JS, PDF.

Nginx uses normalized $uri, excluding the query string. Classification does
not inspect response size, backend processing cost, or actual resource type.
A huge course file therefore uses the classroom budget; an expensive dynamic
route may use the browsing budget. These are known limitations, not a complete
resource isolation system. Review actual exam files before production use.

## Candidate settings and rationale

| Budget | Candidate |
| --- | --- |
| Browsing rate per public IP | 60 requests/second |
| Browsing excess burst | 600 |
| Browsing delay threshold | 120 excess requests |
| Browsing active requests per IP | 128 |
| Bulk rate per IP | 10 requests/second |
| Bulk excess burst | 40, nodelay |
| Bulk active requests per IP | 16 |
| Bulk active requests across the two ISIP hosts | 32 |
| Existing overall cap across protected locations | 128 |

These are test settings, not measured server capacity or an industry standard.
At 60 requests/second, draining the full excess burst can take about ten
seconds. The first 120 excess browsing requests are not delayed by this rate
limiter; later requests may wait. Concurrency limits still apply, including
to pending requests, so the burst is not a promise to admit 600 simultaneously.
One IP can still occupy the whole overall browsing allowance. We are testing
a concrete classroom workload, not guaranteeing fairness under all attacks.

Bulk cap 32 leaves potential room for browsing under the overall 128 cap only
with respect to these classified requests. It does not reserve capacity
against unclassified work or traffic on other unchanged hosts. The overall
cap counts active frontend requests; it is not an exact Apache worker count.

The first draft was rejected because it classified all course datasets as
bulk (still limiting a classroom to 16) and used burst 600 nodelay. This version
puts courses first and evaluates controlled delay.

## Private test

Run as the ordinary project user, without sudo:

    python3 tests/isip_waf_classroom_test.py

The test uses real installed Nginx, a synthetic threaded HTTP backend, fresh
private files and dynamically selected 127.0.0.1 listeners. No systemd
commands, public listeners, production backends or dataset credentials are used.
Loopback aliases 127.0.0.2 and 127.0.0.3 represent separate public clients.

Assertions:

- The renderer modifies only the two ISIP server blocks and keeps all 13 caps.
- Sixteen held bulk requests from one IP are admitted; the seventeenth is 429.
- Another 16 held requests on the second hostname and a second IP are admitted;
  the thirty-third aggregate bulk request is 429.
- While all 32 bulk requests are held, 60 students from the first IP each
  fetch a page, an image, CSS, JS, and a 1,276,235-byte synthetic course archive.
- All 300 classroom responses are 200; each dataset checksum matches.
- A separate IP can browse, and bulk capacity is reusable after release.

The test reports completion times and retains private logs/result.json under
/tmp/isip-classroom-test-* for review. Cleanup terminates only its own Popen
process and closes its own Python backend. Failed tests must not be treated
as approval to activate. The test normally needs tens of seconds, not a large
historical-log scan. Very slow hosts or loopback restrictions can cause failure.

This does NOT test real Apache, Anubis, TLS, HTTP/2, HTTP authentication,
application correctness, production memory/CPU limits or actual exam page
asset fan-out. Those limits must be stated with the result.

## Prepare candidate after private test

    sudo python3 scripts/isip_waf_classroom.py

Use the printed candidate path for a separate nginx -t check. Preparing a
candidate copies the installed source to its private work directory and
records hashes. It does not modify the installed file or any bundle pins.

## Before deployment

Review actual course workloads and test results. Confirm the live source hash
still matches the plan, validate the candidate syntax, save exact recovery
material, and reconcile bundle/wafctl deployment records. Do not silently
replace installed files or rewrite approved bundle checksums. A later legacy
bundle regeneration would otherwise restore the old limits.

Use a graceful reload of the dedicated service only after those steps.
Check course downloads, ranges/resume, restricted EEG denial, image access,
client-IP logging and challenge behavior. Observe latency, resource use and
rate/connection-limit logs. Keep exact configuration rollback and the existing
Apache-only emergency recovery path.

## Results

- Development: Python syntax and scoped-renderer fixture passed.
- Real-Nginx test on example-host-3: pending. Nginx was unavailable in the development
  environment, so no runtime result is claimed here.
- Production activation: pending; no activation command is included.

Append the actual private result, candidate path, hashes, deployment outcome
and rollback location here as work proceeds.

### Private test passed on example-host-3

- 60 clients sharing one IP completed 300 requests, all HTTP 200.
- All 60 synthetic course dataset checksums matched.
- Classroom completion time was 3.004 seconds; slowest client 2.885 seconds.
- 32 bulk requests remained held during classroom access.
- Per-IP bulk cap 16 and aggregate bulk cap 32 passed.
- Independent-client browsing and capacity recovery passed.
- Test harness fix redirects all Nginx temporary paths and startup logs
  into its private directory.
- Test files: /tmp/isip-classroom-test-5cdkam5r
- Real Apache/Anubis/TLS, HTTP/2, authentication and exam application
  behavior remain untested by this fixture.
- Production limits remain unchanged.

### Production activation completed

- wafctl classroom apply completed; phase committed.
- Installed configuration matches the classroom candidate.
- Ten public health probes passed before and after activation.
- Only the dedicated Nginx service was reloaded.
- Receipt: /var/lib/isip-waf/classroom-live/current.json
- Previous configuration:
  /var/lib/isip-waf/classroom-live/change-ne4peg79/nginx.before.conf
- Classroom rollback command:
  sudo bash scripts/isip_wafctl.sh classroom rollback
- Real classroom latency and limit rejections remain to be monitored.
