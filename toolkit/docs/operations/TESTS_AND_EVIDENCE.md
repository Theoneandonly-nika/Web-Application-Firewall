# Tests, acceptance criteria and evidence register

> Sanitized historical reference. Identifiers and deployment pins are illustrative. Historical verification does not validate this public export. Some referenced private artifacts are intentionally absent.


[Return to the operations index](../AAREADME.operations.md)

## 1. What constitutes a result

For each test record the exact inputs/config hash, host, software version,
timestamp/timezone, command/exit status, expected/observed behavior, output
location, and limitations. A private fixture result is not a public live test.
A mock transaction result is not evidence of actual systemd transitions.
A service being active does not prove that its socket is usable or its users
can download their files.

## 2. Confirmed test history

| Area | Established result | Limit of that evidence |
| --- | --- | --- |
| Cutover adapter selftest | Restored verified scratch Apache/Nginx backups; tamper/incomplete inventories refused; interrupted phases handled | No host services operated in that selftest |
| Real socket/UID integration | Nginx identity reached Anubis; Apache identity denied | Specific observed units/permissions/version |
| Public cutover | Real adapter reported activation verified; journal committed; listener ownership checked | Later configuration changes require renewed checks |
| Native Anubis readiness | Missing-socket failure identified; readiness wait added and later activation passed | Source/version changes may alter startup behavior |
| Gzip challenge probe | `--compressed` fixed a probe mismatch caused by a client without gzip support | A status alone still does not prove origin/application health |
| Neutral binary | Private native content/recovery fixtures and live installed executable/English HTML/JSON/thirteen challenge checks passed | Not every possible error, external link or browser round trip was automated |
| Image exceptions | Apache redirect/MIME established; public image paths returned expected image responses; fresh-browser display confirmed | Only enumerated assets and browsing sample |
| Client-IP logging | One marked Apache record matched Nginx; loopback and forged test IP absent | Not a full network bypass/IPv6 audit |
| Course full download | wget got 200 and exactly 1,276,235 bytes | One representative course text file |
| Range access | 206, `bytes 0-1023/1276235`, exactly 1,024 bytes | One file, client and protocol path |
| Resume integrity | Resumed file compared byte-for-byte with full file | Not all large files, clients or cancellation patterns |
| EEG denial | Directory and TEST got 401 externally without credentials | Not an authenticated workflow or exhaustive nested-file audit |
| Retained challenge | Homepage 429 HTML contained `anubis_challenge` | Did not establish every other host or clearance lifecycle |
| Initial transfer protection | Sixteen concurrent transfers admitted, an additional transfer rejected; another client browsed; cancellation released capacity | Original shared-IP policy; same-IP pages could still receive 429 |
| Initial transfer integrity | Eight complete and eight resumed synthetic downloads, about 256 MiB checked by length and SHA-256 | Controlled synthetic data, not exhaustive real research datasets |
| Raw download counts | Nov 21–23 qualifying counts/bytes calculated independently of IP | Successful selected-extension requests only |
| Classroom renderer | Two targets changed; eleven other server blocks and thirteen overall caps retained | Fixture/layout checks, not every possible future config layout |
| Private classroom runtime | Real Nginx, 60 same-IP clients, 300 200s, 60 correct checksums with 32 bulk requests held | Synthetic HTTP origin, no real Apache/Anubis/TLS/HTTP2/exam application |
| Classroom transaction | Ten scratch tests passed on example-host-3 | Service commands/public probes mocked in those fixtures |
| Complete classroom candidate | Installed Nginx accepted full candidate syntax | Syntax is not traffic capacity |
| Live classroom apply | Ten probes before and after reload; committed receipt; active hash matched | Low-volume smoke checks, not a live-class load test |

## 3. Exact classroom runtime evidence

The private test ran as the ordinary project user. It created fresh owner-only
files and loopback listeners, used real Nginx and a disposable threaded HTTP
backend, and terminated only its own child process.

It established 16 held bulk requests from the first IP, rejected the seventeenth,
then established 16 from a second IP on the other ISIP hostname and rejected
the thirty-third aggregate request. While those 32 remained open, sixty clients
from the first IP each fetched a course page, image, CSS, JS and a synthetic
1,276,235-byte archive under Courses. It checked an independent client and
bulk capacity recovery after releasing the held requests.

```json
{
  "bulk_held_during_class": 32,
  "class_seconds": 3.004,
  "live_services_changed": false,
  "requests_per_student": 5,
  "scope": "private Nginx limits only",
  "slowest_student_seconds": 2.885,
  "status": "passed",
  "students_same_ip": 60
}
```

Files: `/tmp/isip-classroom-test-5cdkam5r`. Temporary paths may later disappear;
preserve the JSON and relevant configuration hashes in durable evidence if
required for review. Do not assume a `/tmp` path is a permanent archive.

The initial test failed because the packaged Nginx tried to use
`/var/log/nginx/error.log` and `/var/lib/nginx/tmp/fastcgi`. The fix supplied
an explicit startup error log and fastcgi/uwsgi/scgi temporary directories in
the test's private folder. No sudo was needed to run the corrected test.

## 4. Transaction fixtures

Run without sudo:

```bash
python3 tests/isip_waf_classroom_transaction_test.py
```

The ten assertions cover dispatcher patch/duplicate refusal, backup tamper,
candidate tamper, commit/exact rollback, unrelated rollback drift, failed
recovery recording, post-change health failure recovery, interrupted phase
recovery, reload-failure recovery and source drift refusal. Source files and
transaction records are scratch fixtures; real command execution is replaced.

Passed output: ten tests, OK. The supplied example-host-3 run took 6.704 seconds.
These fixtures do not establish every crash instruction boundary, SELinux
context outcome, systemd behavior, filesystem failure, or concurrent subsystem
interaction. “Recovery tested” must retain that qualification.

## 5. Live classroom probe contract

The helper uses bounded fresh curl processes, explicit local public-IP resolution,
gzip support, a 5-second connect timeout, 15-second maximum per request and
bounded body size. It tests the following before and after reload:

| Host | Path | Method | Expected |
| --- | --- | --- | --- |
| research.example.test | `/` | GET | 429 |
| www.research.example.test | `/` | GET | 429 |
| research.example.test | `/publications/_index.shtml` | HEAD | 200 |
| research.example.test | `/projects/_index.shtml` | HEAD | 200 |
| research.example.test | `/courses/_index.shtml` | HEAD | 200 |
| research.example.test | `/patents/_index.shtml` | HEAD | 200 |
| research.example.test | `/projects/datasets/data/tuh_eeg/` | HEAD | 401 |
| research.example.test | `/projects/datasets/data/tuh_eeg/TEST` | HEAD | 401 |
| research.example.test | `/images/general/logos/ieee/ieee_logo.jpg` | HEAD | 200 |
| www.research.example.test | `/courses/_index.shtml` | HEAD | 301 |

These contracts reflect observed behavior. Do not alter an expected status
just to make a failure pass. Investigate first; change an intentionally changed
contract in the implementation, tests and documentation together.
The probes use the local path to the public address, not independent external
DNS verification or a real student's browser. They do not automate auth login,
download integrity or JavaScript challenge solving.

## 6. Acceptance before a real exam

Use a representative page, its actual cross-host assets and expected exam
dataset. Confirm real file sizes and authentication needs. Check first-visit
behavior with a fresh browser. Confirm the institution's outbound address
behavior if per-IP results need interpretation; do not assume an SSID mapping.
Review response times and errors under a controlled private workload matching
the expected asset fan-out and file sizes. The earlier five-request synthetic
student is useful evidence, not a universal exam model.

During normal use, monitor limit-zone rejections, duration, CPU/memory and
service health. A sudden 429 increase on allowed course paths warrants
investigation. Define an acceptable latency/error objective with the instructor
before claiming a particular classroom experience is guaranteed.

## 7. Regression matrix for future changes

| Change | Minimum relevant checks |
| --- | --- |
| Anubis policy | Private parse/init; intended allowed/denied/challenged routes; actual browser and script samples; services after restart |
| Nginx rate/concurrency | Exact renderer scope; private classroom/bulk fixture; complete config syntax; low-volume public probes; monitoring |
| Proxy header or Apache logging | Trust-boundary review; marked public request; forged-header refusal; analytics parser compatibility |
| Neutral UI/binary | Exact source/version/provenance; content/catalog and JSON checks; private recovery; real browser challenge; effective executable |
| Authentication/dataset layout | Unauthenticated deep-file denial; valid-account small transfer; aliases/hostnames/permissions; no secrets in evidence |
| Analytics converter | Definitions preserved or explicitly changed; date/time/rotation coverage; fixture counts; JSON permissions; atomic publication |
| Unit dependencies | Start/stop/restart sequence; readiness as actual caller identity; dependent frontend restoration; boot behavior |
| Full rollback | Isolated recovery rehearsal; verified backups; operation-specific journal review; explicit live need |

## 8. Tests not to claim complete

Actual sixty-person exam acceptance; exhaustive site asset sweep; real
authenticated EEG workflow; IPv6/all-interface bypass audit; global fairness
under distributed sources; bandwidth control; capacity benchmarking; every
custom-build error/locale/cache path; automatic security upgrades; coordinated
cross-subsystem transactions; and exact historical visitor identity recovery.
Some may have earlier narrower evidence. They are not established by the
classroom fixture or its ten public smoke checks.
